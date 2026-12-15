"""The 2FA lock's wrong-try counts survive a restart (owner decision D7)."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from localvault import totp_lock as tl
from localvault import totp_lock_throttle as store
from localvault import vault as vault_module
from localvault import vault_totp_lock as vtl

KEY = vtl._key_count("0123456789abcdef")
OTHER_KEY = vtl._key_count("fedcba9876543210")


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    (tmp_path / "data").mkdir()
    vtl._reset_totp_throttle_for_tests()
    yield
    vtl._reset_totp_throttle_for_tests()


@pytest.fixture
def session(tmp_path):
    return SimpleNamespace(path=tmp_path / "vault.json")


def _fail(session, times: int, kind: str = KEY) -> None:
    for _ in range(times):
        vtl._throttle_failure(session, kind)


def _wait(session, kind: str = KEY) -> float:
    try:
        vtl._throttle_check(session, kind)
    except tl.TotpThrottled as waited:
        return waited.retry_after
    return 0.0


def _restart() -> None:
    vtl._reset_totp_throttle_for_tests(keep_store=True)


def _stored(session, kind: str = KEY):
    return store.load(store.record_id(session.path, kind))


def _shift_clock(monkeypatch, seconds: float) -> None:
    real = time.time
    monkeypatch.setattr(vtl.time, "time", lambda: real() + seconds)


def test_full_wait_rule() -> None:
    assert [vtl._full_wait(n) for n in range(4, 11)] == [
        0.0,
        30.0,
        60.0,
        120.0,
        240.0,
        480.0,
        900.0,
    ]
    assert vtl._full_wait(1_000_000) == 900.0


def test_missing_file_is_fresh(session) -> None:
    assert not store.store_path().exists()
    _fail(session, 4)
    assert _wait(session) == 0.0
    _fail(session, 1)
    assert 0 < _wait(session) <= 30


def test_restart_keeps_count_and_wait(session) -> None:
    _fail(session, 6)  # the sixth wrong try arms 60 s
    assert 30 < _wait(session) <= 60
    _restart()
    assert 30 < _wait(session) <= 60
    failures, locked_until = _stored(session)
    assert failures == 6 and 0 < locked_until - time.time() <= 60


def test_record_holds_only_count_and_time(session) -> None:
    _fail(session, 2)
    document = json.loads(store.store_path().read_text("utf-8"))
    assert set(document) == {"v", "records"} and document["v"] == 1
    ((rid, sealed),) = document["records"].items()
    assert rid == store.record_id(session.path, KEY) and "0123456789abcdef" not in rid
    if vault_module._dpapi() is not None:
        assert set(sealed) == {"dpapi"}
    else:
        assert set(sealed["plain"]) == {"id", "failures", "locked_until"}


def test_clock_forward_ends_wait_but_keeps_count(session, monkeypatch) -> None:
    _fail(session, 6)
    _restart()
    _shift_clock(monkeypatch, 10_000)
    assert _wait(session) == 0.0
    vtl._throttle_failure(session, KEY)  # the seventh wrong try waits the next doubled step
    assert 60 < _wait(session) <= 120


def test_clock_back_cannot_lengthen_wait(session, monkeypatch) -> None:
    _fail(session, 5)
    _restart()
    _shift_clock(monkeypatch, -1_000_000)
    assert 0 < _wait(session) <= 30


def test_forged_far_future_record_is_capped(session) -> None:
    store.save(store.record_id(session.path, KEY), 5, time.time() + 10**9)
    assert 0 < _wait(session) <= 30


def test_success_deletes_record(session) -> None:
    _fail(session, 3)
    _fail(session, 2, OTHER_KEY)
    vtl._throttle_success(session, KEY)
    assert _stored(session) is None and _stored(session, OTHER_KEY) is not None
    _restart()
    _fail(session, 4)
    assert _wait(session) == 0.0
    vtl._throttle_success(session, OTHER_KEY)
    vtl._throttle_success(session, KEY)
    assert not store.store_path().exists()


def test_corrupt_record_counts_as_free_tries_used(session) -> None:
    _fail(session, 1)
    _fail(session, 1, OTHER_KEY)
    path = store.store_path()
    document = json.loads(path.read_text("utf-8"))
    rid = store.record_id(session.path, KEY)
    document["records"][rid] = (
        {"dpapi": "AAAA"} if vault_module._dpapi() is not None else {"plain": {"id": rid}}
    )
    path.write_text(json.dumps(document), "utf-8")
    _restart()
    assert _wait(session) == 0.0  # no immediate wait ...
    assert (
        _stored(session)[0] == vtl.THROTTLE_FREE_TRIES
    )  # ... the record is rewritten readable ...
    vtl._throttle_failure(session, KEY)
    assert 30 < _wait(session) <= 60  # ... and the next wrong try (the sixth) waits
    assert _stored(session, OTHER_KEY)[0] == 1  # other records are untouched


def test_record_moved_to_another_id_is_refused(session) -> None:
    _fail(session, 1)
    path = store.store_path()
    document = json.loads(path.read_text("utf-8"))
    other = store.record_id(session.path, OTHER_KEY)
    document["records"][other] = document["records"][store.record_id(session.path, KEY)]
    path.write_text(json.dumps(document), "utf-8")
    _restart()
    assert _stored(session, OTHER_KEY) is store.DAMAGED


@pytest.mark.skipif(vault_module._dpapi() is None, reason="DPAPI is a Windows feature")
def test_plain_record_refused_where_dpapi_exists(session) -> None:
    rid = store.record_id(session.path, KEY)
    store.store_path().write_text(
        json.dumps(
            {"v": 1, "records": {rid: {"plain": {"id": rid, "failures": 0, "locked_until": 0}}}}
        ),
        "utf-8",
    )
    assert store.load(rid) is store.DAMAGED


@pytest.mark.parametrize(
    "content",
    [b"not json", b'{"v": 2, "records": {}}', b'{"v": 1, "records": {"x": 1}}', b"\xff\xfe"],
)
def test_unreadable_file_damages_every_count(session, content) -> None:
    _fail(session, 1)
    store.store_path().write_bytes(content)
    _restart()
    assert _wait(session) == 0.0
    assert _wait(session, OTHER_KEY) == 0.0  # its record could not be told apart either
    vtl._throttle_failure(session, OTHER_KEY)
    assert 30 < _wait(session, OTHER_KEY) <= 60
    _restart()  # the file was rewritten readable
    assert _stored(session)[0] == vtl.THROTTLE_FREE_TRIES
    assert _stored(session, OTHER_KEY)[0] == vtl.THROTTLE_FREE_TRIES + 1


def test_master_check_stays_in_memory(session) -> None:
    _fail(session, 6, vtl.MASTER_CHECK)
    assert _wait(session, vtl.MASTER_CHECK) > 0
    assert not store.store_path().exists()
    _restart()
    assert _wait(session, vtl.MASTER_CHECK) == 0.0


def test_failed_write_keeps_count_in_memory(session, monkeypatch) -> None:
    def broken(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(store.config, "atomic_write_json", broken)
    _fail(session, 5)
    assert 0 < _wait(session) <= 30
    assert not store.store_path().exists()


def test_restart_with_real_vault(tmp_path, monkeypatch) -> None:
    from test_app_typed import MASTER

    from localvault.vault import create_vault, unlock_vault

    kdf = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
    vault = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=kdf)
    vault.item_limit = None
    vault.create_web_login(
        urls=[{"url": "https://example.com", "match": "exact_origin"}],
        username="me",
        password="pw",
        label="Site",
        totp={"secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1", "digits": 6, "period": 30},
    )
    vault.totp_lock_enable("two-factor pass 1")
    vault.totp_lock_lock()
    for _ in range(5):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_lock_unlock("not the password")
    vault.lock()
    _restart()
    again = unlock_vault(tmp_path / "vault.json", MASTER)
    try:
        with pytest.raises(tl.TotpThrottled) as waited:
            again.totp_lock_unlock("two-factor pass 1")
        assert 0 < waited.value.retry_after <= 30
        _restart()
        _shift_clock(monkeypatch, 3_600)  # an hour later
        assert again.totp_lock_unlock("two-factor pass 1")["unlocked"] is True
        assert not store.store_path().exists()  # the success removed the record
    finally:
        again.lock()
