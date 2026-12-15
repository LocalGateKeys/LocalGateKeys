"""2FA lock: 2FA secrets behind a second password (docs/superpowers/specs/2026-12-02-totp-lock.md)."""
from __future__ import annotations

import base64
import copy
import json
import logging
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_app_typed import MASTER, env  # noqa: F401 - fixture

from localvault import cli_service
from localvault import totp_lock as tl
from localvault import vault_totp_lock as vtl
from localvault.api.result import ApiError, guarded
from localvault.app.home import HomeService
from localvault.app.secrets import SecretService
from localvault.browser_broker import BrowserBroker
from localvault.export import TOTP_LOCKED_LEFT_OUT, export_json
from localvault.item_history import diff as history_diff
from localvault.lgk_refs import RefError
from localvault.settings import AppSettings
from localvault.settings_ui import settings_candidate
from localvault.shell.login_form import draft_from_detail, totp_config
from localvault.sync.vault_bridge import _check_totp_record
from localvault.totp import generate_totp
from localvault.vault import VaultError, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
SECRET = "JBSWY3DPEHPK3PXP"
OTHER = "GEZDGNBVGY3TQOJQ"
TOTP = {"secret": SECRET, "algorithm": "SHA1", "digits": 6, "period": 30}
PASSWORD = "two-factor pass 1"
VECTORS = json.loads((Path(__file__).parent / "vectors" / "totp_lock" / "vectors.json").read_text("utf-8"))


@pytest.fixture(autouse=True)
def fast_lock(monkeypatch):
    """New lock records use the cheapest allowed Argon2id here (the vector test uses the real ones)."""
    monkeypatch.setattr(tl, "NEW_TIME_COST", 1)
    monkeypatch.setattr(tl, "NEW_MEMORY_KIB", 8192)
    monkeypatch.setattr(tl, "NEW_PARALLELISM", 1)
    vtl._reset_totp_throttle_for_tests()
    yield
    vtl._reset_totp_throttle_for_tests()


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    session.item_limit = None
    yield session
    session.lock()


def _login(session, label="Site", totp=TOTP, host="example.com"):
    return session.create_web_login(urls=[{"url": f"https://{host}", "match": "exact_origin"}], username="me",
                                    password="pw-" + label, label=label, totp=dict(totp) if totp else None)


def _entry(session, entry_id):
    return next(e for e in session._require_payload()["entries"] if e["id"] == entry_id)


def _dump(session) -> str:
    return json.dumps(session._require_payload())


# ------------------------------------------------------------------ crypto vectors
def test_vectors_reproduce_exactly() -> None:
    lock = VECTORS["totp"]["lock"]
    kek = tl.derive_kek(VECTORS["password"], lock)
    assert bytes(kek).hex() == VECTORS["kek_hex"]
    tk = tl.unwrap_tk(VECTORS["password"], lock)
    assert bytes(tk).hex() == VECTORS["tk_hex"]
    built = tl.build_lock(VECTORS["password"], bytearray.fromhex(VECTORS["tk_hex"]), lock["key_id"],
                          salt=base64.b64decode(lock["salt"]), nonce=bytes.fromhex(VECTORS["wrap_nonce_hex"]),
                          time_cost=lock["t"], memory_kib=lock["m"], parallelism=lock["p"], recovery=None)
    assert built == lock
    sealed = tl.seal_secret(tk, lock["key_id"], VECTORS["secret"], nonce=bytes.fromhex(VECTORS["seal_nonce_hex"]))
    assert sealed == VECTORS["totp"]["sealed"]
    assert tl.unseal_secret(tk, sealed) == VECTORS["secret"]
    plain = tl.plain_dict(VECTORS["totp"], tk)
    assert plain == {"secret": VECTORS["secret"], "algorithm": "SHA1", "digits": 6, "period": 30}
    assert generate_totp(plain["secret"], timestamp=59)[0] == VECTORS["code_at_59"]
    with pytest.raises(tl.TotpPasswordError):
        tl.unwrap_tk(VECTORS["wrong_password"], lock)


def test_shape_helpers_and_validation() -> None:
    sealed = VECTORS["totp"]
    assert tl.has_totp(sealed) and tl.is_sealed(sealed) and tl.has_totp(TOTP) and not tl.is_sealed(TOTP)
    assert not tl.has_totp({"secret": ""}) and not tl.has_totp(None)
    tl.check_totp_dict(sealed)
    _check_totp_record(copy.deepcopy(sealed))  # the sync normaliser accepts sealed + lock
    _check_totp_record(dict(TOTP))
    bad = [
        {**sealed, "secret": SECRET},  # both
        {k: v for k, v in sealed.items() if k != "lock"},  # sealed without its lock
        {**TOTP, "lock": sealed["lock"]},  # a lock without sealed
        {**sealed, "lock": {**sealed["lock"], "key_id": "ffffffffffffffff"}},  # key ids differ
        {**sealed, "lock": {**sealed["lock"], "m": 1024}},  # outside the allowed range
        {**sealed, "lock": {**sealed["lock"], "nested": {"a": 1}}},
        {**sealed, "sealed": "v2." + sealed["sealed"][3:]},
    ]
    for value in bad:
        with pytest.raises((VaultError, ValueError)):
            _check_totp_record(copy.deepcopy(value))


# ------------------------------------------------------------------ switching
def test_enable_seals_everywhere_and_disable_restores(vault) -> None:
    first = _login(vault, "First")
    vault.update_entry_fields(first, password="pw-new")  # a login history row holding the key
    gone = _login(vault, "Gone", {**TOTP, "secret": OTHER}, host="gone.example")
    vault.delete(gone)  # the trash holds a key
    item = vault.items.create_typed("app_login", "Game", {"app": "Steam", "totp": dict(TOTP)})
    vault.items.update_typed_item(item, payload={"username": "p1"})  # item history holds the key
    assert SECRET in _dump(vault) and OTHER in _dump(vault)

    result = vault.totp_lock_enable(PASSWORD, unlock_seconds=60)
    assert result["enabled"] and result["unlocked"] and result["unlock_seconds"] == 60 and result["sealed"] >= 4
    dumped = _dump(vault)
    assert SECRET not in dumped and OTHER not in dumped
    assert vault._read_prefs()["totp_lock"] == _entry(vault, first)["totp"]["lock"]
    sealed = _entry(vault, first)["totp"]
    assert set(sealed) == {"sealed", "lock", "algorithm", "digits", "period"}
    assert vault.totp_plain(sealed) == TOTP
    # Unlocked: codes work; locked: typed error.
    vault.totp_lock_lock()
    assert vault.totp_lock_status() == {"enabled": True, "unlocked": False, "unlock_seconds": 60,
                                        "remaining": None, "mixed": False, "shared_plain": 0,
                                        "shared_locked": 0, "recovery": True}
    assert re.fullmatch(r"([A-HJ-NP-Z2-9]{5}-){4}[A-HJ-NP-Z2-9]{5}", result["recovery_code"])
    assert result["recovery_code"] not in _dump(vault)
    with pytest.raises(tl.TotpLocked):
        vault.totp_plain(sealed)

    # Reopened from disk: still sealed, still on (derived from the data).
    path, vault_password = vault.path, MASTER
    vault.lock()
    from localvault.vault import unlock_vault

    again = unlock_vault(path, vault_password)
    try:
        assert again.totp_lock_enabled() and not again.totp_unlocked()
        assert SECRET not in _dump(again)
        result = again.totp_lock_disable(PASSWORD)
        assert result["enabled"] is False and result["left_sealed"] == 0 and result["opened"] >= 4
        dumped = _dump(again)
        assert '"sealed"' not in dumped and '"lock"' not in dumped and SECRET in dumped and OTHER in dumped
        assert _entry(again, first)["totp"] == TOTP
        assert "totp_lock" not in again._read_prefs()
    finally:
        again.lock()


def test_change_keeps_sealed_strings_and_forget_removes(vault) -> None:
    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    before = copy.deepcopy(_entry(vault, first)["totp"])
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_lock_change("wrong password!", "new 2fa password")
    result = vault.totp_lock_change(PASSWORD, "new 2fa password")
    assert result["relocked"] >= 1
    after = _entry(vault, first)["totp"]
    assert after["sealed"] == before["sealed"] and after["lock"] != before["lock"]
    assert after["lock"]["key_id"] == before["lock"]["key_id"]
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_lock_unlock(PASSWORD)
    vault.totp_lock_unlock("new 2fa password")
    assert vault.totp_plain(after)["secret"] == SECRET
    # Forgot: every sealed key goes, logins stay; the lock can then be turned off (it is off: no data, no pref).
    removed = vault.totp_lock_forget()
    assert removed["removed"] >= 1 and removed["enabled"] is False
    assert _entry(vault, first)["totp"] is None and _entry(vault, first)["password"] == "pw-Site"
    assert '"sealed"' not in _dump(vault)


def test_enable_refuses_master_short_and_twice(vault) -> None:
    _login(vault)
    with pytest.raises(VaultError):
        vault.totp_lock_enable(MASTER)
    with pytest.raises(VaultError):
        vault.totp_lock_enable("short")
    vault.totp_lock_enable(PASSWORD)
    with pytest.raises(VaultError):
        vault.totp_lock_enable("another 2fa password")


def test_switch_is_atomic(vault, monkeypatch) -> None:
    entry_id = _login(vault)
    before = copy.deepcopy(vault._require_payload())

    def broken_save(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(vault, "save", broken_save)
    with pytest.raises(OSError):
        vault.totp_lock_enable(PASSWORD)
    assert vault._require_payload() == before
    assert _entry(vault, entry_id)["totp"] == TOTP and not vault.totp_lock_enabled()
    monkeypatch.undo()
    vault.totp_lock_enable(PASSWORD)
    sealed_payload = copy.deepcopy(vault._require_payload())
    monkeypatch.setattr(vault, "save", broken_save)
    with pytest.raises(OSError):
        vault.totp_lock_disable(PASSWORD)
    assert vault._require_payload() == sealed_payload


def test_unlock_timer_expiry_and_vault_lock_wipe(vault) -> None:
    _login(vault)
    vault.totp_set_unlock_seconds(30)
    vault.totp_lock_enable(PASSWORD)
    assert vault._totp_timer is not None and 0 < vault.totp_lock_status()["remaining"] <= 30
    tk = vault._totp_tk
    vault._totp_unlocks[""].unlocked_at = time.monotonic() - 31  # the timer ran out
    assert vault.totp_unlocked() is False
    assert tk == bytearray(32) and vault._totp_tk is None and vault._totp_password is None
    vault.totp_set_unlock_seconds(0)  # until the vault locks
    vault.totp_lock_unlock(PASSWORD)
    assert vault.totp_lock_status()["remaining"] is None and vault.totp_unlocked()
    assert vault.totp_set_unlock_seconds(45) == 300  # anything else is the default
    vault.lock()
    assert vault._totp_tk is None and vault._totp_password is None


def test_throttle_after_five_wrong_tries(vault) -> None:
    _login(vault)
    vault.totp_lock_enable(PASSWORD)
    vault.totp_lock_lock()
    for _ in range(5):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_lock_unlock("not the password")
    with pytest.raises(tl.TotpThrottled) as waited:
        vault.totp_lock_unlock(PASSWORD)  # even the right one waits
    assert 0 < waited.value.retry_after <= 30
    vtl._reset_totp_throttle_for_tests()
    assert vault.totp_lock_unlock(PASSWORD)["unlocked"] is True


# ------------------------------------------------------------------ write paths
def test_new_secret_is_sealed_and_unchanged_one_keeps_its_text(vault) -> None:
    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    sealed = copy.deepcopy(_entry(vault, first)["totp"])
    # Another field edited with the sealed dict passed back: the exact sealed text stays (no field-merge change).
    vault.set_details(first, notes="hello", totp=copy.deepcopy(sealed))
    assert _entry(vault, first)["totp"] == sealed
    # The same key typed again (plain) keeps the sealed text too.
    vault.set_details(first, notes="hello", totp=dict(TOTP))
    assert _entry(vault, first)["totp"]["sealed"] == sealed["sealed"]
    # A new key is sealed under the same lock.
    second = _login(vault, "Second", {**TOTP, "secret": OTHER}, host="second.example")
    stored = _entry(vault, second)["totp"]
    assert tl.is_sealed(stored) and stored["lock"] == sealed["lock"] and OTHER not in _dump(vault)
    item = vault.items.create_typed("app_login", "Game", {"app": "Steam", "totp": dict(TOTP)})
    assert tl.is_sealed(vault.items.get_item(item, include_protected=True)["payload"]["totp"])
    # Locked: a new key cannot be stored; edits that keep the sealed key still save.
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpLocked):
        vault.set_details(first, totp={**TOTP, "secret": OTHER})
    vault.set_details(first, notes="changed while locked", totp=copy.deepcopy(sealed))
    assert _entry(vault, first)["totp"] == sealed and _entry(vault, first)["notes"] == "changed while locked"
    vault.set_details(first, notes="removed", totp=None)  # removing needs no password
    assert _entry(vault, first)["totp"] is None


def test_editor_keeps_a_sealed_key_out_of_the_text_field(vault) -> None:
    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    detail = vault.credential_detail(first)
    draft = draft_from_detail(detail, [])
    assert draft.totp_text == "" and draft.totp_kept is not None
    assert totp_config(draft) == _entry(vault, first)["totp"]
    assert "sealed" not in json.dumps(draft.totp_text)


def test_history_diff_reveal_needs_unlocked(vault) -> None:
    before = {"kind": "web", "totp": None}
    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    after = copy.deepcopy(_entry(vault, first))
    rows = history_diff(before, after, "web", reveal=True, opener=vault.totp_plain)
    assert {"field": "totp.secret", "before": None, "after": SECRET, "secret": True} in rows
    assert not any(row["field"].startswith("totp.lock") for row in rows)
    vault.totp_lock_lock()
    rows = history_diff(before, after, "web", reveal=True, opener=vault.totp_plain)
    assert SECRET not in json.dumps(rows) and not any(row["field"] == "totp.secret" for row in rows)
    assert {"field": "totp.sealed", "before": None, "after": "[protected]", "secret": True} in rows


# ------------------------------------------------------------------ locked surfaces
class _FakeBroker:
    """Just enough of BrowserBroker for ``_release_totp_browser``."""

    def __init__(self, session):
        self.session = session
        self.releases = 0
        self.settings = SimpleNamespace(totp_confirm=False)

    def _permission(self, request, origin, context, *, release=False, kind="login"):
        self.releases += bool(release)
        return SimpleNamespace(token="lease")

    def _travel_hidden(self):
        return frozenset()

    def reauthenticate(self, *_a):
        return True

    def _touch_secret(self):
        pass


def test_broker_returns_totp_locked_without_using_the_grant(vault) -> None:
    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    vault.totp_lock_lock()
    broker = _FakeBroker(vault)
    request = {"grant": "g", "entry_id": first}
    answer = BrowserBroker._release_totp_browser(broker, request, "https://example.com", {})
    assert answer == {"ok": False, "error": "totp_locked"} and broker.releases == 0
    vault.totp_lock_unlock(PASSWORD)
    answer = BrowserBroker._release_totp_browser(broker, request, "https://example.com", {})
    assert answer["ok"] is True and answer["code"].isdigit() and broker.releases == 1
    assert SECRET not in json.dumps(answer)


def test_cli_returns_totp_locked(vault) -> None:
    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    entry = vault.get_entry(first)
    vault.totp_lock_lock()
    with pytest.raises(RefError) as refused:
        cli_service._login_totp(entry, 59, vault)
    assert refused.value.code == "totp_locked"
    with pytest.raises(RefError):
        cli_service._login_totp(entry, 59, None)
    vault.totp_lock_unlock(PASSWORD)
    code, _left = cli_service._login_totp(entry, 59, vault)
    assert code == generate_totp(SECRET, timestamp=59)[0]


def test_export_leaves_locked_keys_out(vault, tmp_path) -> None:
    _login(vault)
    vault.items.create_typed("app_login", "Game", {"app": "Steam", "totp": dict(TOTP)})
    vault.totp_lock_enable(PASSWORD)
    vault.totp_lock_lock()
    summary = export_json(vault, tmp_path / "locked.json", include_totp=True)
    text = (tmp_path / "locked.json").read_text("utf-8")
    assert summary.left_out.get(TOTP_LOCKED_LEFT_OUT) == 2 and summary.totp_count == 0
    assert "sealed" not in text and SECRET not in text
    vault.totp_lock_unlock(PASSWORD)
    summary = export_json(vault, tmp_path / "open.json", include_totp=True)
    assert summary.totp_count == 2 and TOTP_LOCKED_LEFT_OUT not in summary.left_out
    assert SECRET in (tmp_path / "open.json").read_text("utf-8")


def test_app_codes_copy_and_detail_when_locked(env) -> None:  # noqa: F811
    typed, controller, port = env
    session = controller.session
    session.item_limit = None
    saved = typed.save(None, "app_login", {"title": "Game", "values": {"app": "Steam"},
                                           "protected": {"totp": SECRET}})
    ref = saved["ref"]
    session.totp_lock_enable(PASSWORD)
    session.totp_lock_lock()
    secrets = SecretService(controller, port)
    with pytest.raises(ApiError) as locked:
        secrets.totp(ref)
    assert locked.value.code == "totp_locked"
    with pytest.raises(ApiError) as locked:
        secrets.copy(ref, "totp")
    assert locked.value.code == "totp_locked"
    detail = typed.detail(ref)
    assert detail["has_totp"] is True and detail["totp_locked"] is True
    assert typed.open_edit(ref)["totp_sealed"] is True
    codes = HomeService(controller).codes()
    row = next(c for c in codes["codes"] if c["ref"]["id"] == ref["id"])
    assert row["totp_locked"] is True and row["has_totp"] is True and "code" not in row
    assert codes["totp_lock"]["enabled"] is True and codes["totp_lock"]["unlocked"] is False
    session.totp_lock_unlock(PASSWORD)
    assert len(secrets.totp(ref)["code"].replace(" ", "")) == 6
    row = next(c for c in HomeService(controller).codes()["codes"] if c["ref"]["id"] == ref["id"])
    assert "code" in row and "totp_locked" not in row
    assert typed.detail(ref)["totp_locked"] is False
    assert SECRET not in json.dumps(HomeService(controller).codes())


def test_page_calls_and_no_secret_in_answers_or_logs(env, caplog) -> None:  # noqa: F811
    from localvault.app.totp_lock_web import TotpLockService

    typed, controller, port = env
    controller.session.item_limit = None
    typed.save(None, "app_login", {"title": "Game", "values": {"app": "Steam"}, "protected": {"totp": SECRET}})
    service = TotpLockService(controller)
    caplog.set_level(logging.DEBUG)
    answers = [service.status()]
    with pytest.raises(ApiError) as same:
        service.enable(MASTER, 60)
    assert same.value.code == "invalid"
    with pytest.raises(ApiError):
        service.enable(PASSWORD, 45)  # not a choice
    answers.append(service.enable(PASSWORD, 60))
    assert controller.settings.totp_unlock_seconds == 60
    answers.append(service.lock())
    wrong = guarded(lambda: service.unlock("not the password"))()
    assert wrong == {"ok": False, "error": {"code": "totp_password", "message": wrong["error"]["message"]}}
    locked = guarded(lambda: SecretService(controller, port).totp(
        {"source": "typed", "id": controller.session.items.list_items()[0]["id"]}))()
    assert locked["error"]["code"] == "totp_locked"
    answers.append(service.unlock(PASSWORD))
    answers.append(service.set_unlock_seconds(3600))
    answers.append(service.change(PASSWORD, "new 2fa password"))
    answers.append(service.disable("new 2fa password"))
    text = json.dumps(answers) + caplog.text
    for value in (SECRET, PASSWORD, "new 2fa password", MASTER):
        assert value not in text
    assert answers[-1]["enabled"] is False


# ------------------------------------------------------------------ settings
def test_unlock_seconds_setting(tmp_path) -> None:
    assert AppSettings().totp_unlock_seconds == 300
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"version": 8, "totp_unlock_seconds": 45}), "utf-8")
    assert AppSettings.load(path).totp_unlock_seconds == 300
    for value in (30, 60, 300, 3600, 0):
        assert settings_candidate(AppSettings(), {"totp_unlock_seconds": value}).totp_unlock_seconds == value
    with pytest.raises(ValueError):
        settings_candidate(AppSettings(), {"totp_unlock_seconds": 45})


def test_locking_section_shows_the_row_and_timer_when_on() -> None:
    from localvault.shell.settings_sections import build_locking

    class Form:
        def __init__(self, state):
            self.app = SimpleNamespace(_settings_totp_lock_state=lambda: state,
                                       _settings_totp_lock_action=lambda *a: {"route": "totp_lock"})
            self.rows = []

        def choice(self, key, *_a):
            self.rows.append(("choice", key))

        def switch(self, key, *_a):
            self.rows.append(("switch", key))

        def button(self, title, description, label, command, **_k):
            self.rows.append(("button", command()["route"]))

    off = Form({"enabled": False})
    build_locking(off)
    assert ("button", "totp_lock") in off.rows and ("choice", "totp_unlock_seconds") not in off.rows
    on = Form({"enabled": True})
    build_locking(on)
    assert ("button", "totp_lock") in on.rows and ("choice", "totp_unlock_seconds") in on.rows


# ------------------------------------------------------------------ sync / transfer / waiting
def test_field_merge_sees_an_unchanged_sealed_key_as_unchanged() -> None:
    from test_sync_field_merge_units import entry, fm, rec

    sealed = copy.deepcopy(VECTORS["totp"])
    base = entry(100, totp=sealed)
    local = entry(110, totp=copy.deepcopy(sealed), notes="local note")
    remote = entry(120, totp=copy.deepcopy(sealed), password="p1")
    result = fm(base, local, remote)
    assert result is not None and not result.clash
    merged = rec(result)
    assert merged["totp"] == sealed and merged["notes"] == "local note" and merged["password"] == "p1"
    # One side changed the key (re-sealed), the other edited a note: the new sealed dict wins without a clash.
    resealed = {**sealed, "sealed": sealed["sealed"][:-8] + "AAAAAAA="}
    result = fm(base, entry(110, totp=copy.deepcopy(sealed), notes="n"), entry(120, totp=resealed))
    assert result is not None and not result.clash and rec(result)["totp"] == resealed


def test_transfer_package_opens_or_leaves_out(vault, tmp_path) -> None:
    from localvault.transfer import _open_sealed_totps

    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    payload = {"credentials": [copy.deepcopy(_entry(vault, first))], "items": []}
    vault.totp_lock_lock()
    assert _open_sealed_totps(vault, payload) == 1 and payload["credentials"][0]["totp"] is None
    vault.totp_lock_unlock(PASSWORD)
    payload = {"credentials": [copy.deepcopy(_entry(vault, first))], "items": []}
    assert _open_sealed_totps(vault, payload) == 0 and payload["credentials"][0]["totp"] == TOTP


def test_waiting_item_conversion_keeps_a_sealed_key(vault) -> None:
    from localvault.waiting_items import _convert_login_totp

    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    entry = copy.deepcopy(_entry(vault, first))
    assert _convert_login_totp(entry) is False and tl.is_sealed(entry["totp"])
    assert not any("otpauth" in str(row) for row in entry.get("custom_fields") or [])


def test_qr_duplicate_check_opens_only_when_unlocked(vault) -> None:
    from localvault.app.qr_accounts import _secret_of

    first = _login(vault)
    vault.totp_lock_enable(PASSWORD)
    sealed = _entry(vault, first)["totp"]
    assert _secret_of(sealed, vault) == SECRET
    vault.totp_lock_lock()
    assert _secret_of(sealed, vault) == ""  # locked: treated as different
    assert _secret_of(sealed) == "" and _secret_of(TOTP) == SECRET


# --- shared collections stay plain (spec section 2) ---------------------------------------------------------

def _shared_collection(session, name="Family"):
    import uuid

    from localvault.collections import CollectionService

    cid = CollectionService(session).create(name)
    CollectionService(session).set_shared_group(cid, str(uuid.uuid4()))
    return cid


def _item_totp(session, item_id):
    return session.items.get_item(item_id, include_protected=True)["payload"].get("totp")


def _item(session, item_id):
    return next(i for i in session._require_payload()["items"] if i["id"] == item_id)


MEMBER_SHARE_PASSWORD = "share 2fa password"


def _game(session, collection_ids=None, secret=SECRET, title="Game"):
    return session.items.create_typed("app_login", title, {"app": "Steam", "totp": {**TOTP, "secret": secret}},
                                      collection_ids=collection_ids or [])


def _share_lock(session, cid, secret=SECRET, title="Shared game"):
    """A typed item in ``cid`` sealed under a share lock made on "the owner's device" (as share sync delivers
    it to a member); returns ``(item_id, lock)``."""
    tk = tl.new_tk()
    lock = tl.build_lock(MEMBER_SHARE_PASSWORD, tk, tl.new_key_id(), recovery=tl.new_recovery_code())
    item = _game(session, [cid], secret, title)
    _item(session, item)["payload"]["totp"] = tl.sealed_dict({**TOTP, "secret": secret}, tk, lock)
    session.save()
    return item, lock


def test_web_logins_in_shared_collections_follow_the_personal_lock(vault) -> None:
    shared = _shared_collection(vault)
    in_share = _login(vault, "Shared")
    vault.items.set_entry_collections(in_share, [shared])
    item = _game(vault, [shared])
    own = _login(vault, "Own", {**TOTP, "secret": OTHER}, host="own.example")
    own_before = _entry(vault, own)["updated_at"]

    result = vault.totp_lock_enable(PASSWORD)
    # The web login never goes to share members: sealed with the personal lock.  The shared typed item stays
    # plain (its collection has no 2FA lock) and is counted.
    assert result["sealed"] == 2 and result["shared_plain"] == 1 and result["shared_locked"] == 0
    assert tl.is_sealed(_entry(vault, in_share)["totp"]) and _item_totp(vault, item) == TOTP
    assert vault.totp_lock_collection(_item(vault, item)) is None
    first_bump = _entry(vault, own)["updated_at"]
    assert first_bump >= own_before + 1

    # Saving: the login needs the personal lock open; the shared item stays plain, also while locked.
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpLocked):
        vault.set_details(in_share, notes="n", totp={**TOTP, "secret": OTHER})
    vault.items.update_typed_item(item, payload={"totp": {**TOTP, "secret": OTHER}})
    assert _item_totp(vault, item)["secret"] == OTHER
    # Moving the sealed login out of and into the share needs nothing: it stays personal.
    assert vault.items.set_entry_collections(in_share, [])
    assert vault.items.set_entry_collections(in_share, [shared])
    assert tl.is_sealed(_entry(vault, in_share)["totp"])

    vault.totp_lock_change(PASSWORD, "new 2fa password")
    assert not tl.is_sealed(_item_totp(vault, item)) and _entry(vault, own)["updated_at"] >= first_bump + 1
    revision = _item(vault, item)["revision"]
    vault.totp_lock_forget()
    assert _entry(vault, own)["totp"] is None and _entry(vault, in_share)["totp"] is None
    assert _item_totp(vault, item)["secret"] == OTHER and _item(vault, item)["revision"] == revision


def test_moving_a_sealed_item_into_a_shared_collection_without_a_lock(vault) -> None:
    shared = _shared_collection(vault)
    item = _game(vault)
    vault.totp_lock_enable(PASSWORD)
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpLocked):
        vault.items.update_typed_item(item, collection_ids=[shared])
    assert tl.is_sealed(_item_totp(vault, item)) and not _item(vault, item).get("collection_ids")
    vault.totp_lock_unlock(PASSWORD)
    vault.items.update_typed_item(item, collection_ids=[shared])
    assert _item_totp(vault, item) == TOTP and vault.totp_lock_status()["shared_plain"] == 1
    # And back out: sealed with the personal lock again.
    vault.items.update_typed_item(item, collection_ids=[])
    assert tl.is_sealed(_item_totp(vault, item))  # (its history copy from the share stays as it was there)


def test_sharing_a_collection_opens_its_sealed_items_not_its_logins(vault, monkeypatch) -> None:
    from localvault import licensing
    from localvault.collections import CollectionService
    from localvault.sync import share_group as sg

    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    cid = CollectionService(vault).create("Family")
    login = _login(vault)
    vault.items.set_entry_collections(login, [cid])
    item = _game(vault, [cid])
    vault.totp_lock_enable(PASSWORD)
    assert tl.is_sealed(_item_totp(vault, item))
    vault.totp_lock_lock()
    share = {"password": "correct horse battery staple 7!", "device": "Owner PC", "install_id": "install-owner",
             "_kdf_override": (1024, 1, 1)}
    with pytest.raises(tl.TotpLocked):
        sg.create_share_group(vault, cid, **share)
    assert CollectionService(vault).shared_group_id(cid) is None
    vault.totp_lock_unlock(PASSWORD)
    sg.create_share_group(vault, cid, **share)
    assert _item_totp(vault, item) == TOTP and tl.is_sealed(_entry(vault, login)["totp"])
    status = vault.totp_lock_status()
    assert status["shared_plain"] == 1 and status["enabled"] and vault.totp_share_owner(cid)
    assert vault.totp_share_lock_status(cid)["plain"] == 1


def _owned_share(vault, monkeypatch, name="Family"):
    from localvault import licensing
    from localvault.collections import CollectionService
    from localvault.sync import share_group as sg

    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    cid = CollectionService(vault).create(name)
    sg.create_share_group(vault, cid, password="correct horse battery staple 7!", device="Owner PC",
                          install_id="install-owner", _kdf_override=(1024, 1, 1))
    return cid


SHARE_PASSWORD = "family 2fa password"
WEB = "MFRGGZDFMZTWQ2LK"


def test_share_lock_owner_flow(vault, monkeypatch) -> None:
    from localvault import item_service

    cid = _owned_share(vault, monkeypatch)
    first = _game(vault, [cid])
    second = _game(vault, [cid], OTHER, "Second")
    login = _login(vault, "Web", {**TOTP, "secret": WEB}, host="web.example")
    vault.items.set_entry_collections(login, [cid])
    status = vault.totp_share_lock_status(cid)
    assert status["enabled"] is False and status["owner"] is True and status["plain"] == 2
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_share_lock_enable(cid, None)  # off: a password is needed
    with pytest.raises(VaultError):
        vault.totp_share_lock_enable(cid, MASTER)  # not the master password

    result = vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    code = result["recovery_code"]
    assert result["sealed"] == 2 and result["enabled"] and result["unlocked"] and result["plain"] == 0
    assert result["recovery"] is True and SECRET not in _dump(vault) and OTHER not in _dump(vault)
    assert _entry(vault, login)["totp"]["secret"] == WEB  # web logins are personal (personal lock off)
    share_lock = _item_totp(vault, first)["lock"]
    assert vault._read_prefs()["totp_share_locks"][cid] == share_lock
    personal = vault.totp_lock_status()
    assert personal["enabled"] is False and personal["shared_locked"] == 2 and personal["shared_plain"] == 0
    assert vault.totp_lock_collection(_item(vault, first)) == cid
    assert vault.totp_governed_items() == {first: cid, second: cid}

    # Locked: readers name the collection; unlock with its own password.
    vault.totp_share_lock_lock(cid)
    with pytest.raises(tl.TotpLocked) as locked:
        vault.totp_plain(_item_totp(vault, first))
    assert locked.value.collection_id == cid and locked.value.collection_name == "Family"
    assert tl.locked_state(vault, _item_totp(vault, first)) is True
    answer = guarded(lambda: vault.totp_plain(_item_totp(vault, first)))()
    assert answer["error"]["collection_id"] == cid and answer["error"]["code"] == "totp_locked"
    with pytest.raises(tl.TotpLocked):
        _game(vault, [cid], OTHER, "Third")  # a new key in a locked share needs it unlocked
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_share_lock_unlock(cid, PASSWORD)
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    assert vault.totp_plain(_item_totp(vault, second))["secret"] == OTHER
    third = _game(vault, [cid], OTHER, "Third")
    assert _item_totp(vault, third)["lock"] == share_lock

    # A plain key that arrived by sync is counted and sealed by "Lock them now" (no new recovery code).
    with item_service.sync_writes():
        vault.items.update_typed_item(third, payload={"totp": dict(TOTP)})
    assert vault.totp_share_lock_status(cid)["plain"] == 1
    rest = vault.totp_share_lock_enable(cid, None)
    assert rest["sealed"] == 1 and "recovery_code" not in rest and rest["plain"] == 0

    # Change keeps the recovery pair; the old password stops working.
    vault.totp_share_lock_change(cid, SHARE_PASSWORD, "family 2fa password 2")
    new_lock = _item_totp(vault, first)["lock"]
    assert new_lock["rsalt"] == share_lock["rsalt"] and new_lock["rwrapped"] == share_lock["rwrapped"]
    vault.totp_share_lock_lock(cid)
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    # Recover with the code.
    vault.totp_share_lock_recover(cid, code.lower().replace("-", " "), "family 2fa password 3")
    assert vault.totp_share_lock_status(cid)["unlocked"]
    vault.totp_share_lock_lock(cid)
    vault.totp_share_lock_unlock(cid, "family 2fa password 3")
    # Off: everything plain again, the pref dropped.
    off = vault.totp_share_lock_disable(cid, "family 2fa password 3")
    assert off["enabled"] is False and off["opened"] >= 3 and off["left_sealed"] == 0
    assert _item_totp(vault, first) == TOTP and "totp_share_locks" not in vault._read_prefs()


def test_personal_and_share_locks_never_touch_each_other(vault, monkeypatch) -> None:
    cid = _owned_share(vault, monkeypatch)
    shared_item = _game(vault, [cid])
    own_item = _game(vault, None, OTHER, "Own")
    login = _login(vault, "Web")
    vault.items.set_entry_collections(login, [cid])
    vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    share_sealed = copy.deepcopy(_item_totp(vault, shared_item))
    result = vault.totp_lock_enable(PASSWORD)
    assert result["sealed"] == 2 and _item_totp(vault, shared_item) == share_sealed
    personal_sealed = copy.deepcopy(_item_totp(vault, own_item))
    # "Lock 2FA now" locks every key; each unlocks with its own password.
    vault.totp_lock_lock()
    assert not vault.totp_share_lock_status(cid)["unlocked"] and not vault.totp_unlocked()
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_share_lock_unlock(cid, PASSWORD)
    vault.totp_lock_unlock(PASSWORD)
    assert vault.totp_share_lock_status(cid)["unlocked"] is False
    # Personal change / off / forget leave the share's keys alone, and the other way round.
    vault.totp_lock_change(PASSWORD, "new 2fa password")
    assert _item_totp(vault, shared_item) == share_sealed
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    vault.totp_share_lock_change(cid, SHARE_PASSWORD, "family 2fa password 2")
    assert _item_totp(vault, own_item)["sealed"] == personal_sealed["sealed"]
    assert _item_totp(vault, own_item)["lock"]["key_id"] == personal_sealed["lock"]["key_id"]
    vault.totp_lock_disable("new 2fa password")
    assert tl.is_sealed(_item_totp(vault, shared_item)) and _item_totp(vault, own_item)["secret"] == OTHER
    vault.totp_lock_enable("another 2fa password")
    vault.totp_lock_forget()
    assert tl.is_sealed(_item_totp(vault, shared_item)) and _entry(vault, login)["totp"] is None
    vault.totp_share_lock_disable(cid, "family 2fa password 2")
    assert _item_totp(vault, shared_item) == TOTP


def test_moves_between_personal_and_share_locks_reseal(vault, monkeypatch) -> None:
    cid = _owned_share(vault, monkeypatch)
    _game(vault, [cid], OTHER, "Anchor")
    vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    share_key = _item_totp(vault, vault.items.list_items()[0]["id"])["lock"]["key_id"]
    item = _game(vault)
    vault.totp_lock_enable(PASSWORD)
    personal_key = _item_totp(vault, item)["lock"]["key_id"]
    # Into the share: needs both keys.
    vault.totp_share_lock_lock(cid)
    with pytest.raises(tl.TotpLocked):
        vault.items.update_typed_item(item, collection_ids=[cid])
    assert _item_totp(vault, item)["lock"]["key_id"] == personal_key
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    vault.items.update_typed_item(item, collection_ids=[cid])
    assert _item_totp(vault, item)["lock"]["key_id"] == share_key
    assert vault.totp_plain(_item_totp(vault, item)) == TOTP
    # Back out: personal again (needs the share key to open and the personal key to seal).
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpLocked):
        vault.items.update_typed_item(item, collection_ids=[])
    vault.totp_lock_unlock(PASSWORD)
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    vault.items.update_typed_item(item, collection_ids=[])
    assert _item_totp(vault, item)["lock"]["key_id"] == personal_key and SECRET not in _dump(vault)


def test_member_unlocks_but_cannot_manage_a_share_lock(vault) -> None:
    shared = _shared_collection(vault)  # shared by someone else: this device is not the owner
    item, lock = _share_lock(vault, shared)
    status = vault.totp_share_lock_status(shared)
    assert status["enabled"] and not status["owner"] and not status["unlocked"] and status["recovery"]
    assert vault.totp_lock_enabled() is False and vault.totp_lock_status()["shared_locked"] == 1
    for call in (lambda: vault.totp_share_lock_enable(shared, "a new 2fa password"),
                 lambda: vault.totp_share_lock_disable(shared, MEMBER_SHARE_PASSWORD),
                 lambda: vault.totp_share_lock_change(shared, MEMBER_SHARE_PASSWORD, "a new 2fa password"),
                 lambda: vault.totp_share_lock_recover(shared, tl.new_recovery_code(), "a new 2fa password"),
                 lambda: vault.totp_share_lock_new_recovery_code(shared)):
        with pytest.raises(tl.TotpShareOwner):
            call()
    assert guarded(lambda: vault.totp_share_lock_new_recovery_code(shared))()["error"]["code"] == "totp_share_owner"
    vault.totp_share_lock_unlock(shared, MEMBER_SHARE_PASSWORD)
    assert vault.totp_plain(_item_totp(vault, item)) == TOTP
    # A member's new key in the locked share is sealed under it; personal lock on/off never touches it.
    other = _game(vault, [shared], OTHER, "Member's")
    assert _item_totp(vault, other)["lock"] == lock
    vault.totp_lock_enable(PASSWORD)
    assert _item_totp(vault, other)["lock"] == lock
    vault.totp_share_lock_lock(shared)
    assert vault.totp_unlocked() and not vault.totp_share_lock_status(shared)["unlocked"]


def test_governing_lock_is_the_lowest_shared_collection_with_a_lock() -> None:
    tk_a, tk_b, tk_p = tl.new_tk(), tl.new_tk(), tl.new_tk()
    lock_a = tl.build_lock("a 2fa password", tk_a, "a" * 16, recovery=None)
    lock_b = tl.build_lock("b 2fa password", tk_b, "b" * 16, recovery=None)
    lock_p = tl.build_lock("personal 2fa password", tk_p, "e" * 16, recovery=None)

    def item(ids, totp):
        return {"id": str(len(ids)), "kind": "app_login", "collection_ids": ids, "payload": {"totp": totp}}

    sealed_a = tl.sealed_dict(TOTP, tk_a, lock_a)
    sealed_b = tl.sealed_dict(TOTP, tk_b, lock_b)
    sealed_p = tl.sealed_dict(TOTP, tk_p, lock_p)
    payload = {"collections": [{"id": c, "shared_group_id": "g" + c} for c in "abcdf"] + [{"id": "p"}],
               "items": [item(["a", "b"], sealed_a), item(["b"], sealed_b), item(["a"], sealed_a),
                         item(["a", "b"], dict(TOTP)), item(["c"], dict(TOTP)), item(["p"], sealed_p),
                         item(["b"], copy.deepcopy(sealed_p)), item(["d", "b"], copy.deepcopy(sealed_b)),
                         item(["c"], copy.deepcopy(sealed_p))],
               "entries": [{"id": "w", "kind": "web", "collection_ids": ["a"], "totp": sealed_b}]}
    gov = vtl._compute_gov(payload, {}, frozenset(), "e" * 16)
    # Only items whose shared collections are exactly {C} count, the personal key id never: "b" stays kB (the
    # personal-sealed item there is ignored); "d" holds only a kB item that is also in "b": no lock (H3); "c"
    # holds a plain code and a personal-sealed one: no lock.
    assert gov.locks == {"a": lock_a, "b": lock_b}
    scopes = [gov.scope(record) for record in payload["items"]]
    assert scopes == ["a", "b", "a", "a", None, vtl.PERSONAL, "b", "b", None]
    assert gov.scope(payload["entries"][0]) == vtl.PERSONAL  # a web login is always personal
    assert vtl._compute_gov(payload, {}).locks["c"] == lock_p  # without the personal key id it would count
    # The pref: "on" only while nothing in C has a 2FA key; a plain code makes it stale; it never picks the key.
    lock_f = tl.build_lock("f 2fa password", tl.new_tk(), "f" * 16, recovery=None)
    lock_c = tl.build_lock("c 2fa password", tl.new_tk(), "c" * 16, recovery=None)
    with_prefs = vtl._compute_gov(payload, {"f": lock_f, "c": lock_c, "b": lock_c}, frozenset(), "e" * 16)
    assert with_prefs.locks["f"] == lock_f and "c" not in with_prefs.locks and with_prefs.stale == {"c"}
    assert with_prefs.locks["b"] == lock_b
    other_b = tl.build_lock("b 2fa password 2", tk_b, "b" * 16, recovery=None)
    payload["items"].append(item(["b"], {**sealed_b, "lock": other_b}))
    assert vtl._compute_gov(payload, {"b": other_b}, frozenset(), "e" * 16).locks["b"] == other_b  # tie: pref
    smallest = min((lock_b, other_b), key=lambda lock: lock["wrapped"])
    assert vtl._compute_gov(payload, {}, frozenset(), "e" * 16).locks["b"] == smallest
    # A collection being shared counts as unlocked.
    assert vtl._compute_gov(payload, {}, frozenset({"a"}), "e" * 16).scope(payload["items"][0]) == "b"


def test_sealed_shared_item_syncs_to_a_member_who_unlocks_it(tmp_path, monkeypatch) -> None:
    from test_backup_shares import PW, Share

    from localvault import licensing

    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    share = Share(tmp_path)
    owner = share.owner
    owner.item_limit = None
    item = _game(owner, [share.cid])
    owner.totp_share_lock_enable(share.cid, SHARE_PASSWORD)
    sealed = copy.deepcopy(_item_totp(owner, item))
    share.run(owner)
    member = share.member("Member PC", PW)
    try:
        share.run(owner)
        share.run(member, "install-Member PC")
        got = _item_totp(member, item)
        assert got == sealed and SECRET not in _dump(member)
        status = member.totp_share_lock_status(share.cid)
        assert status["enabled"] and not status["owner"] and not status["unlocked"]
        with pytest.raises(tl.TotpLocked):
            member.totp_plain(got)
        member.totp_share_lock_unlock(share.cid, SHARE_PASSWORD)
        assert member.totp_plain(got) == TOTP
        assert member.totp_lock_status()["enabled"] is False  # the member's personal lock is not involved
    finally:
        member.lock()
        owner.lock()


def test_shared_collection_ids_helper() -> None:
    payload = {"collections": [{"id": "a", "shared_group_id": "g"}, {"id": "b"}],
               "collection_links": {"c": {"mode": "read", "role": "member"}},
               "share_groups": {"g2": {"collection_id": "d"}}}
    assert tl.shared_collection_ids(payload) == {"a", "c", "d"}
    assert tl.in_shared({"collection_ids": ["b", "c"]}, tl.shared_collection_ids(payload))
    assert not tl.in_shared({"collection_ids": ["b"]}, tl.shared_collection_ids(payload))
    assert not tl.in_shared({}, frozenset({"a"}))


# --- review fixes: current lock, stale pref, foreign keys, master check, read bounds -----------------------

def _foreign(password, secret=SECRET):
    """A sealed dict made on "another device" with its own TK, key id and password."""
    tk = tl.new_tk()
    lock = tl.build_lock(password, tk, tl.new_key_id(), recovery=tl.new_recovery_code())
    return tl.sealed_dict({**TOTP, "secret": secret}, tk, lock), lock


def test_sealed_dicts_in_shared_collections_never_count(vault) -> None:
    shared = _shared_collection(vault)
    foreign, foreign_lock = _foreign("other 2fa password")
    # Only sealed typed items in a shared collection (that collection's lock): the personal lock is not on.
    games = [_game(vault, [shared], SECRET, f"Shared {n}") for n in range(2)]
    for game in games:
        _item(vault, game)["payload"]["totp"] = copy.deepcopy(foreign)
    vault.save()
    assert vault.totp_lock_enabled() is False and vault._totp_current_lock() is None

    own = _login(vault, "Own", host="own.example")
    vault.totp_lock_enable(PASSWORD)
    own_key = _entry(vault, own)["totp"]["lock"]["key_id"]
    status = vault.totp_lock_status()
    assert status["mixed"] is False and status["shared_plain"] == 0 and status["shared_locked"] == 2
    # Two shared dicts under another key do not outvote the one live own dict, with or without the pref.
    assert vault._totp_current_lock()["key_id"] == own_key
    vault._commit_prefs({vtl.TOTP_LOCK_PREF: None})
    assert vault._totp_current_lock()["key_id"] == own_key and foreign_lock["key_id"] not in vault._totp_live_key_ids()


def test_current_lock_is_the_pref_while_live_else_the_most_used_key(vault) -> None:
    first = _login(vault, "First")
    vault.totp_lock_enable(PASSWORD)
    own_lock = copy.deepcopy(_entry(vault, first)["totp"]["lock"])
    foreign, foreign_lock = _foreign("other 2fa password")
    for n in range(2):
        login = _login(vault, f"Other {n}", None, host=f"o{n}.example")
        _entry(vault, login)["totp"] = copy.deepcopy(foreign)
    vault.save()
    assert vault._totp_current_lock() == own_lock  # the pref's key id is still live
    assert vault.totp_lock_status()["mixed"] is True
    _entry(vault, first)["totp"] = None  # the pref's key id is gone from the live dicts
    vault.save()
    assert vault._totp_current_lock() == foreign_lock


def test_stale_pref_after_a_password_change_elsewhere(vault) -> None:
    first = _login(vault, "First")
    second = _login(vault, "Second", {**TOTP, "secret": OTHER}, host="second.example")
    vault.totp_lock_enable(PASSWORD)
    old_lock = copy.deepcopy(vault._read_prefs()[vtl.TOTP_LOCK_PREF])
    # Another device changed the 2FA password: same TK and key id, new lock on every dict; this pref is stale.
    tk = bytearray(vault._totp_tk)
    new_lock = tl.build_lock("changed elsewhere 1", tk, old_lock["key_id"], recovery=old_lock)
    for entry_id in (first, second):
        _entry(vault, entry_id)["totp"]["lock"] = copy.deepcopy(new_lock)
    vault.save()
    vault.totp_lock_lock()
    assert vault.totp_lock_unlock("changed elsewhere 1")["unlocked"] is True
    assert vault._read_prefs()[vtl.TOTP_LOCK_PREF] == new_lock  # the pref follows the lock that opened
    third = _login(vault, "Third", host="third.example")
    assert _entry(vault, third)["totp"]["lock"] == new_lock  # new seals use it
    vault.totp_lock_lock()
    # Change and turn off also try every lock of the key id.
    vault._commit_prefs({vtl.TOTP_LOCK_PREF: old_lock})  # stale again
    vault.totp_lock_change("changed elsewhere 1", "third 2fa password")
    vault.totp_lock_lock()
    result = vault.totp_lock_disable("third 2fa password")
    assert result["left_sealed"] == 0 and _entry(vault, first)["totp"] == TOTP


def test_same_as_master_check_is_throttled(vault) -> None:
    _login(vault)
    vault.totp_lock_enable(PASSWORD)  # the check on turn on is the first of five free tries
    for _ in range(4):
        with pytest.raises(VaultError) as refused:
            vault.totp_lock_change(PASSWORD, MASTER)  # a right old password does not reset this count
        assert not isinstance(refused.value, tl.TotpThrottled)
    with pytest.raises(tl.TotpThrottled):
        vault.totp_lock_change(PASSWORD, MASTER)
    with pytest.raises(tl.TotpThrottled):
        vault.totp_lock_change(PASSWORD, "a fine new 2fa password")


def test_other_key_ids_open_in_the_background_never_per_row(vault, monkeypatch) -> None:
    import threading

    from localvault.secret_text import SecretText

    own = _login(vault, "Own")
    vault.totp_lock_enable(PASSWORD)
    foreign, _lock = _foreign("other 2fa password")
    same_password, lock2 = _foreign(PASSWORD, OTHER)
    refused_login = _login(vault, "Foreign", None, host="foreign.example")
    _entry(vault, refused_login)["totp"] = copy.deepcopy(foreign)
    opened_login = _login(vault, "Foreign 2", None, host="foreign2.example")
    _entry(vault, opened_login)["totp"] = copy.deepcopy(same_password)
    vault.save()
    vault.totp_lock_lock()

    calls = []
    real = tl.unwrap_tk

    def counting(password, lock):
        free = []

        def probe_lock():
            got = vault._state_lock.acquire(timeout=2)
            if got:
                vault._state_lock.release()
            free.append(got)

        probe = threading.Thread(target=probe_lock)
        probe.start()
        probe.join()
        calls.append((lock["key_id"], threading.current_thread() is threading.main_thread(), free[0]))
        return real(password, lock)

    monkeypatch.setattr(tl, "unwrap_tk", counting)
    vault.totp_lock_unlock(PASSWORD)
    vault._totp_wait_background()
    assert len(calls) == 3 and calls[0][1] is True  # the entered password, on the caller's thread
    assert all(not on_main and free for _kid, on_main, free in calls[1:])  # others: background, lock not held
    calls.clear()
    assert vault.totp_plain(_entry(vault, opened_login)["totp"])["secret"] == OTHER
    for _ in range(3):
        with pytest.raises(tl.TotpLocked):
            vault.totp_plain(_entry(vault, refused_login)["totp"])
        assert tl.locked_state(vault, _entry(vault, refused_login)["totp"]) is True
        assert tl.locked_state(vault, _entry(vault, opened_login)["totp"]) is False
        assert tl.locked_state(vault, _entry(vault, own)["totp"]) is False
    assert calls == []  # refused key id remembered; rows and reads never run Argon2
    # A background result that finishes after a wipe is thrown away.
    stale = vault._totp_unlocks[""]
    vault.totp_lock_lock()
    vault.totp_lock_unlock(PASSWORD)
    vault._totp_wait_background()
    current = vault._totp_unlocks[""]
    current.others.pop(lock2["key_id"], None)
    vault._totp_open_others("", stale, [(lock2["key_id"], lock2)], SecretText.from_str(PASSWORD))
    assert lock2["key_id"] not in current.others


def test_current_lock_tie_rules_and_stale_pref(vault) -> None:
    first = _login(vault, "First")
    second = _login(vault, "Second", {**TOTP, "secret": OTHER}, host="second.example")
    vault.totp_lock_enable(PASSWORD)
    pref = copy.deepcopy(vault._read_prefs()[vtl.TOTP_LOCK_PREF])
    tk = bytearray(vault._totp_tk)
    newer = tl.build_lock("changed elsewhere 1", tk, pref["key_id"], recovery=pref)
    # One dict each: the tie goes to the pref's lock.
    _entry(vault, second)["totp"]["lock"] = copy.deepcopy(newer)
    vault.save()
    assert vault._totp_current_lock() == pref
    # No pref: the smaller ``wrapped`` wins the tie.
    vault._commit_prefs({vtl.TOTP_LOCK_PREF: None})
    assert vault._totp_current_lock() == min((pref, newer), key=lambda lock: lock["wrapped"])
    vault._commit_prefs({vtl.TOTP_LOCK_PREF: pref})
    # Every dict carries the newer lock: it is current, the old password stops working, the pref follows.
    _entry(vault, first)["totp"]["lock"] = copy.deepcopy(newer)
    vault.save()
    assert vault._totp_current_lock() == newer
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_lock_unlock(PASSWORD)  # the pref's own lock still opens with it, but no live dict has it
    vault.totp_lock_unlock("changed elsewhere 1")
    assert vault._read_prefs()[vtl.TOTP_LOCK_PREF] == newer


def test_most_common_key_id_tie_goes_to_the_lower(vault) -> None:
    a, _la = _foreign("first other password")
    b, _lb = _foreign("second other password")
    for n, value in enumerate((a, b)):
        login = _login(vault, f"L{n}", None, host=f"l{n}.example")
        _entry(vault, login)["totp"] = copy.deepcopy(value)
    vault.save()
    assert vault._totp_current_lock()["key_id"] == min(a["lock"]["key_id"], b["lock"]["key_id"])


def test_lenient_sealing_and_left_plain(vault) -> None:
    odd = _login(vault, "Odd", None, host="odd.example")
    _entry(vault, odd)["totp"] = {**TOTP, "secret": "abc-def 1="}  # not Base32 ("1"), compactable
    alien = _login(vault, "Alien", None, host="alien.example")
    _entry(vault, alien)["totp"] = {**TOTP, "secret": "ключ"}  # not ASCII: stays plain
    huge = _login(vault, "Huge", None, host="huge.example")
    _entry(vault, huge)["totp"] = {**TOTP, "secret": "1" * 3001}
    vault.save()
    result = vault.totp_lock_enable(PASSWORD)
    assert result["left_plain"] == 2 and result["mixed"] is True
    assert vault.totp_plain(_entry(vault, odd)["totp"])["secret"] == "ABCDEF1"
    assert not tl.is_sealed(_entry(vault, alien)["totp"]) and _entry(vault, huge)["totp"]["secret"] == "1" * 3001
    assert tl.lenient_secret("a" * 3000) == "A" * 3000 and tl.lenient_secret("a" * 3001) is None
    assert tl.lenient_secret(" - = ") is None


def test_left_sealed_counts_live_non_shared_dicts(vault) -> None:
    shared = _shared_collection(vault)
    own = _login(vault, "Own")
    vault.totp_lock_enable(PASSWORD)
    foreign, _lock = _foreign("other 2fa password")
    kept = _login(vault, "Kept", None, host="kept.example")
    _entry(vault, kept)["totp"] = copy.deepcopy(foreign)
    in_share = _game(vault, [shared], SECRET, "In share")
    _item(vault, in_share)["payload"]["totp"] = copy.deepcopy(_foreign("third 2fa password")[0])
    gone = _login(vault, "Gone", None, host="gone.example")
    _entry(vault, gone)["totp"] = copy.deepcopy(foreign)
    vault.save()
    vault.delete(gone)  # its trash copy stays sealed too, but is not counted
    result = vault.totp_lock_disable(PASSWORD)
    assert result["left_sealed"] == 1 and _entry(vault, own)["totp"] == TOTP
    assert result["shared_plain"] == 0 and result["shared_locked"] == 1  # the share's own lock


def test_copies_decide_shared_by_their_own_collections() -> None:
    gov = vtl._Gov(frozenset({"s"}), {})
    payload = {"trash": [{"entry": {"kind": "app_login", "collection_ids": ["s"], "payload": {"totp": dict(TOTP)},
                                    "history": [{"kind": "app_login", "collection_ids": [],
                                                 "payload": {"totp": dict(TOTP)}}]}},
                         {"entry": {"kind": "web", "collection_ids": ["s"], "totp": dict(TOTP)}}]}
    seen = []

    def note(totp, scope):
        seen.append(scope)
        return totp

    vtl._walk_totp(payload, note, gov)
    assert seen == [None, vtl.PERSONAL, vtl.PERSONAL]


def test_read_bounds() -> None:
    lock = VECTORS["totp"]["lock"]
    tl.validate_lock({**lock, "t": 6, "m": 65536})
    tl.validate_lock({**lock, "t": 1, "m": 8192})
    for bad in ({"t": 7}, {"t": 0}, {"m": 65537}, {"m": 8191}, {"p": 9}):
        with pytest.raises(tl.TotpLockFormatError):
            tl.validate_lock({**lock, **bad})
    key_id = lock["key_id"]

    def sealed(blob_bytes):
        return f"v1.{key_id}." + base64.b64encode(bytes(blob_bytes)).decode()

    tl.parse_sealed(sealed(29))
    tl.parse_sealed(sealed(3050))
    for size in (28, 3060):  # too short; over 4096 characters
        with pytest.raises(tl.TotpLockFormatError):
            tl.parse_sealed(sealed(size))
    # Strict canonical Base64: non-zero spare bits are refused (sealed, salt, wrapped).
    canonical = sealed(29)
    assert canonical.endswith("A=")
    with pytest.raises(tl.TotpLockFormatError):
        tl.parse_sealed(canonical[:-2] + "B=")
    salt = base64.b64encode(bytes(16)).decode()
    assert salt.endswith("A==")
    tl.validate_lock({**lock, "salt": salt})
    for name, value in (("salt", salt[:-3] + "B=="), ("wrapped", lock["wrapped"] + "A")):
        with pytest.raises(tl.TotpLockFormatError):
            tl.validate_lock({**lock, name: value})


# --- recovery code (spec section 7) ---------------------------------------------------------------------------

def test_recovery_vector() -> None:
    rec = VECTORS["recovery"]
    lock = rec["lock"]
    assert tl.validate_lock(lock) == lock and tl.has_recovery(lock)
    assert tl.normalize_recovery_code(rec["recovery_code_typed"]) == rec["normalized"].encode("ascii")
    rkek = tl.derive_rkek(rec["recovery_code"], lock)
    assert bytes(rkek).hex() == rec["rkek_hex"]
    tk = bytearray.fromhex(VECTORS["tk_hex"])
    assert tl.unwrap_with_recovery(rec["recovery_code_typed"], lock) == tk
    assert tl.unwrap_tk(VECTORS["password"], lock) == tk  # the password still opens it
    built = tl.build_lock(VECTORS["password"], tk, lock["key_id"], recovery=rec["recovery_code"],
                          salt=base64.b64decode(lock["salt"]), nonce=bytes.fromhex(VECTORS["wrap_nonce_hex"]),
                          time_cost=lock["t"], memory_kib=lock["m"], parallelism=lock["p"],
                          rsalt=base64.b64decode(lock["rsalt"]), rnonce=bytes.fromhex(rec["rwrap_nonce_hex"]))
    assert built == lock
    for bad in rec["malformed_codes"]:
        with pytest.raises(tl.TotpRecoveryFormatError):
            tl.unwrap_with_recovery(bad, lock)
    with pytest.raises(tl.TotpRecoveryFormatError):
        tl.check_recovery_code("Ä" * 25)
    with pytest.raises(tl.TotpRecoveryFormatError):
        tl.check_recovery_code("A" * 201)
    with pytest.raises(tl.TotpPasswordError):
        tl.unwrap_with_recovery(rec["wrong_code"], lock)
    with pytest.raises(tl.TotpNoRecovery):
        tl.unwrap_with_recovery(rec["recovery_code"], VECTORS["totp"]["lock"])
    short = base64.b64encode(base64.b64decode(lock["rwrapped"])[:59]).decode()
    rejected = [{k: v for k, v in lock.items() if k != "rwrapped"}, {k: v for k, v in lock.items() if k != "rsalt"},
                {**lock, "rwrapped": short}]
    assert len(rejected) == len(rec["rejected_locks"])
    for bad_lock in rejected:
        with pytest.raises(tl.TotpLockFormatError):
            tl.validate_lock(bad_lock)
    code = tl.new_recovery_code()
    assert len(code) == 29 and set(code.replace("-", "")) <= set(tl.RECOVERY_ALPHABET)


def test_recover_and_new_recovery_code(vault) -> None:
    login = _login(vault)
    code = vault.totp_lock_enable(PASSWORD)["recovery_code"]
    pair = tl.recovery_pair(_entry(vault, login)["totp"]["lock"])
    vault.totp_lock_lock()
    # A malformed code never counts; a wrong one counts in the same throttle as wrong passwords.
    for _ in range(8):
        with pytest.raises(tl.TotpRecoveryFormatError):
            vault.totp_lock_recover("ABCDE", "new 2fa password")
    for _ in range(3):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_lock_recover(VECTORS["recovery"]["wrong_code"], "new 2fa password")
    for _ in range(2):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_lock_unlock("not the password")
    with pytest.raises(tl.TotpThrottled):
        vault.totp_lock_recover(code, "new 2fa password")
    vtl._reset_totp_throttle_for_tests()
    with pytest.raises(VaultError):
        vault.totp_lock_recover(code, MASTER)  # the new password follows the same rules
    result = vault.totp_lock_recover(code, "new 2fa password")
    assert result["unlocked"] and result["relocked"] >= 1 and result["recovery"]
    assert tl.recovery_pair(_entry(vault, login)["totp"]["lock"]) == pair  # the same code still works
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_lock_unlock(PASSWORD)
    vault.totp_lock_unlock("new 2fa password")
    # A new code needs the key open and replaces the old one.
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpLocked):
        vault.totp_lock_new_recovery_code()
    vault.totp_lock_unlock("new 2fa password")
    fresh = vault.totp_lock_new_recovery_code()
    assert fresh["recovery_code"] != code and fresh["relocked"] >= 1 and fresh["recovery"]
    assert tl.recovery_pair(_entry(vault, login)["totp"]["lock"]) != pair
    assert vault._read_prefs()["totp_lock"] == _entry(vault, login)["totp"]["lock"]
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_lock_recover(code, "third 2fa password")
    vault.totp_lock_recover(fresh["recovery_code"], "third 2fa password")
    assert vault.totp_plain(_entry(vault, login)["totp"]) == TOTP


def test_a_lock_without_recovery_says_so(vault) -> None:
    login = _login(vault)
    tk = tl.new_tk()
    lock = tl.build_lock(PASSWORD, tk, tl.new_key_id(), recovery=None)  # an older device's lock
    _entry(vault, login)["totp"] = tl.sealed_dict(TOTP, tk, lock)
    vault._commit_prefs({vtl.TOTP_LOCK_PREF: lock})
    assert vault.totp_lock_status()["recovery"] is False
    with pytest.raises(tl.TotpNoRecovery):
        vault.totp_lock_recover(tl.new_recovery_code(), "new 2fa password")
    answer = guarded(lambda: vault.totp_lock_recover(tl.new_recovery_code(), "new 2fa password"))()
    assert answer["error"]["code"] == "totp_no_recovery"
    malformed = guarded(lambda: vault.totp_lock_recover("x", "new 2fa password"))()
    assert malformed["error"]["code"] == "totp_recovery_format"
    vault.totp_lock_unlock(PASSWORD)
    code = vault.totp_lock_new_recovery_code()["recovery_code"]
    assert vault.totp_lock_status()["recovery"] is True
    vault.totp_lock_lock()
    vault.totp_lock_recover(code, "new 2fa password")


def test_share_lock_page_fields(env, monkeypatch) -> None:  # noqa: F811
    from localvault import licensing
    from localvault.app.collection_share import _totp_share_lock
    from localvault.app.totp_lock_web import TotpLockService
    from localvault.collections import CollectionService
    from localvault.sync import share_group as sg

    typed, controller, port = env
    session = controller.session
    session.item_limit = None
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    cid = CollectionService(session).create("Family")
    sg.create_share_group(session, cid, password="correct horse battery staple 7!", device="Owner PC",
                          install_id="install-owner", _kdf_override=(1024, 1, 1))
    item = _game(session, [cid])
    ref = {"source": "typed", "id": item}
    service = TotpLockService(controller)
    assert guarded(lambda: service.share_enable(cid, None))()["error"]["code"] == "totp_password"
    on = service.share_enable(cid, SHARE_PASSWORD)
    assert on["owner"] is True and on["recovery_code"] and on["enabled"]
    page = _totp_share_lock(session, {"id": cid, "name": "Family"})
    assert page["route"] == {"route": "totp_share_lock", "params": {"collection_id": cid, "name": "Family"}}
    service.share_lock(cid)
    detail = typed.detail(ref)
    assert detail["totp_locked"] is True and detail["totp_lock_collection"] == cid
    assert detail["totp_lock_collection_name"] == "Family"
    code_row = next(c for c in HomeService(controller).codes()["codes"] if c["ref"]["id"] == item)
    assert code_row["totp_lock_collection"] == cid and code_row["totp_locked"] is True
    secrets = SecretService(controller, port)
    for call in (lambda: secrets.totp(ref), lambda: secrets.copy(ref, "totp")):
        answer = guarded(call)()
        assert answer["error"]["code"] == "totp_locked" and answer["error"]["collection_id"] == cid
        assert answer["error"]["collection_name"] == "Family"
    unlocked = service.share_unlock(cid, SHARE_PASSWORD)
    assert unlocked["unlocked"] and len(secrets.totp(ref)["code"].replace(" ", "")) == 6
    # The personal lock's own locked error carries no collection.
    session.totp_lock_enable(PASSWORD)
    own = _game(session, None, OTHER, "Own")
    session.totp_lock_lock()
    answer = guarded(lambda: secrets.totp({"source": "typed", "id": own}))()
    assert answer["error"]["code"] == "totp_locked" and "collection_id" not in answer["error"]


def test_change_and_recover_keep_the_lock_parameters(vault, monkeypatch) -> None:
    # Made with t=1, m=8192, p=1 (the fixture); later the app's defaults are higher.  RKEK was derived with the
    # lock's own t / m / p, so change and recover must keep them or the recovery code stops working.
    login = _login(vault)
    code = vault.totp_lock_enable(PASSWORD)["recovery_code"]
    made = _entry(vault, login)["totp"]["lock"]
    assert (made["t"], made["m"], made["p"]) == (1, 8192, 1)
    monkeypatch.setattr(tl, "NEW_TIME_COST", 2)
    monkeypatch.setattr(tl, "NEW_MEMORY_KIB", 16384)
    monkeypatch.setattr(tl, "NEW_PARALLELISM", 2)
    vault.totp_lock_change(PASSWORD, "new 2fa password")
    changed = _entry(vault, login)["totp"]["lock"]
    assert (changed["t"], changed["m"], changed["p"]) == (1, 8192, 1) and changed["salt"] != made["salt"]
    assert tl.recovery_pair(changed) == tl.recovery_pair(made)
    vault.totp_lock_lock()
    vault.totp_lock_recover(code, "third 2fa password")
    recovered = _entry(vault, login)["totp"]["lock"]
    assert (recovered["t"], recovered["m"], recovered["p"]) == (1, 8192, 1)
    assert vault._read_prefs()["totp_lock"] == recovered
    vault.totp_lock_lock()
    vault.totp_lock_recover(code, "fourth 2fa password")  # still the same code
    recovered = _entry(vault, login)["totp"]["lock"]
    # build_lock refuses other cost values for a kept pair, and keeps the old ones when none are given.
    tk = tl.unwrap_tk("fourth 2fa password", recovered)
    with pytest.raises(VaultError):
        tl.build_lock("fifth 2fa password", tk, recovered["key_id"], recovery=recovered, time_cost=2)
    kept = tl.build_lock("fifth 2fa password", tk, recovered["key_id"], recovery=recovered)
    assert (kept["t"], kept["m"], kept["p"]) == (1, 8192, 1) and tl.unwrap_with_recovery(code, kept) == tk
    # A lock without a pair (made before recovery codes) takes the new defaults.
    old = tl.build_lock("fifth 2fa password", tk, recovered["key_id"], recovery=None)
    assert (old["t"], old["m"], old["p"]) == (2, 16384, 2)
    again = tl.build_lock("sixth 2fa password", tk, recovered["key_id"], recovery=old)
    assert not tl.has_recovery(again) and (again["t"], again["m"], again["p"]) == (2, 16384, 2)


# --- a share ends / a share lock goes off (spec section 8) ---------------------------------------------------

def test_stop_sharing_restores_share_sealed_keys_under_the_personal_lock(vault, monkeypatch) -> None:
    from localvault.sync import share_group as sg

    cid = _owned_share(vault, monkeypatch)
    item = _game(vault, [cid])
    vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    share_key = _item_totp(vault, item)["lock"]["key_id"]
    vault.totp_lock_enable(PASSWORD)
    own = _game(vault, None, OTHER, "Own")
    personal_key = _item_totp(vault, own)["lock"]["key_id"]
    group_id = vault.totp_share_lock_status(cid) and sg.list_share_groups(vault)[0].group_id
    before = copy.deepcopy(vault._require_payload())

    # The share key locked: the stop fails naming the collection and nothing changes.
    vault.totp_share_lock_lock(cid)
    with pytest.raises(tl.TotpLocked) as locked:
        sg.leave_share_group(vault, group_id)
    assert locked.value.collection_id == cid
    assert guarded(lambda: sg.leave_share_group(vault, group_id))()["error"]["collection_id"] == cid
    assert vault._require_payload() == before
    # The personal key locked: fails too (the personal prompt, no collection).
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    vault.totp_lock_lock()
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    with pytest.raises(tl.TotpLocked) as personal_locked:
        sg.leave_share_group(vault, group_id)
    assert personal_locked.value.collection_id is None and vault._require_payload() == before

    vault.totp_lock_unlock(PASSWORD)
    revision = _item(vault, item)["revision"]
    sg.leave_share_group(vault, group_id)
    stored = _item_totp(vault, item)
    assert stored["lock"]["key_id"] == personal_key and share_key not in _dump(vault)
    assert vault.totp_plain(stored) == TOTP and _item(vault, item)["revision"] == revision + 1
    assert "totp_share_locks" not in vault._read_prefs() and not vault.totp_share_lock_status(cid)["enabled"]
    status = vault.totp_lock_status()
    assert status["shared_locked"] == 0 and status["mixed"] is False
    # Saved: the change is on disk, not only in memory.
    from localvault.vault import unlock_vault

    vault.lock()
    reopened = unlock_vault(vault.path, MASTER)
    try:
        assert _item_totp(reopened, item)["lock"]["key_id"] == personal_key
    finally:
        reopened.lock()


def test_stop_sharing_without_a_personal_lock_stores_plain(vault, monkeypatch) -> None:
    from localvault.sync import share_group as sg

    cid = _owned_share(vault, monkeypatch)
    item = _game(vault, [cid])
    vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    group_id = sg.list_share_groups(vault)[0].group_id
    sg.leave_share_group(vault, group_id)
    assert _item_totp(vault, item) == TOTP and vault.totp_lock_status()["enabled"] is False
    assert "totp_share_locks" not in vault._read_prefs()
    assert vault.totp_share_lock_status(cid)["unlocked"] is False  # its key is forgotten


def test_share_lock_off_restores_under_a_higher_collection_lock(vault, monkeypatch) -> None:
    first = _owned_share(vault, monkeypatch, "First")
    second = _owned_share(vault, monkeypatch, "Second")
    low, high = sorted((first, second))
    low_only = _game(vault, [low], SECRET, "Low only")
    _game(vault, [high], OTHER, "High only")
    vault.totp_share_lock_enable(high, "high 2fa password")
    vault.totp_share_lock_enable(low, SHARE_PASSWORD)
    high_lock = vault._read_prefs()["totp_share_locks"][high]

    def old_data():
        """An item in both shares sealed under the lower one's lock (made before the one-share rule)."""
        low_lock = _item_totp(vault, low_only)["lock"]
        item = _game(vault, None, SECRET, "Both")
        _item(vault, item)["collection_ids"] = [low, high]
        _item(vault, item)["payload"]["totp"] = tl.sealed_dict(TOTP, vault._totp_tk_for(low_lock["key_id"]),
                                                               low_lock)
        vault.save()
        return item

    both = old_data()
    assert vault.totp_lock_collection(_item(vault, both)) == low
    # The higher collection's key unlocked: the key moves under its lock.
    off = vault.totp_share_lock_disable(low, SHARE_PASSWORD)
    assert off["opened"] == 2 and _item_totp(vault, both)["lock"]["key_id"] == high_lock["key_id"]
    assert vault.totp_lock_collection(_item(vault, both)) == high
    assert vault.totp_plain(_item_totp(vault, both)) == TOTP
    # Locked: it stays plain and shows in that collection's plain count.
    vault.items.delete_item(both)
    vault.totp_share_lock_enable(low, SHARE_PASSWORD)
    again = old_data()
    vault.totp_share_lock_lock(high)
    vault.totp_share_lock_disable(low, SHARE_PASSWORD)
    assert _item_totp(vault, again) == TOTP and vault.totp_share_lock_status(high)["plain"] == 1


# --- round 4 review fixes -----------------------------------------------------------------------------------

def test_one_shared_collection_per_locked_code(vault, monkeypatch) -> None:
    from localvault.collections import CollectionService
    from localvault.sync import share_group as sg

    first = _owned_share(vault, monkeypatch, "First")
    second = _owned_share(vault, monkeypatch, "Second")
    both = _game(vault, [first, second], SECRET, "Both")
    _game(vault, [first], OTHER, "First only")
    before = copy.deepcopy(vault._require_payload())
    # Turning a lock on while a TOTP item of the collection is in another shared collection.
    with pytest.raises(tl.TotpShareMulti):
        vault.totp_share_lock_enable(first, SHARE_PASSWORD)
    assert guarded(lambda: vault.totp_share_lock_enable(first, SHARE_PASSWORD))()["error"]["code"] == \
        "totp_share_multi"
    assert vault._require_payload() == before and "totp_share_locks" not in vault._read_prefs()
    vault.items.update_typed_item(both, collection_ids=[second])
    vault.totp_share_lock_enable(first, SHARE_PASSWORD)
    # Adding a TOTP item of a locked share to another shared collection, or one in a share to a locked one.
    locked_item = _game(vault, [first], SECRET, "Locked")
    revision = _item(vault, locked_item)["revision"]
    with pytest.raises(tl.TotpShareMulti):
        vault.items.update_typed_item(locked_item, collection_ids=[first, second])
    with pytest.raises(tl.TotpShareMulti):
        vault.items.update_typed_item(both, collection_ids=[second, first])
    assert _item(vault, locked_item)["revision"] == revision and _item(vault, both)["collection_ids"] == [second]
    # A personal collection next to it is fine; an item without a TOTP is fine.
    personal = CollectionService(vault).create("Mine")
    vault.items.update_typed_item(locked_item, collection_ids=[first, personal])
    note = vault.items.create_typed("app_login", "No code", {"app": "Steam"}, collection_ids=[first, second])
    assert note
    # Sharing a collection that holds a TOTP item already in a locked share.
    vault.items.update_typed_item(locked_item, collection_ids=[first, personal])
    with pytest.raises(tl.TotpShareMulti):
        sg.create_share_group(vault, personal, password="correct horse battery staple 7!", device="Owner PC",
                              install_id="install-owner", _kdf_override=(1024, 1, 1))
    assert CollectionService(vault).shared_group_id(personal) is None
    # Old data (already in both): an edit that keeps the secret and the collections saves and keeps the stored
    # dict exactly, even while the share is locked; a new secret, or the same plain one unopenable, is refused.
    _item(vault, both)["collection_ids"] = [second, first]
    _item(vault, both)["payload"]["totp"] = copy.deepcopy(_item_totp(vault, locked_item))
    vault.save()
    stored = copy.deepcopy(_item_totp(vault, both))
    vault.totp_share_lock_lock(first)
    vault.items.update_typed_item(both, title="Renamed", payload={"totp": copy.deepcopy(stored)})
    assert _item(vault, both)["title"] == "Renamed" and _item_totp(vault, both) == stored
    with pytest.raises(tl.TotpShareMulti):
        vault.items.update_typed_item(both, payload={"totp": {**TOTP, "secret": OTHER}})
    third = _owned_share(vault, monkeypatch, "Third")
    with pytest.raises(tl.TotpShareMulti):
        vault.items.update_typed_item(both, collection_ids=[second, first, third])  # not into more shares
    vault.items.update_typed_item(both, collection_ids=[second, first, personal])  # a personal one is fine
    assert _item_totp(vault, both) == stored
    vault.totp_share_lock_unlock(first, SHARE_PASSWORD)
    vault.items.update_typed_item(both, title="Again", payload={"totp": dict(TOTP)})  # the same secret, plain
    assert _item_totp(vault, both) == stored
    with pytest.raises(tl.TotpShareMulti):
        vault.items.update_typed_item(both, payload={"totp": {**TOTP, "secret": OTHER}})


def test_forget_drops_only_the_personal_key(vault) -> None:
    shared = _shared_collection(vault)
    shared2 = _shared_collection(vault, "Friends")
    own = _login(vault, "Own")
    vault.totp_lock_enable(PASSWORD)
    foreign, _lock = _foreign("other 2fa password")
    # In two shared collections, neither with a lock of its own here: a share-sealed dict with scope None.
    in_share = _game(vault, [shared, shared2], SECRET, "Share")
    _item(vault, in_share)["payload"]["totp"] = copy.deepcopy(foreign)
    kept = _login(vault, "Kept", None, host="kept.example")
    _entry(vault, kept)["totp"] = copy.deepcopy(foreign)
    vault.save()
    assert vault._totp_gov().scope(_item(vault, in_share)) is None
    result = vault.totp_lock_forget()
    assert result["removed"] == 1 and _entry(vault, own)["totp"] is None
    assert _item_totp(vault, in_share) == foreign and _entry(vault, kept)["totp"] == foreign


def test_throttle_counts_per_key_id(vault, monkeypatch) -> None:
    cid = _owned_share(vault, monkeypatch)
    _game(vault, [cid])
    code = vault.totp_share_lock_enable(cid, SHARE_PASSWORD)["recovery_code"]
    _login(vault, "Own")
    vault.totp_lock_enable(PASSWORD)
    vault.totp_lock_lock()
    # Guessing the share password: four wrong tries, then a right personal unlock does not reset that count.
    for _ in range(4):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_share_lock_unlock(cid, "not the password")
    vault.totp_lock_unlock(PASSWORD)
    vault.totp_lock_lock()
    with pytest.raises(tl.TotpPasswordError):
        vault.totp_share_lock_recover(cid, VECTORS["recovery"]["wrong_code"], "family 2fa password 2")
    with pytest.raises(tl.TotpThrottled):
        vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    # The personal key has its own count; enable, change and new codes never reset any count.
    vault.totp_lock_unlock(PASSWORD)
    vault.totp_lock_new_recovery_code()
    vault.totp_lock_change(PASSWORD, "new 2fa password")
    with pytest.raises(tl.TotpThrottled):
        vault.totp_share_lock_recover(cid, code, "family 2fa password 2")
    # Only a success on that key id resets it.
    vtl._reset_totp_throttle_for_tests()
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    for _ in range(4):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_share_lock_unlock(cid, "not the password")
    vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)
    for _ in range(5):
        with pytest.raises(tl.TotpPasswordError):
            vault.totp_share_lock_unlock(cid, "not the password")
    with pytest.raises(tl.TotpThrottled):
        vault.totp_share_lock_unlock(cid, SHARE_PASSWORD)


def test_recovery_normalization_vectors() -> None:
    rec = VECTORS["recovery"]
    normalized = rec["normalized"].encode("ascii")
    assert tl.normalize_recovery_code(rec["recovery_code_tab"]) == normalized
    assert tl.normalize_recovery_code(rec["recovery_code_typed"]) == normalized
    assert tl.unwrap_with_recovery(rec["recovery_code_tab"], rec["lock"]) == bytearray.fromhex(VECTORS["tk_hex"])
    for bad in rec["malformed_codes"]:
        with pytest.raises(tl.TotpRecoveryFormatError):
            tl.normalize_recovery_code(bad)
    from localvault.secret_text import SecretText

    assert tl.normalize_recovery_code(SecretText.from_str(rec["recovery_code_tab"])) == normalized


def test_new_recovery_code_runs_argon2_without_the_state_lock(vault, monkeypatch) -> None:
    import threading

    _login(vault)
    vault.totp_lock_enable(PASSWORD)
    seen = []
    original = tl.wrap_recovery

    def wrap(*args, **kwargs):
        result = [None]

        def probe():
            got = vault._state_lock.acquire(timeout=1)
            result[0] = got
            if got:
                vault._state_lock.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()
        seen.append(result[0])
        return original(*args, **kwargs)

    monkeypatch.setattr(tl, "wrap_recovery", wrap)
    vault.totp_lock_new_recovery_code()
    assert seen == [True]


def test_password_length_counts_scalars_after_nfc() -> None:
    from localvault.secret_text import SecretText

    decomposed = "e\u0301" * (tl.MIN_PASSWORD_CHARS - 1)  # twice as many code points before NFC
    assert tl.password_problem(decomposed) == "totpLock.tooShort"
    assert tl.password_problem(SecretText.from_str(decomposed)) == "totpLock.tooShort"
    assert tl.password_problem(SecretText.from_str("\u00e9" * tl.MIN_PASSWORD_CHARS)) is None
    assert tl.password_problem(SecretText.from_str("\U0001f600" * tl.MIN_PASSWORD_CHARS)) is None  # one scalar each


def test_stop_sharing_restores_trash_and_history_copies(vault, monkeypatch) -> None:
    from localvault.sync import share_group as sg

    cid = _owned_share(vault, monkeypatch)
    item = _game(vault, [cid])
    gone = _game(vault, [cid], OTHER, "Gone")
    vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    share_key = _item_totp(vault, item)["lock"]["key_id"]
    vault.items.update_typed_item(item, title="Renamed")  # a history copy, still sealed under the share key
    vault.items.delete_item(gone)  # a trash copy
    assert share_key in json.dumps(vault._require_payload().get("trash"))
    vault.totp_lock_enable(PASSWORD)
    sg.leave_share_group(vault, sg.list_share_groups(vault)[0].group_id)
    assert share_key not in _dump(vault)  # live, trash and history copies all re-stored


def test_copy_recovery_code(env) -> None:  # noqa: F811
    from localvault.app.totp_lock_web import TotpLockService

    typed, controller, port = env
    copied = []
    controller.clipboard.copy = copied.append
    service = TotpLockService(controller)
    answer = service.copy_recovery(VECTORS["recovery"]["recovery_code_tab"])
    assert copied == [VECTORS["recovery"]["recovery_code"]]
    assert set(answer) == {"message", "clear_seconds"} and answer["clear_seconds"] == \
        int(getattr(controller.clipboard, "timeout_seconds", 0) or 0)
    assert VECTORS["recovery"]["recovery_code"] not in answer["message"]
    bad = guarded(lambda: service.copy_recovery("ABCDE"))()
    assert bad["error"]["code"] == "totp_recovery_format" and copied == [VECTORS["recovery"]["recovery_code"]]


# --- round 5: member leave, stale prefs on read, personal key id ----------------------------------------------

def _member_items(session, cid, n=2):
    """``n`` items in ``cid`` sealed under one share lock made on "the owner's device"; returns ids, lock."""
    tk = tl.new_tk()
    lock = tl.build_lock(MEMBER_SHARE_PASSWORD, tk, tl.new_key_id(), recovery=None)
    ids = [_game(session, [cid], SECRET, f"Shared {k}") for k in range(n)]
    for item in ids:
        _item(session, item)["payload"]["totp"] = tl.sealed_dict(TOTP, tk, lock)
    session.save()
    return ids, lock


def test_member_release_drops_locked_share_keys_everywhere(vault) -> None:
    shared = _shared_collection(vault)  # shared by someone else: this device is a member
    (kept, gone), lock = _member_items(vault, shared)
    vault.items.update_typed_item(kept, title="Renamed")  # a history copy, still sealed under the share key
    vault.items.delete_item(gone)  # a trash copy
    status = vault.totp_share_lock_status(shared)
    assert status["enabled"] and not status["owner"] and status["leave_locked"] == 1
    before = _dump(vault)
    assert vault.totp_release_share([shared], count_only=True) == 1 and _dump(vault) == before
    assert vault.totp_release_share([shared]) == 1  # never needs the key, never refused
    vault.save()
    assert "totp" not in _item(vault, kept)["payload"] and lock["key_id"] not in _dump(vault)


def test_member_release_restores_under_the_personal_lock_when_unlocked(vault) -> None:
    from localvault.collections import CollectionService
    from localvault.sync import share_group as sg
    from localvault.sync.vault_bridge import LINKS_KEY

    shared = _shared_collection(vault)
    (item, gone), lock = _member_items(vault, shared)
    vault.items.delete_item(gone)
    vault.totp_lock_enable(PASSWORD)
    vault.totp_share_lock_unlock(shared, MEMBER_SHARE_PASSWORD)
    assert vault.totp_share_lock_status(shared)["leave_locked"] == 0
    assert vault.totp_release_share([shared]) == 0
    vault.save()
    personal = vault._totp_current_lock()
    assert _item_totp(vault, item)["lock"] == personal and vault.totp_plain(_item_totp(vault, item)) == TOTP
    assert lock["key_id"] not in _dump(vault) and not vault.totp_share_lock_status(shared)["unlocked"]
    # A member's share link from another own device: forgetting it follows the same rule (personal lock off:
    # plain), and is never refused.
    linked = CollectionService(vault).create("Linked")
    vault._require_payload()[LINKS_KEY] = {linked: {"mode": "edit", "role": "member"}}
    vault.save()
    (other,), other_lock = _member_items(vault, linked, 1)
    vault.totp_lock_disable(PASSWORD)
    vault.totp_share_lock_unlock(linked, MEMBER_SHARE_PASSWORD)
    sg.forget_share_link(vault, linked)
    assert _item_totp(vault, other) == TOTP and other_lock["key_id"] not in _dump(vault)


def test_member_leave_is_never_refused_and_warns_first(tmp_path, monkeypatch) -> None:
    from test_backup_shares import PW, Share

    from localvault import licensing
    from localvault.sync import share_group as sg

    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    share = Share(tmp_path)
    owner = share.owner
    owner.item_limit = None
    item = _game(owner, [share.cid])
    _game(owner, [share.cid], OTHER, "Second")
    owner.totp_share_lock_enable(share.cid, SHARE_PASSWORD)
    key_id = _item_totp(owner, item)["lock"]["key_id"]
    share.run(owner)
    member = share.member("Member PC", PW)
    try:
        share.run(owner)
        share.run(member, "install-Member PC")
        assert member.totp_share_lock_status(share.cid)["leave_locked"] == 2
        assert sg.release_share_totp(member, share.cid, count_only=True) == 2
        assert owner.totp_share_lock_status(share.cid)["leave_locked"] == 0  # the owner stops instead
        sg.leave_share_group(member, sg.list_share_groups(member)[0].group_id)
        assert "totp" not in _item(member, item)["payload"] and key_id not in _dump(member)
    finally:
        member.lock()
        owner.lock()


def test_stale_share_pref_is_dropped_when_the_status_is_read(vault, monkeypatch) -> None:
    cid = _owned_share(vault, monkeypatch)
    item = _game(vault, [cid])
    vault.totp_share_lock_enable(cid, SHARE_PASSWORD)
    assert cid in vault._read_prefs()[vtl.TOTP_SHARE_LOCKS_PREF]
    # Turned off on another device: the code here is plain again.
    _item(vault, item)["payload"]["totp"] = dict(TOTP)
    vault.save()
    assert not vault.totp_share_lock_status(cid)["enabled"]
    assert vtl.TOTP_SHARE_LOCKS_PREF not in vault._read_prefs()  # dropped on read, not at the next write
    vault.items.delete_item(item)
    assert not vault.totp_share_lock_status(cid)["enabled"]  # no codes left: the old pref cannot switch it on
    # The personal status read drops it too.
    _game(vault, [cid], OTHER, "Plain")
    vault._commit_prefs({vtl.TOTP_SHARE_LOCKS_PREF: {cid: _item_totp_lock_for_test(vault, cid)}})
    vault.totp_lock_status()
    assert vtl.TOTP_SHARE_LOCKS_PREF not in vault._read_prefs()


def _item_totp_lock_for_test(vault, cid):
    return tl.build_lock(SHARE_PASSWORD, tl.new_tk(), tl.new_key_id(), recovery=None)


def test_personal_key_id_comes_from_the_pref_when_nothing_personal_is_sealed() -> None:
    tk_p = tl.new_tk()
    lock_p = tl.build_lock("personal 2fa password", tk_p, "e" * 16, recovery=None)
    payload = {"collections": [{"id": "c", "shared_group_id": "gc"}],
               "items": [{"id": "1", "kind": "app_login", "collection_ids": [], "payload": {"totp": dict(TOTP)}},
                         {"id": "2", "kind": "app_login", "collection_ids": ["c"],
                          "payload": {"totp": tl.sealed_dict(TOTP, tk_p, lock_p)}}]}
    shared = tl.shared_collection_ids(payload)
    personal = vtl._personal_key_id(payload, shared, lock_p)  # the personal lock is off here, its pref stays
    assert personal == lock_p["key_id"]
    assert "c" not in vtl._compute_gov(payload, {}, frozenset(), personal).locks
    assert vtl._personal_key_id(payload, shared, None) is None


def test_member_release_stores_plain_while_the_personal_key_is_locked(vault) -> None:
    shared = _shared_collection(vault)
    (item,), lock = _member_items(vault, shared, 1)
    _login(vault, "Own")  # a personal code: the personal lock stays on (mixed) with the plain one
    vault.totp_lock_enable(PASSWORD)
    vault.totp_lock_lock()
    vault.totp_share_lock_unlock(shared, MEMBER_SHARE_PASSWORD)
    assert vault.totp_release_share([shared]) == 0  # not removed, not refused
    vault.save()
    assert _item_totp(vault, item) == TOTP and lock["key_id"] not in _dump(vault)
    # Once the share is gone, the next save while the personal lock is unlocked seals it.
    from localvault.collections import CollectionService

    CollectionService(vault).set_shared_group(shared, None)
    vault.totp_lock_unlock(PASSWORD)
    vault.items.update_typed_item(item, title="Kept")
    assert _item_totp(vault, item)["lock"] == vault._totp_current_lock()
