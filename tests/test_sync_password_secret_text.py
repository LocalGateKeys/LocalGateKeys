"""Sync and shared-collection passwords travel as ``SecretText`` from the page to the key derivation.

The derived keys must stay byte-identical: Argon2id of ``password.encode("utf-8")`` with no Unicode
normalisation, the value the plain ``hash_secret_raw`` call gave before.
"""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest
from argon2.low_level import Type, hash_secret_raw
from test_api_bridge import KDF, Bus, Ops, Sched

from localvault.api.bridge import PAGE_SECRET_ARGS, Api, PageSecret
from localvault.api.result import ApiError
from localvault.app import sync_view
from localvault.app.controller import WebController
from localvault.app.sync import SyncWebService
from localvault.password_tools import estimate_strength
from localvault.profiles import ProfileManager
from localvault.secret_text import SecretText
from localvault.settings import AppSettings
from localvault.sync import keyring as kr
from localvault.sync.pairing import DeviceIdentity
from localvault.web.ui_port import WebUiPort

CHEAP = (1024, 1, 1)
STRONG = "correct horse battery staple 7!"
OTHER = "another very long passphrase 42?"
PASSWORDS = [
    STRONG,
    "Pässwörd mit Ümläuten und ß 2024",
    "Pässwörd decomposed accents 77",  # NFD: must not be normalised
    "\U0001F511\U0001F984 emoji sync phrase \U0001F468‍\U0001F469‍\U0001F467 9!",
    "日本語の同期パスワード 12",
    "",
]
SALTS = [bytes(range(16)), b"\xff" * 16]


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))


def _before(password: str, salt: bytes, profile: tuple[int, int, int]) -> bytes:
    """The derivation as it was: the plain ``hash_secret_raw`` call on the UTF-8 bytes."""
    mem, its, par = profile
    return hash_secret_raw(secret=password.encode("utf-8"), salt=salt, time_cost=its, memory_cost=mem,
                           parallelism=par, hash_len=32, type=Type.ID)


# ------------------------------------------------------------------ fixed vectors
def test_pinned_vector():
    expected = "b68866651af73c45ef7dba740c4f57e74c095af2bfc1950bf55f80c32279a5b4"
    assert _before(STRONG, bytes(range(16)), CHEAP).hex() == expected
    assert kr._argon2(STRONG, bytes(range(16)), CHEAP).hex() == expected
    with SecretText.from_str(STRONG) as secret:
        assert kr._argon2(secret, bytes(range(16)), CHEAP).hex() == expected


@pytest.mark.parametrize("password", PASSWORDS)
@pytest.mark.parametrize("salt", SALTS)
def test_derived_key_is_byte_identical_for_str_and_secret_text(password, salt):
    before = _before(password, salt, CHEAP)
    assert bytes(kr._argon2(password, salt, CHEAP)) == before
    with SecretText.from_str(password) as secret:
        assert bytes(kr._argon2(secret, salt, CHEAP)) == before
        assert secret.buffer == password.encode("utf-8")  # the caller's secret is left for the caller to wipe


@pytest.mark.parametrize("password", PASSWORDS[:4])
def test_derived_key_is_byte_identical_with_the_production_profile(password):
    salt = SALTS[0]
    before = _before(password, salt, kr._PRODUCTION_KDF)
    with SecretText.from_str(password) as secret:
        assert bytes(kr._argon2(secret, salt, kr._PRODUCTION_KDF)) == before


def test_no_unicode_normalisation():
    nfc, nfd = "Pässwörd and more 12", "Pässwörd and more 12"
    with SecretText.from_str(nfc) as a, SecretText.from_str(nfd) as b:
        assert kr._argon2(a, SALTS[0], CHEAP) != kr._argon2(b, SALTS[0], CHEAP)


# ------------------------------------------------------------------ keyring round trips
def test_a_keyring_made_with_secret_text_opens_with_the_str_and_back():
    owner = DeviceIdentity.generate()
    with SecretText.from_str(PASSWORDS[2]) as secret:
        ring, gk = kr.create_group(secret, owner, "A", _kdf_override=CHEAP)
    _new, joined = kr.join_with_password(ring, PASSWORDS[2], DeviceIdentity.generate(), "B", _kdf_override=CHEAP)
    assert joined.key == gk.key
    ring2, gk2 = kr.create_group(PASSWORDS[3], DeviceIdentity.generate(), "C", _kdf_override=CHEAP)
    with SecretText.from_str(PASSWORDS[3]) as secret:
        _new, joined2 = kr.join_with_password(ring2, secret, DeviceIdentity.generate(), "D", _kdf_override=CHEAP)
    assert joined2.key == gk2.key
    with SecretText.from_str(PASSWORDS[1]) as wrong, pytest.raises(kr.KeyringError) as refused:
        kr.join_with_password(ring2, wrong, DeviceIdentity.generate(), "E", _kdf_override=CHEAP)
    assert refused.value.reason == "password"


def test_rotation_with_secret_text_refuses_the_current_password_and_takes_a_new_one():
    owner = DeviceIdentity.generate()
    ring, gk = kr.create_group(STRONG, owner, "A", _kdf_override=CHEAP)
    with SecretText.from_str(STRONG) as same, pytest.raises(kr.KeyringError) as reused:
        kr.rotate(ring, gk, owner, same, _kdf_override=CHEAP)
    assert reused.value.reason == "password-reused"
    with SecretText.from_str(OTHER) as new:
        rotated, new_gk = kr.rotate(ring, gk, owner, new, _kdf_override=CHEAP)
    _joined, opened = kr.join_with_password(rotated, OTHER, DeviceIdentity.generate(), "B", _kdf_override=CHEAP)
    assert opened.key == new_gk.key


@pytest.mark.parametrize("password", ["short 1!", "aaaaaaaaaaaaaaaa", "password12345"])
def test_weak_secret_text_is_refused_like_the_str(password):
    with pytest.raises(kr.WeakSyncPassword):
        kr.create_group(password, DeviceIdentity.generate(), "A", _kdf_override=CHEAP)
    with SecretText.from_str(password) as secret, pytest.raises(kr.WeakSyncPassword):
        kr.create_group(secret, DeviceIdentity.generate(), "A", _kdf_override=CHEAP)


@pytest.mark.parametrize("password", [*PASSWORDS, "short", "aaaaaaaaaaaaaaaa", "Tr0ub4dor&3"])
def test_score_and_length_of_secret_text_match_the_str(password):
    with SecretText.from_str(password) as secret:
        assert kr.password_length(secret) == len(password)
        if password:
            assert kr.password_score(secret) == estimate_strength(password).score == kr.password_score(password)
        assert secret.buffer == password.encode("utf-8")


# ------------------------------------------------------------------ the page's checks
@pytest.mark.parametrize(("first", "second"), [
    ("short", "short"), ("aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa"), (STRONG, OTHER), (STRONG, ""), (STRONG, STRONG),
    ("", ""), (PASSWORDS[2], PASSWORDS[2]), (PASSWORDS[2], "Pässwörd decomposed accents 77"),
])
def test_check_sync_password_gives_the_same_answer_for_secret_text(first, second):
    expected = sync_view.check_sync_password(first, second)
    with SecretText.from_str(first) as a, SecretText.from_str(second) as b:
        assert sync_view.check_sync_password(a, b) == expected
        assert sync_view.check_sync_password(a, second) == expected


def test_check_sync_password_compares_in_constant_time(monkeypatch):
    seen = []
    real = sync_view.secrets_match
    monkeypatch.setattr(sync_view, "secrets_match", lambda a, b: seen.append(1) or real(a, b))
    with SecretText.from_str(STRONG) as a, SecretText.from_str(STRONG) as b:
        assert sync_view.check_sync_password(a, b).ok is True
    assert seen == [1]


# ------------------------------------------------------------------ sync jobs own a copy
def test_password_job_keeps_its_own_copy_and_wipes_it_after_running():
    seen = []

    def body(session, lease, gate, secret):
        seen.append(secret.buffer.decode())
        return "done"

    page = SecretText.from_str(STRONG)
    job = sync_view.PasswordJob(body, page)
    page.wipe()  # the page call returned (e.g. it stopped waiting) before the job ran
    assert job(None, None, None) == "done" and seen == [STRONG]
    with pytest.raises(ValueError):
        job._secret.buffer  # noqa: B018 - the job's copy is wiped once it ran
    assert STRONG not in repr(job)


def test_password_job_wipe_drops_a_job_that_never_ran():
    job = sync_view.create_group_job("folder", SecretText.from_str(STRONG), "PC", "install")
    job.wipe()
    with pytest.raises(ValueError):
        job._secret.buffer  # noqa: B018


class _Worker:
    """A sync service stand-in: runs the job at once, or never (a timed-out page call)."""

    def __init__(self, run: bool):
        self.run = run
        self.pending = []

    def submit(self, job, on_done, run_after=False):
        if self.run:
            on_done(job(None, None, None), None)
        else:
            self.pending.append((job, on_done))
        return True


def _runner(worker):
    service = SimpleNamespace(_service=lambda: worker, _busy=threading.Lock(), _busy_text="", _timeout=0.05,
                              _bus=SimpleNamespace(emit=lambda *a: None), service=worker)
    return service


def test_run_wipes_the_job_copy_after_the_job_and_keeps_it_while_a_job_is_handed_over():
    used = []
    worker = _Worker(run=True)
    job = sync_view.PasswordJob(lambda s, le, g, secret: used.append(secret.buffer.decode()), STRONG)
    SyncWebService._run(_runner(worker), job, "busy")
    assert used == [STRONG]
    with pytest.raises(ValueError):
        job._secret.buffer  # noqa: B018

    late = _Worker(run=False)
    job = sync_view.PasswordJob(lambda s, le, g, secret: used.append(secret.buffer.decode()), OTHER)
    with pytest.raises(ApiError) as timed_out:
        SyncWebService._run(_runner(late), job, "busy")
    assert timed_out.value.code == "timeout"
    pending, on_done = late.pending[0]
    on_done(pending(None, None, None), None)  # the job runs after the page gave up: its copy is still whole
    assert used == [STRONG, OTHER]


# ------------------------------------------------------------------ the bridge
@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    return Api(controller, WebUiPort(Bus(), timeout=1), Ops())


SYNC_CALLS = {
    "sync_password_check": ("_sync", "password_check", ["P1", "P2"], [0, 1]),
    "sync_create": ("_sync", "create", ["token", "P1", "P2"], [1, 2]),
    "sync_join": ("_sync", "join", ["token", "P1"], [1]),
    "sync_folder_setup": ("_sync", "folder_setup", ["add-folder", "token", "P1", "P2"], [2, 3]),
    "sync_change_password": ("_sync", "change_password", ["P1", "P2"], [0, 1]),
    "sync_remove_device": ("_sync", "remove_device", ["folder", "d2", True, "P1", "P2"], [3, 4]),
    "sync_lost_device": ("_sync", "remove_device", ["folder", "d2", "P1", "P2"], [3, 4]),
    "collection_share_create": ("_collection_share", "create", ["c1", "token", "P1", "P2", False, "A"], [2, 3]),
    "collection_share_join": ("_collection_share", "join", ["token", "P1", "A"], [1]),
    "collection_share_rejoin": ("_collection_share", "rejoin", ["c1", "P1", "A"], [1]),
    "collection_share_remove_member": ("_collection_share", "remove", ["c1", "d2", "P1", "P2"], [2, 3]),
    "collection_share_upgrade": ("_collection_share", "upgrade", ["c1", "P1", "P2"], [1, 2]),
}


def test_every_sync_and_share_password_call_is_a_page_secret_call():
    assert set(SYNC_CALLS) <= set(PAGE_SECRET_ARGS)
    assert PAGE_SECRET_ARGS["sync_create"] == {1, 2} and PAGE_SECRET_ARGS["sync_join"] == {1}
    assert PAGE_SECRET_ARGS["sync_remove_device"] == {3, 4}
    assert PAGE_SECRET_ARGS["collection_share_create"] == {2, 3}


@pytest.mark.parametrize("name", sorted(SYNC_CALLS))
def test_passwords_reach_the_service_only_as_secret_text_and_are_wiped_after(api, monkeypatch, name):
    owner, method, args, secret_positions = SYNC_CALLS[name]
    received = []

    def record(*call_args):
        received.append(call_args)
        values = [a.buffer.decode() for a in call_args if isinstance(a, SecretText)]
        return {"message": "done", "seen": values}

    monkeypatch.setattr(getattr(api, owner), method, record)
    page_args = list(args)
    holders = {}
    for index, value in enumerate(page_args):
        if value in ("P1", "P2"):
            holders[index] = PageSecret(f"{value} long sync password")
            page_args[index] = holders[index]
    result = getattr(api, name)(*page_args)
    assert result["ok"] is True, result
    assert result["seen"] == [f"{v} long sync password" for v in args if v in ("P1", "P2")]
    assert all(holder.take() is None for holder in holders.values())  # each str was taken once
    call_args = received[0]
    for position in secret_positions:
        secret = call_args[position]
        assert isinstance(secret, SecretText)
        with pytest.raises(ValueError):
            secret.buffer  # noqa: B018 - wiped when the page call returned
    assert not any(isinstance(a, str) and "long sync password" in a for a in call_args)


def test_a_refused_argument_still_takes_and_wipes_the_passwords(api, monkeypatch):
    taken = []
    original = PageSecret.take
    monkeypatch.setattr(PageSecret, "take", lambda self: taken.append(self) or original(self))
    first, second = PageSecret("P1 long sync password"), PageSecret("P2 long sync password")
    result = api.sync_remove_device("folder", "d2", "not a bool", first, second)
    assert result["ok"] is False and result["error"]["code"] == "invalid"
    assert taken == [first, second]
    result = api.collection_share_create("c1", "token", PageSecret("P1 x"), PageSecret("P2 x"), "no", "A")
    assert result["ok"] is False and result["error"]["code"] == "invalid" and len(taken) == 4


def test_empty_join_password_is_still_refused(api, monkeypatch):
    service = api._sync
    monkeypatch.setattr(service, "_service", lambda: SimpleNamespace(install_id="i"))
    service._folders["tok"] = "folder"
    result = api.sync_join("tok", "")
    assert result["ok"] is False and result["error"]["code"] == "invalid"
