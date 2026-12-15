"""App-layer guards: profile removal needs the profile's master password, a received login replaces the saved
one only after the access-rule check and keeps the owner's rules, and other small fail-closed checks."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from localvault import licensing, share
from localvault.api.result import ApiError
from localvault.app.collection_share import CollectionShareService
from localvault.app.controller import WebController
from localvault.app.login_extras import GA_IMPORTS_KEPT, LoginExtrasService
from localvault.app.profiles import ProfilesService
from localvault.app.secrets import SecretService
from localvault.app.settings import SettingsService, loosens_locking
from localvault.app.share_web import ShareService
from localvault.profiles import ProfileManager
from localvault.secret_text import SecretText
from localvault.settings import AppSettings

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "correct horse battery"
OTHER = "second profile password"


class Bus:
    def emit(self, name, detail):
        pass


class Sched:
    def call_later(self, delay, fn):
        return fn

    def cancel(self, handle):
        pass


class Port:
    def __init__(self, password=MASTER):
        self.password = password
        self.asked = []
        self.notes = []
        self.upgrades = []

    def confirm(self, title, message, **labels):
        return True

    def ask_password(self, title, message):
        self.asked.append((title, message))
        return None if self.password is None else SecretText.from_str(self.password)

    def notify(self, kind, title, message):
        self.notes.append(title)

    def show_upgrade(self, **kwargs):
        self.upgrades.append(kwargs)


class Dialogs:
    def __init__(self, path=None):
        self.path = path

    def open_file(self, title, *args):
        return self.path

    def save_file(self, title, name):
        return self.path

    def choose_folder(self, title):
        return self.path


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "lgk-data"))
    monkeypatch.setattr(licensing, "vault_limit", lambda *a: None)
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda pid: None)
    monkeypatch.setattr(AppSettings, "save", lambda self, path=None: None)


def _controller(tmp_path):
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    controller.create(MASTER, MASTER)
    return controller


def _second_with_vault(controller):
    """A second profile with its own vault (other password); the first profile is open again afterwards."""
    first = controller.profiles.active_profile().id
    second = controller.profiles.create_profile("Second")
    controller.select_profile(second.id)
    controller.create(OTHER, OTHER)
    controller.select_profile(first)
    controller.unlock(MASTER)
    return second.id


# ------------------------------------------------------------------ profile removal
def test_removing_another_profile_needs_that_profiles_password(tmp_path):
    controller = _controller(tmp_path)
    second = _second_with_vault(controller)
    with pytest.raises(ApiError) as wrong:
        ProfilesService(controller, Port(MASTER), Dialogs()).delete(second)  # the open profile's password
    assert wrong.value.code == "not_authorized"
    assert second in [p.id for p in controller.profiles.list_profiles()]
    assert controller.profiles.vault_path(second).exists()

    with pytest.raises(ApiError) as cancelled:
        ProfilesService(controller, Port(None), Dialogs()).delete(second)
    assert cancelled.value.code == "cancelled"

    port = Port(OTHER)
    ProfilesService(controller, port, Dialogs()).delete(second)
    assert second not in [p.id for p in controller.profiles.list_profiles()]
    assert "Second" in port.asked[0][1] and controller.is_unlocked()


def test_removing_the_open_profile_needs_its_password(tmp_path):
    controller = _controller(tmp_path)
    _second_with_vault(controller)
    active = controller.profiles.active_profile().id
    with pytest.raises(ApiError) as wrong:
        ProfilesService(controller, Port(OTHER), Dialogs()).delete(active)
    assert wrong.value.code == "not_authorized" and controller.is_unlocked()
    ProfilesService(controller, Port(MASTER), Dialogs()).delete(active)
    assert active not in [p.id for p in controller.profiles.list_profiles()]


def test_a_duress_session_never_removes_a_profile(tmp_path, monkeypatch):
    controller = _controller(tmp_path)
    second = _second_with_vault(controller)
    monkeypatch.setattr("localvault.duress.is_decoy", lambda session: True)
    port = Port(OTHER)
    with pytest.raises(ApiError) as refused:
        ProfilesService(controller, port, Dialogs()).delete(second)
    # The same prompt and the same answer as a wrong password: nothing tells the session apart.
    assert refused.value.code == "not_authorized" and port.asked
    assert second in [p.id for p in controller.profiles.list_profiles()]
    assert controller.profiles.vault_path(second).exists()


# ------------------------------------------------------------- shared login replace
@pytest.fixture
def shared(tmp_path, monkeypatch):
    monkeypatch.setattr(share, "KDF", {**share.KDF, "memory_cost_kib": 8192, "time_cost": 1})
    controller = _controller(tmp_path)
    session = controller.session
    sent = session.create_web_login(urls=[{"url": "https://a.test", "match": "exact_origin"}],
                                    username="ann", password="new-pw-1234567890", label="Alpha")
    package = tmp_path / "Downloads" / "Alpha.lgkshare"
    package.parent.mkdir()
    port = Port(MASTER)
    service = ShareService(controller, port, Dialogs(package))
    started = service.start({"source": "credential", "id": sent, "kind": "web"})
    service.save_file(started["handle"])
    session.delete(sent)
    # The saved login the package will replace: strict, with an access rule, history and a favourite.
    saved = session.create_web_login(urls=[{"url": "https://a.test", "match": "exact_origin"}],
                                     username="ann", password="old-pw-1234567890", label="Mine")
    entry = next(e for e in session._require_payload()["entries"] if e["id"] == saved)
    entry["policy"] = {**entry.get("policy", {}), "require_master_password": True}
    entry["scope"]["access"] = {"v": 1, "reauth": True}
    entry["favorite"] = True
    session.save()
    got = service.receive_file()
    port.asked.clear()
    return SimpleNamespace(controller=controller, service=service, port=port, code=started["code"],
                           package_id=got["id"], saved=saved)


def _entry(controller, entry_id):
    return next(e for e in controller.session._require_payload()["entries"] if e["id"] == entry_id)


def test_replace_asks_for_the_master_password_and_keeps_the_owners_rules(shared):
    shared.service.save(shared.package_id, shared.code, mode="replace")
    assert shared.port.asked and shared.port.asked[0][0] == "Confirm to replace the saved login"
    entry = _entry(shared.controller, shared.saved)
    assert entry["password"] == "new-pw-1234567890"
    assert entry["policy"]["require_master_password"] is True
    assert entry["scope"]["access"] == {"v": 1, "reauth": True}
    assert entry["favorite"] is True
    assert any(row.get("password") == "old-pw-1234567890" for row in entry.get("password_history", []))
    # The replaced version is kept in the login's item history too.
    assert shared.controller.session.entry_history_rows(shared.saved)


def test_replace_with_a_wrong_password_changes_nothing(shared):
    shared.port.password = "wrong password"
    with pytest.raises(ApiError) as refused:
        shared.service.save(shared.package_id, shared.code, mode="replace")
    assert refused.value.code == "not_authorized"
    assert _entry(shared.controller, shared.saved)["password"] == "old-pw-1234567890"
    assert [row["id"] for row in shared.service.incoming()["incoming"]] == [shared.package_id]


def test_a_travel_hidden_login_is_not_replaced(shared, monkeypatch):
    monkeypatch.setattr("localvault.app.share_web.hidden_id_set", lambda session: frozenset({shared.saved}))
    preview = shared.service.preview(shared.package_id, shared.code)
    assert preview["duplicate"] is False
    shared.service.save(shared.package_id, shared.code, mode="replace")  # becomes "keep both"
    assert _entry(shared.controller, shared.saved)["password"] == "old-pw-1234567890"
    assert not shared.port.asked


def test_a_noted_file_that_is_not_a_share_package_is_not_read_or_deleted(shared, tmp_path):
    other = tmp_path / "notes.txt"
    other.write_text("{}", encoding="utf-8")
    with pytest.raises(ApiError) as refused:
        shared.service.receive_file(str(other))
    assert refused.value.code == "malformed" and other.exists()


# ------------------------------------------------------------------ small guards
def test_trash_and_favourite_refuse_a_travel_hidden_item(tmp_path, monkeypatch):
    controller = _controller(tmp_path)
    item = controller.session.create_web_login(urls=[{"url": "https://b.test", "match": "exact_origin"}],
                                               username="bo", password="pw-1234567890", label="Hidden")
    monkeypatch.setattr("localvault.app.secrets.hidden_id_set", lambda session: frozenset({item}))
    service = SecretService(controller, Port())
    ref = {"source": "credential", "id": item}
    for call in (lambda: service.trash(ref), lambda: service.set_favorite(ref, True)):
        with pytest.raises(ApiError) as hidden:
            call()
        assert hidden.value.code == "not_found"
    results = service.bulk_trash([ref])["results"]
    assert results[0]["ok"] is False and controller.session.get_entry(item)


def test_looser_lock_settings_ask_first(tmp_path):
    previous = AppSettings(auto_lock_seconds=300, clipboard_clear_seconds=30)
    assert loosens_locking(previous, AppSettings(auto_lock_seconds=0, clipboard_clear_seconds=30))
    assert loosens_locking(previous, AppSettings(auto_lock_seconds=300, clipboard_clear_seconds=60))
    assert loosens_locking(previous, AppSettings(auto_lock_seconds=300, clipboard_clear_seconds=30,
                                                 lock_on_sleep=False))
    assert not loosens_locking(previous, AppSettings(auto_lock_seconds=60, clipboard_clear_seconds=15))
    controller = _controller(tmp_path)
    port = Port("wrong password")
    service = SettingsService(controller, port, Bus())
    with pytest.raises(ApiError):
        service.apply("clipboard_clear_seconds", 0)
    assert controller.settings.clipboard_clear_seconds != 0 and port.asked
    port.password = MASTER
    service.apply("clipboard_clear_seconds", 0)
    assert controller.settings.clipboard_clear_seconds == 0


def test_picked_share_folders_are_forgotten_on_lock(tmp_path):
    controller = _controller(tmp_path)
    folder = tmp_path / "shared"
    folder.mkdir()
    service = CollectionShareService(controller, Port(), Dialogs(str(folder)))
    token = service.choose_folder()["token"]
    assert service._folder(token) == str(folder)
    controller.lock()
    controller.unlock(MASTER)
    with pytest.raises(ApiError):
        service._folder(token)


def test_google_authenticator_imports_are_bounded(tmp_path, monkeypatch):
    controller = _controller(tmp_path)
    accounts = []

    def parse(text):
        rows = [{"secret": "S", "issuer": "I", "label": text, "digits": 6, "period": 30, "algorithm": "SHA1"}]
        accounts.append(rows[0])
        return {"accounts": rows}

    monkeypatch.setattr("localvault.app.login_extras.parse_migration_uri", parse)
    service = LoginExtrasService(controller, Port(), editor=None)
    tokens = [service.ga_parse(f"uri-{i}")["token"] for i in range(GA_IMPORTS_KEPT + 2)]
    assert len(service._imports) == GA_IMPORTS_KEPT
    assert accounts[0] == {} and accounts[1] == {}  # the evicted ones are wiped
    assert tokens[-1] in service._imports
    controller.lock()
    assert service._imports == {} and accounts[-1] == {}


def test_lock_shows_the_reason_as_given(tmp_path):
    controller = _controller(tmp_path)
    controller.lock("profiles.removed")  # already-translated text is never looked up again
    assert controller.status == "profiles.removed"


def test_device_removal_reads_the_active_profile_under_the_lock(tmp_path):
    from localvault.app.device_removal import RemovalGuard

    controller = _controller(tmp_path)
    active = controller.profiles.active_profile().id
    other = controller.profiles.create_profile("Other").id
    erased = []
    guard = RemovalGuard(controller, install_id=lambda: "x", erase=lambda profiles, pid: erased.append(pid) or [],
                         interval=0)
    real_active = controller.profiles.active_profile
    calls = {"n": 0}

    def switching():
        # The first read (outside the lock) still sees the old profile; meanwhile "other" is chosen and opened.
        calls["n"] += 1
        return real_active() if calls["n"] == 1 else SimpleNamespace(id=other)

    controller.profiles.active_profile = switching
    try:
        assert guard._erase_profile(other) is False
    finally:
        del controller.profiles.active_profile
    assert erased == [] and active != other and time.time()


def test_privacy_proof_sign_wipes_a_bytearray_key():
    from localvault import privacy_proof

    seed = bytes(range(1, 33))
    document = {"format": "example", "signature": None}
    expected = privacy_proof.sign(document, seed, "device-a")
    key = bytearray(seed)
    assert privacy_proof.sign(document, key, "device-a") == expected
    assert key == bytearray(32)  # zeroed once the key object was built
