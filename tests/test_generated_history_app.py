"""Recently generated passwords on Windows (contract 2026-12-01): what is recorded (G3), where it is stored and
where it never goes (G4: sync, exports, re-sealed backups), the bridge calls (G5), the broker actions (G6, G7) and
locked / duress / travel (G8)."""
from __future__ import annotations

import json
import time

import pytest
from test_api_bridge import KDF, Bus, Ops, Sched

from localvault import generated_history as gh
from localvault import licensing
from localvault.api.bridge import Api
from localvault.app import generated_store
from localvault.app.controller import WebController
from localvault.profiles import ProfileManager
from localvault.settings import AppSettings
from localvault.web.ui_port import WebUiPort

MASTER = "master password 12"


class FakeClipboard:
    def __init__(self, timeout=30):
        self.timeout_seconds = timeout
        self.copied: list[str] = []

    def copy(self, text):
        self.copied.append(text)

    def copy_for(self, text, seconds):
        self.copied.append(text)

    def clear(self):
        pass


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    controller.clipboard = FakeClipboard()
    api = Api(controller, WebUiPort(Bus(), timeout=1), Ops())
    # Showing or copying a kept value asks first: Windows Hello answers yes here.
    controller.hello_reauth = lambda title, lease: True
    assert api.vault_create(MASTER, MASTER)["ok"] is True
    return api


def _session(api):
    return api._controller.session


def _generate(api):
    reply = api.generator_generate({"mode": "password", "length": 20})
    assert reply["ok"] is True
    return reply["value"]


def _stored(api):
    return _session(api)._read_prefs().get(gh.PREF_KEY)


# ------------------------------------------------------------------ G3 / G5
def test_copy_records_only_values_generated_in_this_unlock(api):
    value = _generate(api)
    assert api.generator_copy(value)["ok"] is True
    assert api.generator_copy("typed by hand 123")["ok"] is True
    rows = api.generator_history()["entries"]
    assert len(rows) == 1 and set(rows[0]) == {"id", "created_at"}
    assert value not in json.dumps(api.generator_history())
    assert api.generator_history_reveal(rows[0]["id"])["value"] == value
    assert _stored(api)["schema"] == 1 and [e["value"] for e in _stored(api)["entries"]] == [value]


def test_lock_forgets_the_generated_values(api):
    value = _generate(api)
    api.vault_lock()
    assert api.vault_unlock(MASTER)["state"] == "unlocked"
    api.generator_copy(value)  # generated before the lock: the page cannot plant it now
    assert api.generator_history()["entries"] == []


def test_list_calls_while_locked_say_locked(api):
    api.vault_lock()
    for call in (api.generator_history, api.generator_history_clear):
        assert call()["error"]["code"] == "locked"
    for call in (api.generator_history_reveal, api.generator_history_copy, api.generator_history_delete):
        assert call("0123456789abcdef")["error"]["code"] == "locked"


def test_copy_from_the_list_uses_the_clipboard_guard(api):
    value = _generate(api)
    api.generator_copy(value)
    entry_id = api.generator_history()["entries"][0]["id"]
    clipboard = api._controller.clipboard
    clipboard.copied.clear()
    reply = api.generator_history_copy(entry_id)
    assert reply["ok"] is True and reply["clear_seconds"] == 30 and "message" in reply
    assert clipboard.copied == [value]
    assert value not in json.dumps(reply)


def test_reveal_and_copy_from_the_list_ask_first(api, monkeypatch):
    from localvault.secret_text import SecretText

    value = _generate(api)
    api.generator_copy(value)
    entry_id = api.generator_history()["entries"][0]["id"]
    clipboard = api._controller.clipboard
    clipboard.copied.clear()
    api._controller.hello_reauth = lambda title, lease: False
    asked = []

    def cancel(title, message):
        asked.append(title)
        return None

    monkeypatch.setattr(api._port, "ask_password", cancel)
    for call in (api.generator_history_reveal, api.generator_history_copy):
        reply = call(entry_id)
        assert reply["ok"] is False and reply["error"]["code"] == "cancelled"
        assert value not in json.dumps(reply)
    assert len(asked) == 2 and clipboard.copied == []
    monkeypatch.setattr(api._port, "ask_password", lambda title, message: SecretText.from_str("not the master 1"))
    assert api.generator_history_reveal(entry_id)["error"]["code"] == "not_authorized"
    monkeypatch.setattr(api._port, "ask_password", lambda title, message: SecretText.from_str(MASTER))
    assert api.generator_history_reveal(entry_id)["value"] == value


def test_delete_is_idempotent_and_clear_empties(api):
    for _ in range(3):
        api.generator_copy(_generate(api))
    rows = api.generator_history()["entries"]
    assert len(rows) == 3
    assert api.generator_history_delete(rows[0]["id"])["ok"] is True
    assert api.generator_history_delete(rows[0]["id"])["ok"] is True
    assert len(api.generator_history()["entries"]) == 2
    assert api.generator_history_reveal(rows[0]["id"])["error"]["code"] == "not_found"
    assert api.generator_history_clear()["ok"] is True
    assert api.generator_history()["entries"] == [] and _stored(api) is None
    assert api.generator_history_reveal("bad id")["error"]["code"] == "not_found"


def test_saved_login_takes_the_entry_out(api):
    value = _generate(api)
    api.generator_copy(value)
    assert len(api.generator_history()["entries"]) == 1
    _session(api).upsert_web(origin="https://shop.example", username="me", password=value)
    assert api.generator_history()["entries"] == []


def test_editor_records_a_regenerated_password_at_save(api, monkeypatch):
    seen = []
    original = generated_store.record

    def spy(session, value, **kw):
        seen.append((value, kw))
        return original(session, value, **kw)

    monkeypatch.setattr(generated_store, "record", spy)
    draft = api.login_new()
    draft_id = draft["draft_id"]
    api.login_update(draft_id, {"urls": [{"url": "https://new.example/signup", "match": "host"}],
                                "username": "ann"})
    api.login_regenerate(draft_id, "Random")
    assert api.login_save(draft_id)["ok"] is True
    assert len(seen) == 1 and seen[0][1]["origin"] == "https://new.example/signup"
    # The login now holds it, so the list stays empty (G5: net effect).
    assert api.generator_history()["entries"] == []


def test_editor_password_changed_after_regenerate_is_not_recorded(api, monkeypatch):
    seen = []
    monkeypatch.setattr(generated_store, "record", lambda *a, **k: seen.append(a))
    draft_id = api.login_new()["draft_id"]
    api.login_update(draft_id, {"urls": [{"url": "https://new.example", "match": "host"}], "username": "ann"})
    api.login_regenerate(draft_id, "Random")
    api.login_update(draft_id, {"password": "typed by hand 12345"})
    assert api.login_save(draft_id)["ok"] is True
    assert seen == []


def test_editor_records_when_the_save_fails(api, monkeypatch):
    from localvault.vault import VaultError

    draft_id = api.login_new()["draft_id"]
    api.login_update(draft_id, {"urls": [{"url": "https://new.example", "match": "host"}], "username": "ann"})
    api.login_regenerate(draft_id, "Random")

    def fail(*_a, **_k):
        raise VaultError("disk full")

    monkeypatch.setattr(type(_session(api)), "create_web_login", fail)
    assert api.login_save(draft_id)["ok"] is False
    rows = api.generator_history()["entries"]
    assert len(rows) == 1 and rows[0]["origin"] == "https://new.example"


# ------------------------------------------------------------------- G4
def test_never_in_sync_states(api):
    from localvault.sync.vault_bridge import local_view

    value = _generate(api)
    api.generator_copy(value)
    assert _stored(api) is not None

    class Lease:
        def check(self):
            pass

    view = local_view(_session(api), Lease(), device_id="dev-a", now=int(time.time()), collections=True,
                      icons=True)
    text = json.dumps({k: repr(v) for k, v in view.items()})
    assert value not in text and gh.PREF_KEY not in text


def test_exports_never_include_it(api, tmp_path):
    from localvault.export import export_csv, export_json

    value = _generate(api)
    api.generator_copy(value)
    _session(api).upsert_web(origin="https://bank.example", username="me", password="bank-password-1")
    for writer, name in ((export_csv, "out.csv"), (export_json, "out.json")):
        path = tmp_path / name
        writer(_session(api), path)
        data = path.read_bytes().decode("utf-8")
        assert "bank-password-1" in data and value not in data and gh.PREF_KEY not in data


def test_resealed_backup_strips_it_and_keeps_travel_mode(api):
    from localvault.backup_single import without_share_records
    from localvault.config import read_json

    session = _session(api)
    value = _generate(api)
    api.generator_copy(value)
    session._commit_prefs({"travel_mode": {"on": False, "collections": [], "tags": [], "since": 1}})
    resealed = without_share_records(session)(read_json(session.path))
    opened = []
    session.resealed(resealed, lambda payload: opened.append(json.loads(json.dumps(payload))))
    prefs = opened[0].get("preferences", {})
    assert gh.PREF_KEY not in prefs and "travel_mode" in prefs
    assert _stored(api) is not None  # the live vault keeps its list


def _backup_prefs(path, backup_password, scratch):
    """The preferences of the vault inside the full backup at *path*, opened with the master password."""
    from localvault.backup_full_restore import _full_read_container
    from localvault.vault import unlock_vault

    found = {}

    def on_entry(entry, data):
        if entry["kind"] == "vault":
            found["vault"] = data

    _full_read_container(path, backup_password, on_entry=on_entry)
    scratch.mkdir(parents=True)
    (scratch / "vault.json").write_bytes(found["vault"])
    session = unlock_vault(scratch / "vault.json", MASTER)
    try:
        return session._read_prefs()
    finally:
        session.lock()


def test_scheduled_and_full_backups_leave_the_list_out(api, tmp_path, monkeypatch):
    from datetime import datetime
    from types import SimpleNamespace

    import localvault.backup as backup_module
    from localvault import recovery
    from localvault.app.schedule import ScheduleRunner
    from localvault.backup_key import build_record, derive_backup_key, new_kdf
    from localvault.backup_schedule import SCHEDULED_DIR_NAME

    cheap = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}
    monkeypatch.setattr(backup_module, "BACKUP_KDF", {**backup_module.BACKUP_KDF, **cheap})
    backup_password = "synthetic backup password 7"
    value = _generate(api)
    api.generator_copy(value)
    session = _session(api)
    session.upsert_web(origin="https://kept.example", username="me", password="kept-password-1")
    assert _stored(api) is not None
    controller = api._controller
    profile = controller.profiles.active_profile()

    # Scheduled backup: the real runner and backup writer, run inline.
    key = derive_backup_key(backup_password, new_kdf(parameters=cheap))
    try:
        record = build_record(key, now=int(time.time()), set_by="set", reset_authority=None)
    finally:
        key.wipe()
    session.set_scheduled_backup_key(record)
    controller.settings.scheduled_backup_frequency = "daily"
    keys = SimpleNamespace(on_change=[], schedule_record=lambda: ("set", record), protected_names=lambda: (),
                           files_lock=None)
    runner = ScheduleRunner(controller, Bus(), spawn=lambda fn: fn(), keys=keys, now=datetime.now)
    assert runner.check() is True
    scheduled = list((controller.profiles.backups_dir(profile.id) / SCHEDULED_DIR_NAME).glob("*.lgk"))
    assert len(scheduled) == 1, scheduled

    # Full backup (Recovery center): the real writer, from the profile folder.
    full = tmp_path / "out" / "full.lgkfull"
    full.parent.mkdir()
    recovery.create_recovery_backup(full, profile_dir=controller.profiles.profile_dir(profile.id),
                                    profile_name=profile.name, backup_password=backup_password,
                                    vault_password=MASTER)

    for index, path in enumerate((scheduled[0], full)):
        prefs = _backup_prefs(path, backup_password, tmp_path / f"open{index}")
        assert gh.PREF_KEY not in prefs, path
        assert value not in json.dumps(prefs)
    assert _stored(api) is not None  # the live vault keeps its list


# ------------------------------------------------------------------- G8
def test_duress_vault_has_its_own_list(api):
    password, second = MASTER, "orange tractor sunset"
    assert api.duress_setup(password, second, second, 6, [])["ok"] is True
    real = _generate(api)
    api.generator_copy(real)
    api.vault_lock()
    assert api.vault_unlock(second)["state"] == "unlocked"
    assert api.generator_history()["entries"] == []
    decoy = _generate(api)
    api.generator_copy(decoy)
    rows = api.generator_history()["entries"]
    assert len(rows) == 1 and api.generator_history_reveal(rows[0]["id"])["value"] == decoy


def test_travel_hidden_login_still_prunes(api):
    value = _generate(api)
    api.generator_copy(value)
    session = _session(api)
    session.upsert_web(origin="https://hidden.example", username="me", password=value)
    entry_id = session.find_web("https://hidden.example")[0]["id"]
    assert session.add_entry_tags(entry_id, ["trip"]) is True
    session._commit_prefs({"travel_mode": {"on": True, "collections": [], "tags": ["trip"], "since": 1}})
    from localvault.travel import hidden_id_set

    assert entry_id in hidden_id_set(session)
    assert generated_store.read(session) == []


def test_editor_use_this_from_the_generator_sheet_counts(api, monkeypatch):
    seen = []
    monkeypatch.setattr(generated_store, "record", lambda session, value, **kw: seen.append(value))
    draft_id = api.login_new()["draft_id"]
    value = _generate(api)
    api.login_update(draft_id, {"urls": [{"url": "https://new.example", "match": "host"}], "username": "ann",
                                "password": value})
    assert api.login_save(draft_id)["ok"] is True
    assert seen == [value]
