"""Developer switches in the vault's encrypted preferences (owner decision D11): migration, locked = off, backups."""
from __future__ import annotations

import json

import pytest
from test_app_developer import KDF, MASTER, Bus, Port, Sched

from localvault.app import developer_prefs
from localvault.app.controller import WebController
from localvault.app.developer import DeveloperService
from localvault.profiles import ProfileManager
from localvault.settings import VAULT_SWITCHES, AppSettings

LEGACY = {"developer_cli": True, "developer_cli_items": ["cli-1"], "developer_ssh_agent": True,
          "developer_ssh_keys": ["key-1"], "agents_enabled": True, "require_hello_for_agents": True,
          "agent_items": ["item-1"]}
# Switches added later: a save that does not name them keeps them off; a record or file from before they existed
# keeps runs on when it had agents on (settings.agent_switch_upgrade).
SAVED = {**LEGACY, "agent_passkeys_only": False, "agent_commands": False}
MIGRATED = {**LEGACY, "agent_passkeys_only": False, "agent_commands": True}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    settings_file = tmp_path / "settings.json"
    monkeypatch.setattr("localvault.settings.settings_path", lambda: settings_file)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    developer_prefs.attach(controller)
    controller.create(MASTER, MASTER)
    return controller, settings_file


def _switches(settings) -> dict:
    return {name: getattr(settings, name) for name in VAULT_SWITCHES}


def _write_legacy(path, **extra) -> None:
    raw = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"version": 8}
    raw.update(LEGACY, **extra)
    path.write_text(json.dumps(raw), encoding="utf-8")


def _as_vault_of_an_older_version(controller) -> None:
    """Lock the vault with no stored switches, as a version before the move left it."""
    controller.session._commit_prefs({developer_prefs.PREF_KEY: None})
    controller.lock()


def test_hooks_run_before_every_other_hook(env):
    controller, _ = env
    order = []
    controller.on_unlock.append(lambda: order.append(controller.settings.developer_cli))
    controller.on_lock.append(lambda: order.append(controller.settings.developer_cli))
    developer_prefs.save(controller, developer_cli=True)
    controller.lock()
    controller.unlock(MASTER)
    assert order == [False, True]  # the lock hook already saw "off"; the unlock hook already saw the vault's "on"


def test_locked_vault_reads_every_switch_off_and_unlock_restores_them(env):
    controller, settings_file = env
    developer_prefs.save(controller, **LEGACY)
    assert _switches(controller.settings) == SAVED
    controller.lock()
    assert _switches(controller.settings) == developer_prefs.off()
    assert all(not value for value in _switches(controller.settings).values())
    controller.unlock(MASTER)
    assert _switches(controller.settings) == SAVED
    controller.settings.save()  # a general settings save never writes them to the file
    assert not any(name in json.loads(settings_file.read_text(encoding="utf-8")) for name in VAULT_SWITCHES)


def test_editing_the_plain_settings_file_turns_nothing_on(env):
    controller, settings_file = env
    # A vault that already stored its switches ignores the file (and the old values are removed from it).
    developer_prefs.save(controller, developer_cli=False)
    controller.lock()
    _write_legacy(settings_file)
    assert AppSettings.load().developer_cli is False  # never read from the file
    controller.unlock(MASTER)
    assert _switches(controller.settings) == developer_prefs.off()
    assert not any(name in json.loads(settings_file.read_text(encoding="utf-8")) for name in VAULT_SWITCHES)


def test_one_time_migration_moves_plain_values_into_the_vault(env):
    controller, settings_file = env
    _as_vault_of_an_older_version(controller)
    _write_legacy(settings_file)
    controller.settings = AppSettings.load()
    assert _switches(controller.settings) == developer_prefs.off()  # the file's values are not used while locked
    controller.settings.save()  # an unrelated save keeps the old values until an unlock moves them
    assert json.loads(settings_file.read_text(encoding="utf-8"))["developer_cli"] is True
    controller.unlock(MASTER)
    assert _switches(controller.settings) == MIGRATED
    assert developer_prefs.stored(controller.session) == MIGRATED
    raw = json.loads(settings_file.read_text(encoding="utf-8"))
    assert not any(name in raw for name in VAULT_SWITCHES) and raw["version"] == 8
    controller.lock()
    controller.unlock(MASTER)
    assert _switches(controller.settings) == MIGRATED


def test_a_vault_opened_once_never_takes_switches_from_the_file(env):
    controller, settings_file = env
    # The first unlock stored the switches (all off) although the file had none to move.
    assert developer_prefs.stored(controller.session) == developer_prefs.off()
    controller.lock()
    _write_legacy(settings_file)
    controller.unlock(MASTER)
    assert _switches(controller.settings) == developer_prefs.off()
    assert developer_prefs.stored(controller.session) == developer_prefs.off()
    assert not any(name in json.loads(settings_file.read_text(encoding="utf-8")) for name in VAULT_SWITCHES)


def test_migration_validates_old_values(env):
    controller, settings_file = env
    _as_vault_of_an_older_version(controller)
    raw = {"version": 8, "developer_cli": "yes", "agents_enabled": 1, "developer_ssh_keys": ["ok", 3, ""]}
    settings_file.write_text(json.dumps(raw), encoding="utf-8")
    controller.unlock(MASTER)
    assert _switches(controller.settings) == {**developer_prefs.off(), "developer_ssh_keys": ["ok"]}


def test_a_duress_session_neither_migrates_nor_drops_old_values(env, monkeypatch):
    controller, settings_file = env
    _as_vault_of_an_older_version(controller)
    _write_legacy(settings_file)
    monkeypatch.setattr(developer_prefs, "_is_decoy", lambda session: True)
    controller.unlock(MASTER)
    assert _switches(controller.settings) == developer_prefs.off()
    assert developer_prefs.stored(controller.session) is None
    assert json.loads(settings_file.read_text(encoding="utf-8"))["developer_cli"] is True


def test_an_unreadable_preference_reads_off(env, monkeypatch):
    controller, _ = env
    developer_prefs.save(controller, developer_cli=True)
    controller.lock()

    def broken(session):
        raise ValueError("damaged")
    monkeypatch.setattr(developer_prefs, "stored", broken)
    controller.unlock(MASTER)
    assert controller.settings.developer_cli is False


def test_save_refuses_while_locked_and_unknown_names(env):
    controller, _ = env
    with pytest.raises(ValueError):
        developer_prefs.save(controller, website_icons=True)
    controller.lock()
    with pytest.raises(RuntimeError):
        developer_prefs.save(controller, developer_cli=True)
    assert controller.settings.developer_cli is False


def test_developer_service_writes_the_vault_and_keeps_setup_values_in_the_file(env):
    controller, settings_file = env
    service = DeveloperService(controller, Port(), pipe=lambda: "pipe", spawn=lambda fn: None)
    service.set_cli(True)
    assert developer_prefs.stored(controller.session)["developer_cli"] is True
    service._update(developer_saved_git={"commit.gpgsign": {"previous": None, "applied": "true"}})
    raw = json.loads(settings_file.read_text(encoding="utf-8"))
    assert "developer_cli" not in raw and raw["developer_saved_git"]
    controller.lock()
    assert service.cli_enabled() == {"enabled": False}


def test_backups_never_carry_the_switches():
    from localvault.backup_single import strip_device_local_preferences

    payload = {"preferences": {developer_prefs.PREF_KEY: {"schema": 1, **LEGACY}, "travel_mode": {"on": False}}}
    strip_device_local_preferences(payload)
    assert payload == {"preferences": {"travel_mode": {"on": False}}}


def test_cli_and_agents_answer_locked_without_an_unlock_prompt():
    from types import SimpleNamespace

    from localvault.agent_gate import AgentGate
    from localvault.cli_service import CliService

    prompts = []
    host = SimpleNamespace(settings=AppSettings(), session=None, ensure_unlocked=lambda: prompts.append(1))
    reply = CliService(host).dispatch({"action": "list"}, None)
    assert reply["ok"] is False and reply["error"] == "locked" and prompts == []
    host.session = object()  # unlocked, switch off: the ordinary refusal
    assert CliService(host).dispatch({"action": "list"}, None)["error"] == "cli_disabled"

    session = {"value": None}
    gate = AgentGate(session=lambda: session["value"], settings=AppSettings(), ui=None,
                     request_unlock=lambda: prompts.append(1))
    assert gate._gate().reason == "locked" and prompts == []
    session["value"] = object()
    assert gate._gate().reason == "disabled"
