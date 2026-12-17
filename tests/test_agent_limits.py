"""Limits on what an approved agent receives: "Passkeys only", "Allow commands that receive secrets" and their upgrade.

Synthetic values only. The gate refuses before the owner is asked; a switch turned on after an approval stops a
grant that has not been used yet.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from localvault.agent_gate import AgentGate, ClientInfo, Grant, Refusal
from localvault.settings import (
    VAULT_SWITCHES,
    AppSettings,
    agent_switch_upgrade,
    validated_vault_switches,
)

PASSWORD = "P@ss-SYNTHETIC-1234"
CLIENT = ClientInfo("session-a", "Claude Code", "claude.exe")
OTHER = ClientInfo("session-b", "Other agent", "node.exe")


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path))


def _entry(entry_id: str, origin: str, username: str = "u") -> dict:
    return {"id": entry_id, "kind": "web", "label": entry_id, "username": username, "password": PASSWORD,
            "scope": {"origin": origin, "ai_agents": True}, "policy": {"require_master_password": False}}


class FakeSession:
    def __init__(self, entries: list[dict], passkeys: list[dict] | None = None):
        self.entries = {e["id"]: e for e in entries}
        self._passkeys = passkeys or []

    def passkeys(self):
        return list(self._passkeys)

    def summaries(self):
        return [SimpleNamespace(id=e["id"], kind="web", label=e["label"], username=e["username"], scope=e["scope"])
                for e in self.entries.values()]

    def get_entry(self, entry_id):
        entry = self.entries.get(entry_id)
        return dict(entry) if entry else None


class FakeUi:
    def __init__(self):
        self.requests = []

    def confirm_agent(self, request):
        self.requests.append(request)
        return True


PASSKEY = {"credential_id": "cred-1", "rp_id": "passkey.example", "rp_name": "p", "user_id": "dQ", "user_name": "u",
           "user_display_name": "u"}


def _gate(settings, ui=None, log=None, fill_wait=0.05):
    session = FakeSession([_entry("pw", "https://www.paypal.com"), _entry("pk", "https://passkey.example")],
                          [PASSKEY])
    events = log if log is not None else []
    return AgentGate(lambda: session, settings, ui or FakeUi(), lambda e, r, item_id=None: events.append((e, r)),
                     is_pro=lambda: True, fill_wait=fill_wait)


def _settings(**changes):
    values = {"agents_enabled": True, "require_hello_for_agents": False, "agent_passkeys_only": False,
              "agent_commands": False}
    values.update(changes)
    return SimpleNamespace(**values)


def test_passkeys_only_refuses_a_site_without_a_passkey_before_asking() -> None:
    ui = FakeUi()
    log: list = []
    gate = _gate(_settings(agent_passkeys_only=True), ui, log)
    assert gate.request_login(CLIENT, "paypal.com", "pay") == Refusal("passkey_required")
    assert ui.requests == []
    assert ("agent.request", "denied") in log
    assert gate.take_for_origin("https://www.paypal.com") is None


def test_passkeys_only_still_allows_a_passkey_sign_in() -> None:
    gate = _gate(_settings(agent_passkeys_only=True))
    grant = gate.request_login(CLIENT, "passkey.example", "sign in")
    assert isinstance(grant, Grant) and grant.method == "passkey"
    assert gate.take_for_origin("https://passkey.example") is None  # never a password
    assert gate.take_passkey_for_origin("https://passkey.example", ["cred-1"]) is grant


def test_passkeys_only_turned_on_after_approval_stops_a_password_grant() -> None:
    settings = _settings()
    log: list = []
    gate = _gate(settings, log=log)
    grant = gate.request_login(CLIENT, "paypal.com", "pay")
    assert isinstance(grant, Grant) and grant.method == "password"
    settings.agent_passkeys_only = True
    assert gate.fill_login(CLIENT, grant.id) == Refusal("passkeys_only")
    assert gate.take_for_origin("https://www.paypal.com") is None
    settings.agent_passkeys_only = False
    assert gate.fill_login(CLIENT, grant.id) == Refusal("expired")  # the grant is gone, not paused
    assert ("agent.fill", "denied") in log


def test_password_grant_is_handed_out_once_when_the_mode_is_off() -> None:
    gate = _gate(_settings())
    grant = gate.request_login(CLIENT, "paypal.com", "pay")
    grant.armed_until = grant.expires
    assert gate.take_for_origin("https://www.paypal.com") is grant
    assert gate.take_for_origin("https://www.paypal.com") is None  # used


def test_login_grant_refused_when_disabled_locked_from_another_session_or_expired() -> None:
    now = [100.0]
    settings = _settings()
    sessions = [FakeSession([_entry("pw", "https://www.paypal.com")])]
    gate = AgentGate(lambda: sessions[0], settings, FakeUi(), None, is_pro=lambda: True, clock=lambda: now[0],
                     locked_wait=0.0, fill_wait=0.01)
    grant = gate.request_login(CLIENT, "paypal.com", "pay")
    assert gate.fill_login(OTHER, grant.id) == Refusal("not_yours")
    settings.agents_enabled = False
    assert gate.fill_login(CLIENT, grant.id) == Refusal("disabled")
    assert gate.take_for_origin("https://www.paypal.com") is None
    settings.agents_enabled = True
    sessions[0] = None
    assert gate.request_login(CLIENT, "paypal.com", "pay") == Refusal("locked")
    sessions[0] = FakeSession([_entry("pw", "https://www.paypal.com")])
    now[0] += 301
    assert gate.fill_login(CLIENT, grant.id) == Refusal("expired")


def test_password_never_in_a_reply_or_log() -> None:
    log: list = []
    gate = _gate(_settings(agent_passkeys_only=True), log=log)
    replies = [gate.request_login(CLIENT, "paypal.com", "x"), gate.list_secrets(CLIENT),
               gate.request_run(CLIENT, "r", {"K": "lgk://x/key"}, ["C:\\a.exe"], "C:\\w", 10, "p")]
    assert replies[1] == Refusal("passkeys_only") and replies[2] == Refusal("passkeys_only")
    assert PASSWORD not in json.dumps([str(r) for r in replies]) + json.dumps(log)


# ---------------------------------------------------------------- the switches as settings
def test_new_switches_are_vault_switches_off_by_default(tmp_path) -> None:
    assert {"agent_passkeys_only", "agent_commands"} <= set(VAULT_SWITCHES)
    settings = AppSettings()
    assert settings.agent_passkeys_only is False and settings.agent_commands is False
    path = tmp_path / "settings.json"
    AppSettings(agent_passkeys_only=True, agent_commands=True).save(path)
    text = path.read_text(encoding="utf-8")
    assert "agent_commands" not in text and "agent_passkeys_only" not in text  # kept in the vault only
    assert validated_vault_switches({"agent_commands": "yes", "agent_passkeys_only": 1}) == {
        "agent_commands": False, "agent_passkeys_only": False}


@pytest.mark.parametrize(("record", "expected"), [
    ({"agents_enabled": True}, {"agent_commands": True}),       # agents on before the switch: runs keep working
    ({"agents_enabled": False}, {"agent_commands": False}),
    ({"agents_enabled": "true"}, {"agent_commands": False}),    # only exactly true
    ({}, {"agent_commands": False}),                            # a new vault
    ({"agents_enabled": True, "agent_commands": False}, {}),    # the owner's own choice stays
    ("not a dict", {}),
])
def test_upgrade_keeps_a_configured_run_working_and_turns_nothing_else_on(record, expected) -> None:
    assert agent_switch_upgrade(record) == expected


def test_stored_record_without_the_switch_is_upgraded() -> None:
    from localvault.app import developer_prefs

    class Session:
        def __init__(self, value):
            self.value = value

        def _read_prefs(self):
            return {developer_prefs.PREF_KEY: self.value}

    old_on = developer_prefs.stored(Session({"schema": 1, "agents_enabled": True, "agent_items": ["a"]}))
    assert old_on["agent_commands"] is True and old_on["agent_passkeys_only"] is False
    old_off = developer_prefs.stored(Session({"schema": 1, "agents_enabled": False}))
    assert old_off["agent_commands"] is False
    chosen = developer_prefs.stored(Session({"schema": 1, "agents_enabled": True, "agent_commands": False}))
    assert chosen["agent_commands"] is False
    assert developer_prefs.off()["agent_commands"] is False and developer_prefs.off()["agent_passkeys_only"] is False


def test_turning_agents_on_now_leaves_commands_off() -> None:
    """A switch the owner changes today never passes through the upgrade: enabling agents grants no runs."""
    assert validated_vault_switches({"agents_enabled": True}) == {"agents_enabled": True}


def test_developer_page_state_and_bridge_accept_the_switches() -> None:
    import inspect

    from localvault.api import bridge_app
    from localvault.app.developer import DeveloperService

    source = inspect.getsource(bridge_app)
    assert '"passkeys_only", "commands"' in source
    calls: list = []
    service = DeveloperService.__new__(DeveloperService)
    service._controller = SimpleNamespace(settings=SimpleNamespace(
        agents_enabled=True, require_hello_for_agents=False, agent_passkeys_only=False, agent_commands=False))
    service._session = lambda: None
    service._confirm_access = lambda: calls.append("confirm")
    service._update = lambda **changes: calls.append(changes)
    service.set_agents("commands", True)
    service.set_agents("commands", False)
    service.set_agents("passkeys_only", True)
    service.set_agents("passkeys_only", False)
    # More access (commands on, passkeys only off) asks for Windows Hello or the master password first.
    assert calls == ["confirm", {"agent_commands": True}, {"agent_commands": False}, {"agent_passkeys_only": True},
                     "confirm", {"agent_passkeys_only": False}]
    state = service._agents_state()
    assert state["commands"] is False and state["passkeys_only"] is False
