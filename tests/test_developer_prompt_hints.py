"""Unlock prompt hints for the developer channels: a plain, device-local list that may only open the unlock prompt
for a request arriving while the vault is locked. The vault's own switches decide everything after the unlock."""
from __future__ import annotations

import json
import threading
import time
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from test_cli_service import CLIENT as LGK
from test_ssh_agent_service import CLIENT, DATA, FakeHost, _blob, _service
from test_web_host import KDF, MASTER, Bus, Fake, FakeAgent, Port, Sched, Window

from localvault.agent_gate import AgentGate, Refusal
from localvault.app import developer_prefs
from localvault.app.controller import WebController
from localvault.cli_service import CliService
from localvault.profiles import ProfileManager
from localvault.settings import (
    PROMPT_HINT_CHANNELS,
    VAULT_SWITCHES,
    AppSettings,
    prompt_hinted,
    validated_prompt_hints,
)
from localvault.web.host import WebAgentHost

ALL = ["cli", "ssh_agent", "agents"]


# ---------------------------------------------------------------- the setting
def test_hint_list_is_validated():
    assert validated_prompt_hints(["agents", "cli", "cli", "ssh_agent", "agents"]) == ALL
    assert validated_prompt_hints(["developer_cli", "CLI", "", 1, None, ["cli"], {"cli": 1}, "ssh_agent"]) == [
        "ssh_agent"]
    for wrong in (None, "cli", {"cli": True}, 1, True, ("cli",)):
        assert validated_prompt_hints(wrong) == []
    assert tuple(ALL) == PROMPT_HINT_CHANNELS
    assert "developer_prompt_hints" not in VAULT_SWITCHES
    assert prompt_hinted(NS(), "cli") is False
    assert prompt_hinted(NS(developer_prompt_hints="cli"), "cli") is False
    assert prompt_hinted(NS(developer_prompt_hints=["cli"]), "cli") is True
    assert prompt_hinted(NS(developer_prompt_hints=["cli"]), "agents") is False


def test_hint_list_round_trips_through_the_settings_file(tmp_path):
    path = tmp_path / "settings.json"
    assert AppSettings().developer_prompt_hints == []
    AppSettings(developer_prompt_hints=["agents", "bogus", "cli", "cli"]).save(path)
    assert json.loads(path.read_text(encoding="utf-8"))["developer_prompt_hints"] == ["cli", "agents"]
    assert AppSettings.load(path).developer_prompt_hints == ["cli", "agents"]
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["developer_prompt_hints"] = {"cli": True}
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert AppSettings.load(path).developer_prompt_hints == []


# ---------------------------------------------------------------- mirroring
@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    settings_file = tmp_path / "settings.json"
    monkeypatch.setattr("localvault.settings.settings_path", lambda: settings_file)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    bus = Bus()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=bus,
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    developer_prefs.attach(controller)
    controller.create(MASTER, MASTER)
    host = WebAgentHost(controller, Port(), bus, window=Window(), unlock_timeout=0.5)
    prompts: list[int] = []

    def user_unlocks() -> bool:  # the unlock prompt, answered by the user with the master password
        prompts.append(1)
        controller.unlock(MASTER)
        return controller.is_unlocked()
    host.ensure_unlocked = user_unlocks
    return NS(controller=controller, settings_file=settings_file, host=host, prompts=prompts)


def _file_hints(path) -> list:
    return json.loads(path.read_text(encoding="utf-8")).get("developer_prompt_hints") if path.exists() else None


def _switches(settings) -> dict:
    return {name: getattr(settings, name) for name in VAULT_SWITCHES}


def _set_hints(env, hints) -> None:
    """The hint as a hand edit of the settings file would leave it at the next start (never a switch)."""
    env.controller.settings = replace(env.controller.settings, developer_prompt_hints=list(hints))
    env.controller.settings.save()


def test_save_and_unlock_mirror_the_vault_switches_and_lock_keeps_them(env):
    controller, settings_file = env.controller, env.settings_file
    developer_prefs.save(controller, developer_cli=True, agents_enabled=True)
    assert controller.settings.developer_prompt_hints == ["cli", "agents"]
    assert _file_hints(settings_file) == ["cli", "agents"]
    controller.lock()
    assert controller.settings.developer_prompt_hints == ["cli", "agents"]  # lock leaves them
    assert _switches(controller.settings) == developer_prefs.off()
    # The vault changed while the hints said otherwise: the next unlock puts them in step.
    _set_hints(env, ["cli"])
    controller.unlock(MASTER)
    assert controller.settings.developer_prompt_hints == ["cli", "agents"]
    controller.session._commit_prefs({developer_prefs.PREF_KEY: {"schema": 1, "developer_ssh_agent": True}})
    controller.lock()
    controller.unlock(MASTER)
    assert controller.settings.developer_prompt_hints == ["ssh_agent"]
    assert _file_hints(settings_file) == ["ssh_agent"]
    developer_prefs.save(controller, developer_ssh_agent=False)
    assert controller.settings.developer_prompt_hints == [] and _file_hints(settings_file) == []


def test_a_duress_session_neither_reads_nor_rewrites_the_hints(env, monkeypatch):
    controller, settings_file = env.controller, env.settings_file
    developer_prefs.save(controller, developer_cli=True)
    controller.lock()
    monkeypatch.setattr(developer_prefs, "_is_decoy", lambda session: True)
    controller.unlock(MASTER)
    developer_prefs.save(controller, developer_cli=False, developer_ssh_agent=True, agents_enabled=True)
    assert controller.settings.developer_prompt_hints == ["cli"]
    controller.lock()
    controller.unlock(MASTER)
    assert controller.settings.developer_prompt_hints == ["cli"] and _file_hints(settings_file) == ["cli"]


def test_a_failed_hint_write_is_ignored(env, monkeypatch):
    controller = env.controller

    def broken(self, path=None):
        raise OSError("read-only")
    monkeypatch.setattr(AppSettings, "save", broken)
    developer_prefs.save(controller, developer_cli=True)  # the switch is saved in the vault all the same
    assert developer_prefs.stored(controller.session)["developer_cli"] is True
    assert controller.settings.developer_prompt_hints == ["cli"]


def test_a_hand_written_hint_never_turns_a_switch_on(env):
    controller, settings_file = env.controller, env.settings_file
    controller.lock()
    raw = json.loads(settings_file.read_text(encoding="utf-8")) if settings_file.exists() else {"version": 8}
    raw["developer_prompt_hints"] = ALL
    settings_file.write_text(json.dumps(raw), encoding="utf-8")
    controller.settings = AppSettings.load()
    assert controller.settings.developer_prompt_hints == ALL
    assert _switches(controller.settings) == developer_prefs.off()
    controller.unlock(MASTER)
    assert _switches(controller.settings) == developer_prefs.stored(controller.session) == developer_prefs.off()
    assert controller.settings.developer_prompt_hints == [] and _file_hints(settings_file) == []


def test_waiting_for_the_switches_of_the_open_vault(env):
    controller, host = env.controller, env.host
    assert developer_prefs.ready(controller) and host.wait_developer_switches(0.0) is True
    controller.lock()
    assert not developer_prefs.ready(controller) and host.wait_developer_switches(1.0) is False
    controller.unlock(MASTER)
    setattr(controller, developer_prefs._LOADED_FOR, None)  # the session is published, its hooks not run yet
    assert host.wait_developer_switches(0.1) is False
    threading.Timer(0.1, developer_prefs.load, args=(controller,)).start()
    assert host.wait_developer_switches(5.0) is True


# ---------------------------------------------------------------- command line
def _note(env, switch: bool) -> str:
    controller = env.controller
    note = controller.session.item_service.create_note("Env", "A=1")
    developer_prefs.save(controller, developer_cli=switch, developer_cli_items=[note])
    return note


def test_cli_hint_with_the_switch_off_prompts_then_refuses(env):
    note = _note(env, False)
    asked = []
    env.host.approve_local_clients = lambda requests: asked.append(requests) or True
    for request in ({"action": "list"}, {"action": "read", "ref": f"lgk://{note}/notes"}):
        env.controller.lock()
        _set_hints(env, ["cli"])
        reply = CliService(env.host, deadline=10.0).dispatch(request, LGK)
        assert reply["ok"] is False and reply["error"] == "cli_disabled"
        assert env.controller.is_unlocked() and env.controller.settings.developer_prompt_hints == []
    assert len(env.prompts) == 2 and asked == []


def test_cli_switch_on_without_hint_answers_locked_without_prompt(env):
    _note(env, True)
    env.controller.lock()
    _set_hints(env, [])
    reply = CliService(env.host, deadline=10.0).dispatch({"action": "list"}, None)
    assert reply["ok"] is False and reply["error"] == "locked" and env.prompts == []


def test_cli_hint_with_the_switch_on_prompts_then_asks_for_approval(env):
    note = _note(env, True)
    assert env.controller.settings.developer_prompt_hints == ["cli"]
    env.controller.lock()
    asked = []
    env.host.approve_local_clients = lambda requests: asked.append([r.item_id for r in requests]) or True
    reply = CliService(env.host, deadline=10.0).dispatch({"action": "read", "ref": f"lgk://{note}/notes"}, LGK)
    assert reply == {"ok": True, "value": "A=1"}
    assert env.prompts == [1] and asked == [[note]]
    env.controller.lock()
    env.host.approve_local_clients = lambda requests: asked.append("no") and False
    reply = CliService(env.host, deadline=10.0).dispatch({"action": "read", "ref": f"lgk://{note}/notes"}, LGK)
    assert reply["error"] == "denied"


# ---------------------------------------------------------------- agents
class _Vault:
    """A gate's view of the app: locked until the prompt is answered, switches from the vault after that."""

    def __init__(self, *, hints, switch_on, pro=True, delay_load=False):
        self.session = None
        self.settings = AppSettings(developer_prompt_hints=list(hints))
        self.switch_on = switch_on
        self.prompts = 0
        self.delay_load = delay_load
        self.gate = AgentGate(lambda: self.session, lambda: self.settings, ui=None, is_pro=lambda: pro,
                              request_unlock=self.unlock, locked_wait=2.0,
                              await_switches=self.await_switches)

    def _load(self):
        self.settings = replace(self.settings, agents_enabled=self.switch_on)

    def unlock(self):
        self.prompts += 1
        self.session = object()
        if not self.delay_load:
            self._load()

    def await_switches(self, timeout):
        if self.delay_load:  # the unlock hooks ran only now
            self._load()
        return True


def test_agents_hint_with_the_switch_off_prompts_then_refuses():
    vault = _Vault(hints=["agents"], switch_on=False)
    session, refused = vault.gate._ready("agent.search")
    assert session is None and refused == Refusal("disabled") and vault.prompts == 1


def test_agents_switch_on_without_hint_answers_locked_without_prompt():
    vault = _Vault(hints=["cli", "ssh_agent"], switch_on=True)
    session, refused = vault.gate._ready("agent.search")
    assert session is None and refused == Refusal("locked") and vault.prompts == 0
    assert vault.gate.list_sites(NS(client_id="c", name="n", process="p")) == Refusal("locked")


def test_agents_hint_with_the_switch_on_prompts_then_serves():
    for delay in (False, True):
        vault = _Vault(hints=["agents"], switch_on=True, delay_load=delay)
        session, refused = vault.gate._ready("agent.search")
        assert refused is None and session is vault.session and vault.prompts == 1


def test_agents_hint_never_skips_pro_and_never_opens_the_other_gates():
    vault = _Vault(hints=["agents"], switch_on=True, pro=False)
    assert vault.gate._ready("agent.search") == (None, Refusal("pro")) and vault.prompts == 0
    vault = _Vault(hints=["agents"], switch_on=True)
    assert vault.gate._gate() == Refusal("locked")  # releases and the broker's take stay refused while locked
    assert vault.gate.release_run(NS(client_id="c"), "grant") == Refusal("locked")
    assert vault.gate._page("https://example.com") is None and vault.prompts == 0


def test_agent_service_waits_for_the_vault_switches(env):
    from localvault.app.agent_gate_service import AgentGateService

    service = AgentGateService(env.host)
    assert service.gate._await_switches == env.host.wait_developer_switches


# ---------------------------------------------------------------- SSH agent
def _locked_ssh_host(*, hints, vault_switch):
    host = FakeHost(unlocked=False, allow=("ed",))
    host.settings = NS(developer_ssh_agent=False, developer_ssh_keys=[], developer_prompt_hints=list(hints))

    def user_unlocks():
        host.unlock_calls += 1
        host.unlocked = True
        host.settings = NS(developer_ssh_agent=vault_switch, developer_ssh_keys=["ed"],
                           developer_prompt_hints=list(hints))
        return True
    host.ensure_unlocked = user_unlocks
    return host


def test_ssh_hint_lists_nothing_and_signs_nothing_while_locked():
    host = _locked_ssh_host(hints=["ssh_agent"], vault_switch=True)
    host.ensure_unlocked = lambda: False  # the prompt is not answered
    assert _service(host).identities() == []
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is None
    assert host.asked == []


def test_ssh_hint_with_the_switch_off_prompts_then_refuses():
    host = _locked_ssh_host(hints=["ssh_agent"], vault_switch=False)
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is None
    assert host.unlock_calls == 1 and host.asked == []
    assert _service(host).identities() == []  # unlocked, switch off: nothing offered


def test_ssh_switch_on_without_hint_signs_nothing_and_never_prompts():
    host = _locked_ssh_host(hints=["cli", "agents"], vault_switch=True)
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is None
    assert host.unlock_calls == 0 and host.asked == []


def test_ssh_hint_with_the_switch_on_prompts_then_signs_after_approval():
    host = _locked_ssh_host(hints=["ssh_agent"], vault_switch=True)
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is not None
    assert host.unlock_calls == 1 and [r.item_id for r in host.asked] == ["ed"]
    host.unlocked, host.approve = False, False
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is None  # approval still needed


def test_ssh_pipe_follows_the_vault_switch_and_the_hint_while_locked(env):
    controller, host = env.controller, env.host
    made: list = []
    host.post = lambda fn: fn()
    host.start_integrations(pipe=Fake, hotkey=Fake, monitor=Fake, tray=Fake, overlay=Fake,
                            ssh_agent=lambda h: made.append(FakeAgent(h)) or made[-1])
    assert host.ssh_agent_status() == "off"
    developer_prefs.save(controller, developer_ssh_agent=True)
    assert host.apply_ssh_agent() == "running"
    controller.lock()
    assert host.ssh_agent_status() == "running"  # hinted: up while locked, as before the move
    from localvault.ssh_agent import SshAgentService

    assert SshAgentService(host).identities() == []  # but it lists nothing while locked
    # The vault's switch turned off (by another path): the next unlock takes the pipe down.
    controller.unlock(MASTER)
    controller.session._commit_prefs({developer_prefs.PREF_KEY: {"schema": 1}})
    controller.lock()
    assert host.ssh_agent_status() == "running"
    controller.unlock(MASTER)
    assert host.ssh_agent_status() == "off" and controller.settings.developer_prompt_hints == []
    controller.lock()
    assert host.ssh_agent_status() == "off"  # no hint, no pipe while locked
    _set_hints(env, ["ssh_agent"])  # a hand-written hint: up while locked, never a switch
    host.apply_ssh_agent()
    assert host.ssh_agent_status() == "running"
    controller.unlock(MASTER)
    assert host.ssh_agent_status() == "off" and controller.settings.developer_ssh_agent is False
    host.stop_integrations()


def test_ssh_unlock_waits_for_the_switches_before_it_reads_them():
    host = _locked_ssh_host(hints=["ssh_agent"], vault_switch=True)
    locked_settings = host.settings
    unlock_and_load = host.ensure_unlocked
    loaded = {}

    def publish_before_hooks():  # the session is open, its hooks have not loaded the switches yet
        unlock_and_load()
        loaded["settings"], host.settings = host.settings, locked_settings
        return True

    def hooks_done(timeout):
        host.settings = loaded["settings"]
        return True
    host.ensure_unlocked = publish_before_hooks
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is None  # no wait: nothing offered
    host.unlocked = False
    host.settings = locked_settings
    host.wait_developer_switches = hooks_done
    started = time.monotonic()
    assert _service(host).sign(_blob("ed25519"), DATA, 0, CLIENT, "github.com") is not None
    assert time.monotonic() - started < 10
