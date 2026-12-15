"""The extension popup's Unlock button (unlock_browser, 2026-12-01): the same unlock prompt a fill shows, a status
reply only, the same gates as every other action, and a bound on prompts."""
from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pytest
from test_security_audit_ipc import _Broker as _AuditBroker
from test_security_audit_ipc import _frame, _pipe_server, _run_native_host
from test_web_host import MASTER, env, request  # noqa: F401 - env is a fixture

import localvault.browser_ancestry as ancestry
import localvault.native_host as native_host
import localvault.pipe_transport as pipe
from localvault.browser_broker import BrowserBroker
from localvault.config import EXTENSION_ORIGINS
from localvault.session_guard import SessionGuard, StaleSession
from localvault.settings import AppSettings
from localvault.vault import create_vault

ORIGIN = "https://example.test"
CONTEXT = json.dumps([17, "popup", ORIGIN, "operation-redacted"])
KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
REPLY_KEYS = {"ok", "unlocked", "error"}


class _Host(BrowserBroker):
    """A broker host whose lock state and unlock prompt the test steers."""

    def __init__(self) -> None:
        self.guard = SessionGuard("redacted-profile")
        self.guard.open(3600)
        self.settings = AppSettings(auto_lock_seconds=0, browser_enabled=True)
        self.active_profile = SimpleNamespace(id="redacted-profile", name="Redacted", color="#123456")
        self._remote_busy = False
        self.last_extension_seen = 0.0
        self.last_extension_version = ""
        self.locked = True
        self.answer = True  # the user unlocks (True) or cancels (False) at the prompt
        self.prompts = 0
        self.busy_during_prompt: list[bool] = []
        self.during_prompt = None  # called while the prompt is open
        self.available = True

    def require_lease(self, lease) -> None:
        self.guard.require(lease)
        if self.locked:
            raise StaleSession("Vault is locked")

    def unlock_prompt_available(self) -> bool:
        return self.available

    def ensure_unlocked(self) -> bool:
        if not self.locked:
            return True
        self.prompts += 1
        self.busy_during_prompt.append(self._remote_busy)
        if self.during_prompt is not None:
            self.during_prompt()
        if self.answer:
            self.locked = False
        return self.answer

    def run_on_ui(self, function, timeout=0):
        return function()

    def request(self, action: str = "unlock_browser", **payload):
        return self.dispatch_remote({"action": action, "protocol": 2, "extension_version": "0.4.15",
                                     "origin": ORIGIN, "context": CONTEXT, **payload})


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("localvault.browser_broker.time.monotonic", lambda: now[0])
    return now


@pytest.fixture
def host(clock):
    return _Host()


def _status_only(reply: dict) -> dict:
    assert set(reply) <= REPLY_KEYS, reply
    return reply


def test_already_unlocked_answers_unlocked_without_a_prompt(host):
    host.locked = False
    assert _status_only(host.request(user_gesture=True)) == {"ok": True, "unlocked": True}
    assert host.prompts == 0


def test_locked_asks_once_with_the_slot_held_and_reports_unlocked(host):
    assert _status_only(host.request(user_gesture=True)) == {"ok": True, "unlocked": True}
    assert host.prompts == 1 and host.busy_during_prompt == [True]
    assert host._remote_busy is False
    # Now unlocked: another click answers at once.
    assert host.request(user_gesture=True) == {"ok": True, "unlocked": True} and host.prompts == 1


@pytest.mark.parametrize("gesture", [None, False, "true", 1])
def test_without_the_click_flag_nothing_is_shown(host, gesture):
    payload = {} if gesture is None else {"user_gesture": gesture}
    assert _status_only(host.request(**payload)) == {"ok": False, "unlocked": False, "error": "user_gesture_required"}
    assert host.prompts == 0


def test_cancel_is_quiet_and_starts_a_short_cool_down(host, clock):
    host.answer = False
    assert _status_only(host.request(user_gesture=True)) == {"ok": False, "unlocked": False, "error": "cancelled"}
    assert host._remote_busy is False
    clock[0] += BrowserBroker.UNLOCK_PROMPT_COOLDOWN - 0.5
    assert _status_only(host.request(user_gesture=True))["error"] == "rate_limited"
    assert host.prompts == 1, "no prompt during the cool-down"
    clock[0] += 1.0
    assert host.request(user_gesture=True)["error"] == "cancelled" and host.prompts == 2


def test_at_most_a_few_prompts_a_minute(host, clock):
    host.answer = False
    for _ in range(BrowserBroker.UNLOCK_PROMPT_LIMIT):
        assert host.request(user_gesture=True)["error"] == "cancelled"
        clock[0] += BrowserBroker.UNLOCK_PROMPT_COOLDOWN + 0.1
    assert host.request(user_gesture=True)["error"] == "rate_limited"
    assert host.prompts == BrowserBroker.UNLOCK_PROMPT_LIMIT
    clock[0] += BrowserBroker.UNLOCK_PROMPT_WINDOW
    assert host.request(user_gesture=True)["error"] == "cancelled"
    assert host.prompts == BrowserBroker.UNLOCK_PROMPT_LIMIT + 1


def test_a_refusal_before_the_prompt_uses_no_budget(host, clock):
    host.available = False
    for _ in range(BrowserBroker.UNLOCK_PROMPT_LIMIT + 2):
        assert _status_only(host.request(user_gesture=True)) == {"ok": False, "unlocked": False, "error": "not_available"}
    assert host.prompts == 0
    host.available = True
    assert host.request(user_gesture=True) == {"ok": True, "unlocked": True}, "not_available started no cool-down"


def test_busy_while_another_prompt_is_open(host):
    host._remote_busy = True  # a fill (or passkey) waits for its own prompt
    assert _status_only(host.request(user_gesture=True)) == {"ok": False, "unlocked": False, "error": "busy"}
    assert host.prompts == 0


def test_a_fill_or_a_second_unlock_while_the_prompt_is_open_is_busy(host):
    seen = []
    host.during_prompt = lambda: seen.extend([host.request("begin_browser", user_gesture=True),
                                              host.request(user_gesture=True)])
    assert host.request(user_gesture=True) == {"ok": True, "unlocked": True}
    assert seen[0]["error"] == "busy" and seen[1] == {"ok": False, "unlocked": False, "error": "busy"}
    assert host.prompts == 1, "one prompt on screen"


def test_same_gates_as_every_other_action(host):
    assert host.request(user_gesture=True, protocol=1)["error"] == "version_mismatch"
    assert host.request(user_gesture=True, origin="notaurl")["error"] == "invalid_request"
    assert host.request(user_gesture=True, context="short")["error"] == "invalid_request"
    host.settings.browser_enabled = False
    assert host.request(user_gesture=True)["error"] == "integration_disabled"
    assert host.prompts == 0


def test_a_stale_session_stamp_is_refused_like_any_request(host, monkeypatch):
    stamps = iter([("p", 1), ("p", 2)])
    monkeypatch.setattr(host.guard, "stamp", lambda: next(stamps))
    assert host.request(user_gesture=True)["error"] == "session_changed"
    assert host.prompts == 0


# -- the real vault: nothing but the status crosses, on a real session -------------------------------------------

@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    s = create_vault(tmp_path / "unlock.json", "redacted-master", kdf_overrides=KDF)
    s.upsert_web(origin=ORIGIN, username="ada-unlock", password="pw-unlock-secret")
    yield s
    if s.is_unlocked:
        s.lock()


def test_reply_never_carries_item_data(session):
    broker = _AuditBroker(session)
    replies = [broker.request("unlock_browser", origin=ORIGIN, context=CONTEXT, user_gesture=True)]
    session.lock()
    replies.append(broker.request("unlock_browser", origin=ORIGIN, context=CONTEXT, user_gesture=True))
    assert replies[0] == {"ok": True, "unlocked": True}
    assert replies[1] == {"ok": False, "unlocked": False, "error": "cancelled"}
    assert broker.unlock_prompts == 1
    blob = json.dumps(replies)
    for secret in ("ada-unlock", "pw-unlock-secret", "session_id", "grant", "choices", "profile", "count"):
        assert secret not in blob


# -- the same peer checks as every other action -------------------------------------------------------------------

def test_an_unverified_native_host_never_relays_it(monkeypatch, tmp_path, session):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path))
    session.lock()
    broker = _AuditBroker(session)
    forwarded = []
    monkeypatch.setattr(native_host, "_forward", lambda r: forwarded.append(r["action"]) or broker.dispatch_remote(dict(r)))
    monkeypatch.setattr(native_host, "_verify_browser_parent",
                        lambda: ancestry.AncestryDecision(False, "browser_parent_unverified"))
    base = {"protocol": 2, "extension_version": "0.4.15", "origin": ORIGIN, "context": CONTEXT, "user_gesture": True}
    replies = _run_native_host(monkeypatch, ["LocalGateKeysNativeHost.exe", EXTENSION_ORIGINS[0]],
                               _frame({**base, "action": "unlock_browser"}))
    assert replies[0]["error"] == "caller_not_browser" and forwarded == [] and broker.unlock_prompts == 0


def test_the_agent_dispatches_it_only_for_a_browser_launched_host(monkeypatch):
    for scope in ("diagnostic", "", "browser-ish"):
        replies, seen = _pipe_server(monkeypatch, pipe.PinDecision(True, scope=scope),
                                     {"action": "unlock_browser", "user_gesture": True})
        assert seen == [] and replies[0]["error"] == "caller_not_browser"
    replies, seen = _pipe_server(monkeypatch, pipe.PinDecision(True, scope="browser"),
                                 {"action": "unlock_browser", "user_gesture": True})
    assert [r["action"] for r in seen] == ["unlock_browser"]
    assert "unlock_browser" not in pipe.DIAGNOSTIC_ACTIONS


# -- the app host: its own unlock prompt and policy ---------------------------------------------------------------

def test_app_host_shows_its_unlock_prompt_and_answers_unlocked(env):  # noqa: F811
    env.controller.lock()
    # Long enough that a slow Argon2 unlock on a loaded machine still lands inside the wait.
    env.host._unlock_timeout = 30
    threading.Timer(0.2, lambda: env.controller.unlock(MASTER)).start()
    reply = request(env.host, "unlock_browser", user_gesture=True)
    assert reply == {"ok": True, "unlocked": True}
    assert "raise" in env.window.calls, "the same window and toast a fill raises"
    assert env.host._remote_busy is False


def test_app_host_already_unlocked_raises_nothing(env):  # noqa: F811
    assert request(env.host, "unlock_browser", user_gesture=True) == {"ok": True, "unlocked": True}
    assert env.window.calls == []


def test_app_host_cancel_then_cool_down(env):  # noqa: F811
    env.controller.lock()
    started = time.monotonic()
    assert request(env.host, "unlock_browser", user_gesture=True) == {"ok": False, "unlocked": False, "error": "cancelled"}
    assert time.monotonic() - started < 3
    raised = len(env.window.calls)
    assert request(env.host, "unlock_browser", user_gesture=True)["error"] == "rate_limited"
    assert len(env.window.calls) == raised, "no second prompt during the cool-down"
    assert not env.controller.is_unlocked()


def test_app_host_starting_up_does_not_prompt(env):  # noqa: F811
    env.controller.lock()
    env.controller.startup = SimpleNamespace(pending=True)
    assert request(env.host, "unlock_browser", user_gesture=True) == {"ok": False, "unlocked": False,
                                                                       "error": "not_available"}
    assert env.window.calls == []


def test_app_host_duress_session_is_refused_like_every_action(env):  # noqa: F811
    from test_web_host import _duress_session

    _duress_session(env)
    assert request(env.host, "unlock_browser", user_gesture=True)["error"] == "integration_disabled"
    assert env.host.unlock_prompt_available() is False
    assert env.window.calls == []


def test_app_host_browser_integration_off(env):  # noqa: F811
    env.controller.lock()
    env.controller.settings.browser_enabled = False
    assert request(env.host, "unlock_browser", user_gesture=True)["error"] == "integration_disabled"
    assert env.window.calls == []
