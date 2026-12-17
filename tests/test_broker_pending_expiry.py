"""A captured sign-in waits for the user's Save at most 90 s, in RAM only.

The expiry runs on a timer, so the candidate is erased even when the extension sends nothing more.
An explicit dismissal erases it at once. A capture on a locked vault still writes nothing until the
vault is unlocked and the user confirms in the app.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from test_broker_item_limit import KDF, _Broker
from test_broker_lookalike_save import _LockableBroker

from localvault import browser_broker
from localvault.vault import create_vault

ORIGIN = "https://example.test"


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


class _Timer:
    """Stands in for threading.Timer: records the delay and fires only when a test says so."""
    made: list[_Timer] = []

    def __init__(self, interval, function) -> None:
        self.interval, self.function = interval, function
        self.daemon = False
        self.started = self.cancelled = False
        _Timer.made.append(self)

    def start(self) -> None:
        self.started = True

    def cancel(self) -> None:
        self.cancelled = True

    def fire(self) -> None:
        self.started = False  # a fired timer is finished
        self.function()


@pytest.fixture
def clock(monkeypatch):
    fake = _Clock()
    monkeypatch.setattr(browser_broker, "time", SimpleNamespace(monotonic=fake.monotonic))
    _Timer.made = []
    monkeypatch.setattr(browser_broker.BrowserBroker, "_pending_timer_factory", _Timer)
    return fake


def _live() -> list[_Timer]:
    return [t for t in _Timer.made if t.started and not t.cancelled]


def _request(broker, action, **payload):
    if action == "save_pending_browser":
        payload["gesture_nonce"] = _request(broker, "begin_gesture_browser", user_gesture=True)["gesture_nonce"]
        payload["user_gesture"] = True
    return broker.dispatch_remote({
        "action": action, "protocol": 2, "extension_version": "0.4.12", "origin": ORIGIN,
        "context": json.dumps([17, "document-redacted", ORIGIN, "operation-redacted"]), **payload,
    })


@pytest.fixture
def broker(tmp_path):
    session = create_vault(tmp_path / "pending.json", "redacted-master", kdf_overrides=KDF)
    return _Broker(session)


def _store(broker):
    return getattr(broker, "_browser_pending_saves", {})


def test_an_idle_capture_is_erased_at_90_s_without_any_further_request(broker, clock):
    captured = _request(broker, "capture_browser", username="alice", password="typed-pw")
    assert captured["stored"] is True
    item = next(iter(_store(broker).values()))
    timers = _live()
    assert len(timers) == 1 and timers[0].daemon is True
    assert 90.0 <= timers[0].interval <= 91.0
    clock.now += 90.0
    timers[0].fire()  # the timer fires; the extension sent nothing
    assert _store(broker) == {}
    assert item["password"] == "", "the password is wiped, not only unlinked"
    assert _live() == [], "no timer is left running once nothing is pending"


def test_a_timer_that_fires_early_keeps_the_capture_and_rearms(broker, clock):
    _request(broker, "capture_browser", username="alice", password="typed-pw")
    clock.now += 30.0
    _live()[0].fire()
    assert len(_store(broker)) == 1
    timers = _live()
    assert len(timers) == 1 and 60.0 <= timers[0].interval <= 61.0


def test_a_new_capture_replaces_the_timer_instead_of_adding_one(broker, clock):
    _request(broker, "capture_browser", username="alice", password="first-pw")
    clock.now += 10.0
    _request(broker, "capture_browser", username="alice", password="second-pw")
    assert len(_live()) == 1


def test_not_now_erases_the_capture_at_once(broker, clock):
    token = _request(broker, "capture_browser", username="alice", password="typed-pw")["pending_token"]
    item = next(iter(_store(broker).values()))
    assert _request(broker, "discard_pending_browser", pending_token=token) == {"ok": True}
    assert _store(broker) == {}
    assert item["password"] == ""
    assert _request(broker, "pending_browser")["pending"] is False


def test_clear_for_the_site_erases_the_capture_at_once(broker, clock):
    _request(broker, "capture_browser", username="alice", password="typed-pw")
    item = next(iter(_store(broker).values()))
    assert _request(broker, "clear_pending_browser") == {"ok": True}
    assert _store(broker) == {}
    assert item["password"] == ""


def test_shutdown_erases_every_capture_and_stops_the_timer(broker, clock):
    _request(broker, "capture_browser", username="alice", password="typed-pw")
    item = next(iter(_store(broker).values()))
    broker.discard_all_pending_browser()
    assert _store(broker) == {} and item["password"] == ""
    assert _live() == []


def test_real_timer_is_a_daemon_and_is_cancelled(tmp_path):
    session = create_vault(tmp_path / "pending-real.json", "redacted-master", kdf_overrides=KDF)
    broker = _Broker(session)
    _request(broker, "capture_browser", username="alice", password="typed-pw")
    timer = broker._browser_pending_timer
    assert timer.daemon is True and timer.is_alive()
    broker.discard_all_pending_browser()
    timer.join(2)
    assert not timer.is_alive()


@pytest.fixture
def confirms(monkeypatch):
    asked: list = []
    answer = {"value": True}
    monkeypatch.setattr("broker_host.confirm", lambda *a: asked.append(a) or answer["value"])
    return asked


def test_a_locked_capture_is_deferred_and_writes_only_after_unlock_and_confirmation(tmp_path, clock, confirms):
    session = create_vault(tmp_path / "pending-locked.json", "redacted-master", kdf_overrides=KDF)
    broker = _LockableBroker(session)
    captured = _request(broker, "capture_browser", username="alice", password="typed-pw")
    assert captured["stored"] is True and captured["status"] == "deferred"
    assert broker.unlocks == 0 and confirms == []
    assert session.find_web(ORIGIN) == [], "nothing written at capture"
    reply = _request(broker, "save_pending_browser", pending_token=captured["pending_token"])
    assert reply["ok"] is True
    assert broker.unlocks == 1 and len(confirms) == 1, "unlock, then the desktop confirmation"
    found = session.find_web(ORIGIN)
    try:
        assert [(e["username"], e["password"]) for e in found] == [("alice", "typed-pw")]
    finally:
        for entry in found:
            entry.clear()


def test_a_locked_capture_that_expires_during_unlock_writes_nothing(tmp_path, clock, confirms):
    session = create_vault(tmp_path / "pending-expired.json", "redacted-master", kdf_overrides=KDF)
    broker = _LockableBroker(session)
    token = _request(broker, "capture_browser", username="alice", password="typed-pw")["pending_token"]
    unlock = broker.ensure_unlocked

    def slow_unlock():
        clock.now += 95.0
        _live()[0].fire()  # the expiry fires while the unlock prompt is open
        return unlock()

    broker.ensure_unlocked = slow_unlock
    reply = _request(broker, "save_pending_browser", pending_token=token)
    assert reply == {"ok": False, "error": "session_changed"}
    assert confirms == []
    assert session.find_web(ORIGIN) == []
