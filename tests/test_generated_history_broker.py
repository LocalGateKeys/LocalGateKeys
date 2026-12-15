"""Broker actions for recently generated passwords (contract 2026-12-01, G6, G7): record_generated_browser,
generated_offer_browser and save_generated_browser, with the checks every browser action has."""
from __future__ import annotations

import json
import time

import pytest
from test_broker_item_limit import KDF, ORIGIN, _Broker

from localvault import generated_history as gh
from localvault.app import generated_store
from localvault.vault import create_vault

CONTEXT = json.dumps([17, "document-redacted", ORIGIN, "operation-redacted"])
VALUE = "Gen-Value-0123456789"


class FakeClipboard:
    def __init__(self, timeout=25):
        self.timeout_seconds = timeout
        self.copied: list[str] = []

    def copy(self, text):
        self.copied.append(text)


@pytest.fixture
def broker(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    made = _Broker(create_vault(tmp_path / "gen.json", "redacted-master", kdf_overrides=KDF))
    made.clipboard = FakeClipboard()
    return made


@pytest.fixture
def confirms(monkeypatch):
    asked = []
    monkeypatch.setattr("broker_host.confirm", lambda *a: asked.append(a) or True)
    return asked


def _raw(broker, payload):
    return broker.dispatch_remote({"protocol": 2, "extension_version": "0.4.14", **payload})


def _values(broker):
    return [e["value"] for e in generated_store.read(broker.session)]


# ------------------------------------------------------------- record
def test_record_fill_keeps_it_with_the_origin_and_never_copies(broker):
    reply = broker.request("record_generated_browser", value=VALUE, via="fill", clear=False)
    assert reply == {"ok": True, "recorded": True, "clear_seconds": 25}
    assert broker.clipboard.copied == []
    entry = generated_store.read(broker.session)[0]
    assert entry["value"] == VALUE and entry["origin"] == ORIGIN and "label" not in entry
    assert VALUE not in json.dumps(reply)


def test_record_copy_with_clear_writes_the_clipboard_through_the_guard(broker):
    reply = broker.request("record_generated_browser", value=VALUE, via="copy", clear=True)
    assert reply == {"ok": True, "recorded": True, "clear_seconds": 25}
    assert broker.clipboard.copied == [VALUE]


def test_auto_clear_off_reports_zero(broker):
    broker.clipboard.timeout_seconds = 0
    reply = broker.request("record_generated_browser", value=VALUE, via="copy", clear=True)
    assert reply == {"ok": True, "recorded": True, "clear_seconds": 0}


def test_popup_copy_without_an_origin(broker):
    reply = _raw(broker, {"action": "record_generated_browser", "value": VALUE, "via": "copy", "clear": True})
    assert reply["ok"] is True and reply["recorded"] is True
    assert "origin" not in generated_store.read(broker.session)[0]
    # A context without an origin is refused.
    assert _raw(broker, {"action": "record_generated_browser", "value": "x2", "via": "copy",
                         "clear": False, "context": CONTEXT})["error"] == "invalid_request"


def test_value_already_present_is_not_recorded_or_copied_again(broker):
    broker.request("record_generated_browser", value=VALUE, via="fill", clear=False)
    assert broker.request("record_generated_browser", value=VALUE, via="copy", clear=True) == \
        {"ok": True, "recorded": False}
    assert broker.clipboard.copied == []


def test_value_a_login_already_has_is_not_recorded(broker):
    broker.session.upsert_web(origin=ORIGIN, username="ann", password=VALUE)
    assert broker.request("record_generated_browser", value=VALUE, via="fill", clear=False) == \
        {"ok": True, "recorded": False}
    assert _values(broker) == []


@pytest.mark.parametrize("fields", [
    {"value": "", "via": "fill"}, {"value": "a" * 4097, "via": "fill"}, {"value": "a\x00b", "via": "fill"},
    {"value": 5, "via": "fill"}, {"value": VALUE, "via": "type"}, {"value": VALUE, "via": "copy", "clear": "yes"},
])
def test_invalid_values_are_refused(broker, fields):
    assert broker.request("record_generated_browser", **fields) == {"ok": False, "error": "invalid"}
    assert _values(broker) == []


def test_trailing_dot_origin_is_refused(broker):
    reply = _raw(broker, {"action": "record_generated_browser", "origin": "https://example.test.", "context": CONTEXT,
                          "value": VALUE, "via": "fill", "clear": False})
    assert reply["error"] == "invalid_request"
    assert _values(broker) == []


def test_locked_says_locked(broker):
    broker.guard.invalidate()
    assert broker.request("record_generated_browser", value=VALUE, via="fill", clear=False) == \
        {"ok": False, "error": "locked"}
    assert broker.request("generated_offer_browser") == {"ok": False, "error": "locked"}


def test_record_needs_no_gesture_and_is_never_busy(broker):
    broker._remote_busy = True
    assert broker.request("record_generated_browser", value=VALUE, via="fill", clear=False)["ok"] is True
    assert "record_generated_browser" not in broker._GESTURE_GATES


def test_record_budget(broker):
    for index in range(broker.GENERATED_RECORD_LIMIT):
        assert broker.request("record_generated_browser", value=f"v-{index}", via="fill", clear=False)["ok"]
    assert broker.request("record_generated_browser", value="one-more", via="fill",
                          clear=False)["error"] == "rate_limited"


def test_unknown_action_and_old_protocol(broker):
    assert broker.request("record_generated_browser_v9", value=VALUE) == {"ok": False, "error": "unsupported_action"}
    old = broker.dispatch_remote({"action": "record_generated_browser", "protocol": 1, "origin": ORIGIN,
                                  "context": CONTEXT, "value": VALUE, "via": "fill"})
    assert old["error"] == "version_mismatch"


def test_integration_off(broker):
    broker.settings.browser_enabled = False
    assert broker.request("record_generated_browser", value=VALUE, via="fill",
                          clear=False)["error"] == "integration_disabled"


# -------------------------------------------------------------- offer
def test_offer_for_this_origin_without_a_saved_login(broker):
    broker.request("record_generated_browser", value=VALUE, via="fill", clear=False)
    reply = broker.request("generated_offer_browser")
    entry_id = generated_store.read(broker.session)[0]["id"]
    assert reply == {"ok": True, "offer": True, "entry_id": entry_id}
    assert VALUE not in json.dumps(reply)


def test_no_offer_for_another_origin_or_an_old_entry(broker):
    session = broker.session
    generated_store.record(session, VALUE, origin="https://other.test")
    assert broker.request("generated_offer_browser") == {"ok": True, "offer": False}
    generated_store.clear(session)
    generated_store.record(session, VALUE, origin=ORIGIN, now=int(time.time()) - 86401)
    assert broker.request("generated_offer_browser") == {"ok": True, "offer": False}


def test_no_offer_when_a_login_matches_even_a_travel_hidden_one(broker):
    session = broker.session
    generated_store.record(session, VALUE, origin=ORIGIN)
    entry_id = session.upsert_web(origin=ORIGIN, username="ann", password="another-password")
    session.add_entry_tags(entry_id, ["trip"])
    session._commit_prefs({"travel_mode": {"on": True, "collections": [], "tags": ["trip"], "since": 1}})
    assert broker.request("generated_offer_browser") == {"ok": True, "offer": False}


# --------------------------------------------------------------- save
def test_save_generated_needs_a_gesture_nonce(broker, confirms):
    generated_store.record(broker.session, VALUE, origin=ORIGIN)
    entry_id = generated_store.read(broker.session)[0]["id"]
    assert broker._GESTURE_GATES["save_generated_browser"] == "gesture"
    reply = broker.request("save_generated_browser", entry_id=entry_id)
    assert reply["ok"] is False and reply["error"] in {"user_gesture_required", "gesture_nonce_required"}
    assert broker.session.find_web(ORIGIN) == []


def test_save_generated_creates_the_login_and_the_entry_leaves(broker, confirms):
    generated_store.record(broker.session, VALUE, origin=ORIGIN)
    entry_id = generated_store.read(broker.session)[0]["id"]
    nonce = broker.request("begin_gesture_browser", user_gesture=True)["gesture_nonce"]
    reply = broker.request("save_generated_browser", entry_id=entry_id, username="ann", gesture_nonce=nonce)
    assert reply == {"ok": True, "status": "created"}
    saved = broker.session.find_web(ORIGIN)
    assert [(e["username"], e["password"]) for e in saved] == [("ann", VALUE)]
    assert len(confirms) == 1 and VALUE not in str(confirms[0])
    assert _values(broker) == []


def test_save_generated_refuses_another_sites_entry_and_bad_ids(broker, confirms):
    generated_store.record(broker.session, VALUE, origin="https://other.test")
    entry_id = generated_store.read(broker.session)[0]["id"]
    nonce = broker.request("begin_gesture_browser", user_gesture=True)["gesture_nonce"]
    assert broker.request("save_generated_browser", entry_id=entry_id,
                          gesture_nonce=nonce)["error"] == "entry_not_for_site"
    nonce = broker.request("begin_gesture_browser", user_gesture=True)["gesture_nonce"]
    assert broker.request("save_generated_browser", entry_id="XYZ",
                          gesture_nonce=nonce)["error"] == "invalid_entry_id"
    nonce = broker.request("begin_gesture_browser", user_gesture=True)["gesture_nonce"]
    assert broker.request("save_generated_browser", entry_id="0123456789abcdef",
                          gesture_nonce=nonce)["error"] == "not_found"
    assert confirms == []


def test_save_generated_is_interactive(broker):
    broker._remote_busy = True
    nonce = broker.request("begin_gesture_browser", user_gesture=True)["gesture_nonce"]
    assert broker.request("save_generated_browser", entry_id="0123456789abcdef",
                          gesture_nonce=nonce)["error"] == "busy"


# ---------------------------------------------------------- decoy session
def test_duress_session_serves_none_of_them(tmp_path, monkeypatch):
    from test_api_bridge import Bus, Ops, Sched
    from test_generated_history_app import MASTER

    from localvault import licensing
    from localvault.api.bridge import Api
    from localvault.app.controller import WebController
    from localvault.profiles import ProfileManager
    from localvault.settings import AppSettings
    from localvault.web.host import WebAgentHost
    from localvault.web.ui_port import WebUiPort

    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    api = Api(controller, WebUiPort(Bus(), timeout=1), Ops())
    second = "orange tractor sunset"
    assert api.vault_create(MASTER, MASTER)["ok"] is True
    assert api.duress_setup(MASTER, second, second, 6, [])["ok"] is True
    api.vault_lock()
    assert api.vault_unlock(second)["state"] == "unlocked"
    host = WebAgentHost(controller, WebUiPort(Bus(), timeout=1), Bus())
    for action in ("record_generated_browser", "generated_offer_browser", "save_generated_browser"):
        reply = host.dispatch_remote({"action": action, "protocol": 2, "origin": ORIGIN, "context": CONTEXT,
                                      "value": VALUE, "via": "fill", "clear": False})
        assert reply == {"ok": False, "error": "integration_disabled"}, action
    assert gh.PREF_KEY not in controller.session._read_prefs()
