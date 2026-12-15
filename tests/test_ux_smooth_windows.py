"""UX smoothing (2026-11 audit): verb buttons on destructive prompts, the backup banner, master strength, exports."""
from __future__ import annotations

import threading
import time
from datetime import datetime
from types import SimpleNamespace

import pytest

from localvault.api import bridge
from localvault.app.import_export import ExportService
from localvault.app.master_strength import master_strength
from localvault.app.schedule import ScheduleRunner
from localvault.app.ui_port import confirm_action
from localvault.web.ui_port import WebUiPort

# ------------------------------------------------------------------ H1: destructive prompts


class OldPort:
    """A port written before labels existed: two arguments only."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def confirm(self, title, message):
        self.calls.append((title, message))
        return True


class LabelPort:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def confirm(self, title, message, **kwargs):
        self.calls.append({"title": title, "message": message, **kwargs})
        return False


def test_confirm_action_passes_labels_only_to_ports_that_take_them():
    old = OldPort()
    assert confirm_action(old, "T", "M", confirm_label="Delete", cancel_label="Keep") is True
    assert old.calls == [("T", "M")]
    new = LabelPort()
    assert confirm_action(new, "T", "M", confirm_label="Delete forever", cancel_label="Keep") is False
    assert new.calls == [{"title": "T", "message": "M", "confirm_label": "Delete forever", "cancel_label": "Keep",
                          "danger": True}]


class RecordingBus:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict]] = []

    def emit(self, name, detail):
        self.events.append((name, detail))


def _ask_in_thread(port, **kwargs):
    box: dict = {}
    thread = threading.Thread(target=lambda: box.setdefault("value", port.confirm("Title", "Message", **kwargs)))
    thread.start()
    return thread, box


def _request(bus):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        for name, detail in bus.events:
            if name == "modal.request":
                return detail
        time.sleep(0.005)
    raise AssertionError("no modal.request")


def test_web_port_sends_verb_labels_and_danger():
    bus = RecordingBus()
    port = WebUiPort(bus, timeout=5)
    thread, box = _ask_in_thread(port, confirm_label="Delete forever", cancel_label="Keep", danger=True)
    request = _request(bus)
    assert (request["confirm_label"], request["cancel_label"], request["danger"]) == ("Delete forever", "Keep", True)
    port.answer(request["id"], True)
    thread.join(2)
    assert box == {"value": True}


def test_web_port_plain_confirm_has_no_labels():
    bus = RecordingBus()
    port = WebUiPort(bus, timeout=5)
    thread, _box = _ask_in_thread(port)
    request = _request(bus)
    assert "confirm_label" not in request and "danger" not in request
    port.answer(request["id"], False)
    thread.join(2)


# ------------------------------------------------------------------ H5: backup banner


class FakeKeys:
    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.on_change: list = []

    def schedule_record(self):
        return self.kind, None


def _runner(kind: str = "ok", *, frequency: str = "daily", unlocked: bool = True, decoy: bool = False):
    bus = RecordingBus()
    controller = SimpleNamespace(settings=SimpleNamespace(scheduled_backup_frequency=frequency),
                                 is_unlocked=lambda: unlocked, session=SimpleNamespace(decoy=decoy), on_unlock=[],
                                 _scheduler=SimpleNamespace(call_later=lambda *_a: None))
    keys = FakeKeys(kind)
    return ScheduleRunner(controller, bus, spawn=lambda fn: fn(), keys=keys), bus, keys


@pytest.mark.parametrize(("kind", "start"), [
    ("paused", "Scheduled backups are paused."),
    ("damaged", "Scheduled backups have stopped"),
    ("none", "Scheduled backups are not running"),
    ("failed", "Scheduled backups did not run"),
])
def test_banner_explains_each_stopped_state_and_opens_backup_settings(kind, start):
    runner, _bus, _keys = _runner(kind)
    attention = runner.attention()
    assert attention["kind"] == kind and attention["message"].startswith(start)
    assert attention["action"] == {"label": "Fix now", "route": "settings", "params": {"section": "backups"}}


def test_banner_shows_a_failed_run_and_nothing_when_fine():
    runner, _bus, _keys = _runner("ok")
    assert runner.attention() is None
    runner._failed_at = datetime(2026, 11, 18)
    assert runner.attention()["kind"] == "run_failed"
    assert _runner("migrating")[0].attention() is None


@pytest.mark.parametrize("options", [{"frequency": "off"}, {"unlocked": False}, {"decoy": True}])
def test_banner_hidden_when_backups_off_locked_or_duress(options):
    runner, _bus, _keys = _runner("paused", **options)
    assert runner.attention() is None


def test_settings_change_refreshes_the_banner():
    runner, bus, keys = _runner("paused")
    for callback in keys.on_change:
        callback()
    assert ("backup.attention", {}) in bus.events


# ------------------------------------------------------------------ H4: master password strength


def test_master_strength_hints():
    assert master_strength("") == {"score": 0, "label": "", "hint": master_strength("")["hint"]}
    assert "random words" in master_strength("")["hint"]
    short = master_strength("Tr0ub4dor&3")
    assert short["score"] <= 1 and short["hint"] == "Use at least 12 characters."
    strong = master_strength("correct horse battery staple lantern")
    assert strong["score"] >= 3 and strong["hint"] == "Good. Make sure you can remember it."
    assert strong["label"]


def test_strength_bridge_call_is_secret_and_works_while_locked():
    assert "master_password_strength" in bridge._NO_VAULT_LOCK
    assert bridge._SECRET_PARAMS["master_password_strength"] == ("password",)
    assert "master_password_strength" in bridge.PAGE_CALLS
    assert "backup_attention" in bridge.PAGE_CALLS


# ------------------------------------------------------------------ H6: exports


def test_export_lists_the_protected_format_first_and_marks_the_others():
    formats = ExportService.formats()["formats"]
    assert formats[0]["key"] == "kdbx" and formats[0]["recommended"] is True
    assert "Recommended" in formats[0]["label"]
    assert all("not protected" in f["label"] and not f["recommended"] for f in formats[1:])


# ------------------------------------------------------------------ pass 2: H2, M7, M9, M10, M14, L6


def test_unreadable_import_file_gets_a_plain_message_and_points_at_the_error_log():
    from localvault.app.import_export import _import_unavailable
    from localvault.i18n import t

    technical = ValueError(t("onepassword.exportDataIsNotValid"))
    error = _import_unavailable(technical, "1Password")
    assert error.code == "import_unavailable" and error.error_log is True
    assert "1Password" in str(error) and "JSON" not in str(error)
    assert "could not be read" in str(_import_unavailable(technical))
    # A reason already written for people stays as it is.
    plain = _import_unavailable(ValueError("That file is empty."), "Chrome")
    assert str(plain) == "That file is empty." and plain.error_log is not True


def test_damaged_backup_reason_is_said_plainly():
    from localvault.app.recovery import _backup_problem

    damaged = _backup_problem(ValueError("backup inventory is malformed"))
    assert damaged.error_log is True and "damaged" in str(damaged) and "malformed" not in str(damaged)
    assert str(_backup_problem(ValueError("The backup password is wrong."))) == "The backup password is wrong."


def test_licence_view_reports_free_plan_usage(monkeypatch):
    from localvault import licensing
    from localvault.app.licence import LicenceService

    controller = SimpleNamespace(on_unlock=[], is_unlocked=lambda: True,
                                 session=SimpleNamespace(live_item_count=lambda: 5))
    monkeypatch.setattr(licensing, "item_limit", lambda *_a: 7)
    view = LicenceService(controller, port=None, dialogs=None).view()
    assert view["usage"] == {"used": 5, "limit": 7}
    monkeypatch.setattr(licensing, "item_limit", lambda *_a: None)  # Pro: no limit, no usage line
    assert LicenceService(controller, port=None, dialogs=None).view()["usage"] is None


def test_empty_vault_offers_import_next_to_new_item():
    from localvault.app.home import _EMPTY_NONE, _empty

    empty = _empty(_EMPTY_NONE)
    assert empty["action_id"] == "new_item" and empty["action2_id"] == "import" and empty["action2"] == "Import"


@pytest.mark.skipif(__import__("os").name != "nt", reason="repair is Windows only")
def test_repair_connection_asks_with_a_plain_verb_and_no_bridge_words():
    from localvault.app.connections import ConnectionsService

    port = LabelPort()
    service = ConnectionsService(port, dialogs=None, repair=lambda: pytest.fail("must not repair when cancelled"))
    with pytest.raises(bridge.ApiError):
        service.repair()
    asked = port.calls[-1]
    assert asked["confirm_label"] == "Repair connection" and asked["danger"] is False
    text = (asked["title"] + asked["message"]).lower()
    assert "bridge" not in text and "native" not in text and "manifest" not in text
