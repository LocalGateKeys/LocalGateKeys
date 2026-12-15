"""The Sync screen names the device whose clock looks wrong (issue kind ``clock-skew``)."""
from __future__ import annotations

from localvault.app import sync_view as ui
from localvault.i18n import t
from localvault.sync.runner import SyncIssue


def test_clock_skew_has_its_own_warning_naming_the_device() -> None:
    assert ui.ISSUE_COPY["clock-skew"] == "sync.clockSkew"
    assert ui.issue_severity("clock-skew") == "warning"
    text = ui.issue_text(SyncIssue("clock-skew", "dev-b"), names={"dev-b": "Laptop"})
    assert text != t(ui._GENERIC_COPY)
    assert "Laptop" in text and "date" in text.lower() and "{subject}" not in text


def test_clock_skew_without_a_known_name_shows_the_short_id() -> None:
    text = ui.issue_text(SyncIssue("clock-skew", "54cf9842aa"), names={})
    assert ui.short_id("54cf9842aa") in text
