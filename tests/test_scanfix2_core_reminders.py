"""A reminder occurrence pruned from the bounded ledger is not notified again, and old watermarks are dropped."""
from __future__ import annotations

import pytest

from localvault.vault import create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "reminder watermark synthetic master"


@pytest.fixture
def session(tmp_path):
    value = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    yield value
    value.lock()


def test_pruned_occurrence_is_not_notified_again(session):
    item = session.items.create_license("Renewal", license_value="masked")
    schedule = session.reminders.create_schedule(item, "2030-01-10", unit="month", deadline_days_before=3)
    events = session.reminders.process("2030-01-10")
    assert {event["kind"] for event in events} == {"renewal", "deadline"}
    session._payload["reminder_occurrences"].clear()  # as when the ledger was cut to its newest rows
    assert session.reminders.process("2030-01-10") == []
    row = next(r for r in session.reminders.occurrence_history(schedule) if r["due_date"] == "2030-01-10")
    assert row["renewal_notified"] and row["deadline_notified"]


def test_completed_occurrence_stays_completed_after_pruning(session):
    item = session.items.create_license("Renewal", license_value="masked")
    schedule = session.reminders.create_schedule(item, "2030-01-10", unit="month")
    session.reminders.process("2030-01-10")
    assert session.reminders.complete_occurrence(schedule, "2030-01-10")
    session._payload["reminder_occurrences"].clear()
    session.reminders.process("2030-01-11")
    row = next(r for r in session.reminders.occurrence_history(schedule) if r["due_date"] == "2030-01-10")
    assert row["renewal_completed"] and row["status"] == "completed"


def test_watermarks_of_an_older_schedule_version_are_dropped(session):
    item = session.items.create_license("Renewal", license_value="masked")
    schedule = session.reminders.create_schedule(item, "2030-01-10", unit="month")
    session.reminders.process("2030-01-10")
    marks = session._payload["reminder_watermarks"]
    assert any(mark.startswith(f"{schedule}:1:") for mark in marks)
    assert session.reminders.update_schedule(schedule, interval=2)
    session.reminders.process("2030-01-11")
    assert not any(mark.startswith(f"{schedule}:1:") for mark in session._payload["reminder_watermarks"])
