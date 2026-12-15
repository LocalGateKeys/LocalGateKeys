"""Windows passkey metadata sync: a partial sync (entries Windows skipped) is tried again on the next run."""
from __future__ import annotations

from test_windows_passkey_provider import FakeProvider, _entries, _sync


def _run_twice(answer: dict) -> list[str]:
    fake = FakeProvider(**{"--sync": answer})
    sync, _state = _sync(fake, snapshot=_entries("ann", "bob"))
    for _ in range(2):
        sync.schedule()
        sync.flush()
    return fake.commands()


def test_partial_sync_keeps_the_old_digest_so_the_next_run_retries() -> None:
    answer = {"ok": True, "error": "partial", "count": 1, "skipped": 1}
    assert _run_twice(answer) == ["--sync", "--sync"]


def test_malformed_skipped_count_is_retried_too() -> None:
    assert _run_twice({"ok": True, "count": 2, "skipped": "1"}) == ["--sync", "--sync"]
    assert _run_twice({"ok": True, "count": 2, "skipped": True}) == ["--sync", "--sync"]


def test_complete_sync_is_not_repeated() -> None:
    assert _run_twice({"ok": True, "count": 2}) == ["--sync"]
    assert _run_twice({"ok": True, "count": 2, "skipped": 0}) == ["--sync"]
