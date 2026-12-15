"""Recently generated passwords in the open vault (contract 2026-12-01, G2-G4, G8).

The list is ``payload["preferences"]["generated_history"]``: inside the vault's encrypted payload, never synced
(the sync bridge reads only the preference keys it names), left out of exports and of re-sealed backups. Each
vault has its own list, so a duress vault keeps its own and nothing reaches the real one. The rules live in
``localvault.generated_history``; this module reads and writes the open session. Values are never logged.
"""
from __future__ import annotations

import time
from typing import Any

from .. import generated_history as gh


def saved_passwords(session: Any) -> frozenset[str]:
    """The current password of every saved, not-deleted login in this vault (travel-hidden ones and those waiting
    for Pro included: only a yes/no per generated value leaves here)."""
    from .. import waiting_items

    entries = session.all_entries(**waiting_items.opt_in(session))
    try:
        return gh.saved_set(str(entry.get("password") or "") for entry in entries if isinstance(entry, dict))
    finally:
        for entry in entries:
            if isinstance(entry, dict):
                entry.clear()


def _stored(session: Any) -> Any:
    return session._read_prefs().get(gh.PREF_KEY)


def read(session: Any, now: int | None = None) -> list[dict[str, Any]]:
    """The pruned list for a view (nothing is written; the next write stores the pruned form)."""
    stored = _stored(session)
    if stored is None:
        return []
    now = int(time.time()) if now is None else int(now)
    return gh.prune(gh.entries_of(stored), now, saved_passwords(session))


def _write(session: Any, entries: list[dict[str, Any]]) -> None:
    current = _stored(session)
    wanted = gh.stored_form(entries) if entries else None
    if current == wanted:
        return
    session._commit_prefs({gh.PREF_KEY: wanted})


def record(session: Any, value: str, *, origin: Any = None, label: Any = None, now: int | None = None) -> bool:
    """Keep ``value`` as taken now; True when it is in the list afterwards (False: invalid, or a saved login
    already has it)."""
    if not gh.valid_value(value):
        return False
    now = int(time.time()) if now is None else int(now)
    saved = saved_passwords(session)
    if gh.is_saved(value, saved):
        # Nothing to keep; the stored list is still written back pruned if it held this value.
        entries = gh.prune(gh.entries_of(_stored(session)), now, saved)
        if _stored(session) is not None:
            _write(session, entries)
        return False
    entries = gh.add(gh.entries_of(_stored(session)), value, now, saved, origin=origin, label=label)
    _write(session, entries)
    return any(entry["value"] == value for entry in entries)


def find(session: Any, entry_id: str, now: int | None = None) -> dict[str, Any] | None:
    return next((entry for entry in read(session, now) if entry["id"] == entry_id), None)


def remove(session: Any, entry_id: str, now: int | None = None) -> None:
    now = int(time.time()) if now is None else int(now)
    stored = _stored(session)
    if stored is None:
        return
    entries = gh.prune(gh.delete(gh.entries_of(stored), entry_id), now, saved_passwords(session))
    _write(session, entries)


def clear(session: Any) -> None:
    if session._read_prefs().get(gh.PREF_KEY) is not None:
        session._commit_prefs({gh.PREF_KEY: None})
