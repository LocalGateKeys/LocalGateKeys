"""Items waiting for Pro on Windows: the list in the vault preferences and the session-level gate.

The pure rules live in ``locked_items`` (shared vectors with Android and iPhone/Mac). This module reads and writes
``payload["preferences"]["locked_items"]`` and answers "does this item wait?" for the primitives in
``vault_entries`` and ``item_service``, which refuse a waiting item unless their caller passes ``allow_locked=True``.

Where the list goes: it is encrypted with the vault and kept in Windows-format backups (whole-vault restores bring it
back). It never syncs: sync carries only the preference keys it names, and ``locked_items`` is not one of them.

Protection level: the list is inside the user's own encrypted vault, so it cannot be edited without the master
password, but anyone who can decrypt their own vault, or who runs an older build, gets every item usable, and export
of waiting items is allowed by design. The gate protects convenience (fill, copy, sync, codes, agents), not secrecy.
A malformed list therefore reads as empty (fail open): an item the user already uses never becomes waiting.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from . import locked_items
from .i18n import t
from .totp_lock import is_sealed
from .vault_errors import ItemLocked, VaultError, VaultLockedError

PREF_KEY = "locked_items"
TOTP_FIELD_NAME = "Two-factor key (needs Pro)"


class NoFreePlace(VaultError):
    """"Use this item" while every free place is in use."""

    def __init__(self) -> None:
        super().__init__(t("locked.noFreePlace", limit=locked_items.FREE_LIMIT))


# --------------------------------------------------------------------------------------------- reading the list
def is_pro(session: Any) -> bool:
    """Pro (or no limit applied to this session): nothing waits. Same decision as ``_check_can_create``."""
    return getattr(session, "item_limit", None) is None


def _raw(session: Any) -> Any:
    reader = getattr(session, "_read_prefs", None)
    if not callable(reader):
        return None
    try:
        prefs = reader()
    except VaultLockedError:
        return None
    return prefs.get(PREF_KEY) if isinstance(prefs, dict) else None


def _parsed(session: Any) -> tuple[tuple[str, ...], frozenset[str]]:
    raw = _raw(session)
    if raw is None:
        return (), frozenset()
    cache = getattr(session, "_waiting_cache", None)
    if isinstance(cache, tuple) and len(cache) == 3 and cache[0] is raw:
        return cache[1], cache[2]
    ids = locked_items.parse_list(raw)
    result = (ids, frozenset(ids))
    try:
        # Keyed by the identity of the stored object: every write below stores a new object.
        session._waiting_cache = (raw, *result)
    except AttributeError:
        pass
    return result


def stored_ids(session: Any) -> tuple[str, ...]:
    """The list as stored (parsed, fail open), whether or not Pro is active."""
    return _parsed(session)[0]


def listed_set(session: Any) -> frozenset[str]:
    """Every listed id with no Pro check (L3: what the Windows passkey provider cache follows, fail closed).

    The app deletes the list when it first sees Pro, so the provider follows on its next refresh."""
    return _parsed(session)[1]


def waiting_set(session: Any) -> frozenset[str]:
    """Ids that wait for Pro now: the list, or nothing on Pro (``locked_items.may_use``)."""
    if is_pro(session):
        return frozenset()
    return _parsed(session)[1]


def is_waiting(session: Any, item_id: Any) -> bool:
    if is_pro(session):
        return False
    return str(item_id) in _parsed(session)[1]


def opt_in(session: Any) -> dict[str, bool]:
    """``allow_locked=True`` for the callers the spec allows (export, CXF, backups, transfer source, import, delete),
    passed only while the list holds ids, so callers with a plain session (tests, older stand-ins) are unchanged."""
    return {"allow_locked": True} if stored_ids(session) else {}


def refuse(session: Any, item_id: Any) -> None:
    """Raise ``ItemLocked`` when ``item_id`` waits for Pro."""
    if is_waiting(session, item_id):
        raise ItemLocked(str(item_id))


def offset(session: Any) -> int:
    try:
        return max(0, int(getattr(session, "item_limit_offset", 0) or 0))
    except (TypeError, ValueError):
        return 0


def live_ids(session: Any) -> list[str]:
    """The ids ``live_item_count`` counts: logins plus typed items (trash never counts)."""
    payload = session._require_payload()
    ids: list[str] = []
    for key in ("entries", "items"):
        rows = payload.get(key)
        if isinstance(rows, list):
            ids.extend(str(row.get("id", "")) if isinstance(row, dict) else "" for row in rows)
    return ids


def trash_ids(session: Any) -> list[str]:
    payload = session._require_payload()
    rows = payload.get("trash")
    if not isinstance(rows, list):
        return []
    return [str(row["entry"].get("id", "")) for row in rows
            if isinstance(row, dict) and isinstance(row.get("entry"), dict)]


def usable_count(session: Any) -> int:
    """Items that use free places: live items that do not wait, plus the user's other vaults."""
    return locked_items.usable_count(live_ids(session), waiting_set(session), offset(session))


def waiting_live_ids(session: Any) -> list[str]:
    """Live items that wait for Pro now, in vault order (empty on Pro)."""
    waiting = waiting_set(session)
    if not waiting:
        return []
    return [item_id for item_id in live_ids(session) if item_id in waiting]


def waiting_count(session: Any) -> int:
    return len(waiting_live_ids(session))


def free_places(session: Any) -> int | None:
    """Free places left (``None`` on Pro)."""
    limit = getattr(session, "item_limit", None)
    if limit is None:
        return None
    return max(0, int(limit) - usable_count(session))


def may_use_free_place(session: Any, item_id: Any) -> bool:
    if is_pro(session):
        return False
    return locked_items.may_unlock_into_free_place(str(item_id), live_ids(session), _parsed(session)[1], False,
                                                   offset(session))


# --------------------------------------------------------------------------------------------- writing the list
def _store(session: Any, ids: Iterable[str]) -> None:
    """Put ``ids`` into the in-memory preferences (the caller's save writes them). Never mutates in place."""
    ids = tuple(ids)
    if ids:
        try:
            value = locked_items.dump_list(ids)
        except ValueError as exc:
            raise VaultError(str(exc)) from exc
        session._prefs()[PREF_KEY] = value
        return
    prefs = session._read_prefs()
    if PREF_KEY in prefs:
        prefs.pop(PREF_KEY, None)


def _known(session: Any) -> set[str]:
    return set(live_ids(session)) | set(trash_ids(session))


def add_arrivals(session: Any, new_ids: Iterable[str]) -> None:
    """In memory, inside the caller's write: ``new_ids`` (items created in this same write) join the list (I1).

    Ids that are neither live nor in Recently deleted are pruned on the way. Never called on Pro.
    """
    new = [str(item_id) for item_id in new_ids]
    if not new:
        return
    joined = locked_items.add_arrivals(stored_ids(session), new)
    _store(session, locked_items.prune(joined, _known(session)))


def remove(session: Any, ids: Iterable[str]) -> bool:
    """In memory: ``ids`` leave the list (import undo, "Use this item"). True when the list changed."""
    current = stored_ids(session)
    after = locked_items.prune(locked_items.remove_ids(current, ids), _known(session))
    if after == current:
        return False
    _store(session, after)
    return True


def clear(session: Any) -> bool:
    """L3: Pro was seen with the vault open. The list is deleted for good, in one save; True when it held ids.

    Nothing rebuilds it, so a later refund, revocation, expiry or removed licence locks nothing.
    """
    if _raw(session) is None:
        return False
    had = bool(stored_ids(session))
    session._commit_prefs({PREF_KEY: None})
    return had


# --------------------------------------------------------------------------------------------- arrivals
@contextmanager
def arriving(session: Any) -> Iterator[None]:
    """Items created on this thread inside the block are arrivals that will wait: they take no free place.

    The caller adds their ids with ``add_arrivals`` in the same write (an import or a phone-backup restore).
    """
    previous = getattr(session, "_arriving_thread", None)
    session._arriving_thread = threading.get_ident()
    try:
        yield
    finally:
        session._arriving_thread = previous


def arriving_now(session: Any) -> bool:
    return getattr(session, "_arriving_thread", None) == threading.get_ident()


# --------------------------------------------------------------------------------------------- "Use this item"
def _totp_allowed(session: Any) -> bool:
    allowed = getattr(session, "pro_features", None)
    return allowed is None or "totp" in allowed


def _totp_uri(totp: dict[str, Any], label: str) -> str:
    """The otpauth link of a stored key, built as transfer and import build it ("" when none can be written)."""
    from .importers import totp_uri_from_secret

    try:
        return totp_uri_from_secret(str(totp.get("secret", "")), label=label, digits=int(totp.get("digits", 6)),
                                    period=int(totp.get("period", 30)),
                                    algorithm=str(totp.get("algorithm", "SHA1")))
    except (TypeError, ValueError):
        return ""


def _convert_login_totp(entry: dict[str, Any]) -> bool:
    """The 2FA key becomes the hidden field "Two-factor key (needs Pro)", as importing into a free place does.

    Left as it is when the login already has the most custom fields or the link is too long for a field (Ruling B),
    and when the key is sealed by the 2FA lock: a plain otpauth link in a custom field would undo the lock.
    """
    totp = entry.get("totp")
    if not isinstance(totp, dict) or not totp.get("secret") or is_sealed(totp):
        return False
    fields = entry.get("custom_fields")
    fields = list(fields) if isinstance(fields, list) else []
    uri = _totp_uri(totp, str(entry.get("username") or ""))
    if not uri or len(fields) >= 50 or len(uri) > 4096:
        return False
    fields.append({"name": TOTP_FIELD_NAME, "value": uri, "hidden": True})
    entry["custom_fields"] = fields
    entry["totp"] = None
    entry["updated_at"] = int(time.time())
    return True


def _convert_app_login_totp(session: Any, item: dict[str, Any]) -> bool:
    """An app login's key, the same way, through the item service (validation, revision, history)."""
    typed = item.get("payload")
    if item.get("kind") != "app_login" or not isinstance(typed, dict):
        return False
    totp = typed.get("totp")
    if not isinstance(totp, dict) or not totp.get("secret") or is_sealed(totp):
        return False
    fields = typed.get("fields")
    fields = [dict(row) for row in fields if isinstance(row, dict)] if isinstance(fields, list) else []
    uri = _totp_uri(totp, str(typed.get("username") or item.get("title") or ""))
    service = getattr(session, "items", None)
    if not uri or len(fields) >= 50 or len(uri) > 4096 or service is None:
        return False
    fields.append({"name": TOTP_FIELD_NAME, "value": uri, "hidden": True})
    return bool(service.update_typed_item(str(item.get("id")), payload={"totp": None, "fields": fields}))


def use_free_place(session: Any, item_id: str) -> dict[str, Any]:
    """"Use this item": the waiting item takes a free place and leaves the list, in one save.

    Exactly what importing it into a free place does: on a plan without two-factor codes its 2FA key becomes the
    hidden custom field "Two-factor key (needs Pro)" in the same write. Returns ``{"id", "name", "converted"}``.
    Raises ``NoFreePlace`` when every free place is in use, ``VaultError`` when the item is not waiting.
    """
    item_id = str(item_id)
    with session.transaction():
        if not is_waiting(session, item_id):
            raise VaultError(t("vault.err.credentialNotFound"))
        after = locked_items.unlock_into_free_place(item_id, live_ids(session), stored_ids(session), False,
                                                    offset(session))
        if after is None:
            raise NoFreePlace()
        payload = session._require_payload()
        entry = next((row for row in payload.get("entries") or []
                      if isinstance(row, dict) and str(row.get("id")) == item_id), None)
        item = None if entry is not None else next(
            (row for row in payload.get("items") or [] if isinstance(row, dict) and str(row.get("id")) == item_id),
            None)
        converted = False
        kept_sealed = False
        if not _totp_allowed(session):
            holder = entry if entry is not None else (item.get("payload") if isinstance(item, dict) else None)
            kept_sealed = isinstance(holder, dict) and is_sealed(holder.get("totp"))
            if entry is not None:
                converted = _convert_login_totp(entry)
            elif item is not None:
                converted = _convert_app_login_totp(session, item)
        if entry is not None:
            name = str(entry.get("label") or entry.get("username") or "")
        else:
            name = str(item.get("title") or "") if isinstance(item, dict) else ""
        _store(session, locked_items.prune(after, _known(session)))
    result = {"id": item_id, "name": name, "converted": converted}
    if kept_sealed:
        result["totp_kept_sealed"] = True
    return result


__all__ = [
    "PREF_KEY", "NoFreePlace", "add_arrivals", "arriving", "arriving_now", "clear", "free_places", "is_pro",
    "is_waiting", "live_ids", "may_use_free_place", "offset", "opt_in", "refuse", "remove", "stored_ids", "trash_ids",
    "usable_count", "use_free_place", "waiting_count", "waiting_live_ids", "waiting_set",
]
