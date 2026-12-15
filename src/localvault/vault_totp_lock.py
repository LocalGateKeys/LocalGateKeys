"""2FA lock mixin of VaultSession (docs/superpowers/specs/2026-12-02-totp-lock.md, sections 2-5, 7 and 8).

Every lock (the personal one, and one per shared collection that its owner locked) has its own key (TK).  An
unlocked TK and the password entered for it live only in memory, in wipeable buffers, until the unlock timer
runs out, "Lock 2FA now" or the vault locks.  Turning a lock on or off, changing its password, recovering it,
making a new recovery code and removing every sealed secret each rewrite the vault in one normal (atomic)
save, with every copy computed before the commit, so an interrupted switch leaves the old vault.

Which lock governs a record (section 8): a web login, and a typed item in no shared collection, follow the
personal lock; a typed item in shared collections follows the lowest of those collection ids that has a share
lock, and stays plain when none has one.
"""
from __future__ import annotations

import copy
import logging
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any

from . import totp_lock as tl
from .i18n import t
from .secret_text import SecretText
from .vault_errors import FactorMismatch, FactorRequired, VaultError, VaultLockedError
from .vault_session_typing import SessionMembers

_log = logging.getLogger(__name__)

TOTP_LOCK_PREF = "totp_lock"
#: The owner's local record of each share lock: ``{collection_id: lock}`` (spec section 8, not synced).
TOTP_SHARE_LOCKS_PREF = "totp_share_locks"
#: The personal lock's scope; a share lock's scope is its collection id.
PERSONAL = ""
_ENTRY_KINDS = frozenset({"web", "desktop"})
_UNSYNCED_KINDS = frozenset({"document"})  # sync/vault_bridge_types.UNSYNCED_ITEM_KINDS
# Wrong-password throttle (spec section 5): 5 free tries, then 30 s, doubling, at most 15 minutes.
THROTTLE_FREE_TRIES = 5
THROTTLE_BASE_SECONDS = 30.0
THROTTLE_MAX_SECONDS = 900.0

_THROTTLE_GUARD = threading.Lock()
# Per vault path and target key id, in this process: {"failures": int, "until": monotonic deadline}.  Kept
# outside the session so locking and unlocking the vault does not reset the count.  Round 4 (spec section 8,
# "Throttle"): one count per key id tried (a password or a recovery code), reset only by a success on that same
# key id, so knowing one share's password never lifts the back-off on another key.
#
# Owner decision D7 (the same rule on Android and iPhone): each key id's count also survives a restart
# (``totp_lock_throttle``: the failure count and a wall-clock ``locked_until``).  Within one process the
# monotonic deadline above decides.  Loaded after a restart, the wait left is ``locked_until - now``, never more
# than the full wait for that count (a clock set back cannot lengthen it); none left means no wait, but the
# count stays, so the next wrong try waits the next doubled step.  No record is a fresh count; a record that
# cannot be read or fails its integrity check counts as THROTTLE_FREE_TRIES failures with no wait and is
# rewritten.  A success on the key deletes its record.  The "same as master password" count (MASTER_CHECK) is
# kept in memory only: no success ever resets it, so persisting it would make its wait permanent.
_THROTTLE: dict[str, dict[str, float]] = {}


def _reset_totp_throttle_for_tests(*, keep_store: bool = False) -> None:
    """A fresh start; ``keep_store`` True forgets only this process's counts (a restart)."""
    from . import totp_lock_throttle

    with _THROTTLE_GUARD:
        _THROTTLE.clear()
        totp_lock_throttle._reset_for_tests(keep_file=keep_store)


#: The "same as master password" check has its own count, which no right 2FA password resets: otherwise
#: a right old password in "change" would reset it on every call and make the check a master-password oracle.
MASTER_CHECK = "#master-check"


def _throttle_key(session: Any, kind: str = "") -> str:
    return str(getattr(session, "path", "") or id(session)) + kind


def _key_count(key_id: str) -> str:
    """The throttle count of one target key id."""
    return "#key:" + key_id


def _full_wait(failures: int) -> float:
    """The wait a count of ``failures`` arms: none for the free tries, then 30 s doubling, at most 15 minutes."""
    over = int(failures) - THROTTLE_FREE_TRIES
    if over < 0:
        return 0.0
    return min(THROTTLE_MAX_SECONDS, THROTTLE_BASE_SECONDS * (2 ** min(over, 32)))


def _record_id(session: Any, kind: str) -> str | None:
    """The persisted count's id (vault path + key id); None for the master check and for a session without a file."""
    from . import totp_lock_throttle

    path = getattr(session, "path", None)
    if not path or not kind.startswith("#key:"):
        return None
    return totp_lock_throttle.record_id(path, kind)


def _throttle_state(session: Any, kind: str) -> dict[str, float] | None:
    """This process's count for ``kind``, loaded from the store the first time (``_THROTTLE_GUARD`` held)."""
    from . import totp_lock_throttle as store

    key = _throttle_key(session, kind)
    state = _THROTTLE.get(key)
    if state is not None:
        return state
    rid = _record_id(session, kind)
    if rid is None:
        return None
    loaded = store.load(rid)
    if loaded is None:
        return None
    if isinstance(loaded, tuple):
        failures, locked_until = loaded
        remaining = max(0.0, min(locked_until - time.time(), _full_wait(failures)))
    else:  # store.DAMAGED: unreadable or forged
        failures, remaining = THROTTLE_FREE_TRIES, 0.0
        store.save(rid, failures, time.time())
    state = {"failures": float(failures), "until": time.monotonic() + remaining}
    _THROTTLE[key] = state
    return state


def _throttle_check(session: Any, kind: str = "") -> None:
    with _THROTTLE_GUARD:
        state = _throttle_state(session, kind)
        if state is None:
            return
        wait = state.get("until", 0.0) - time.monotonic()
    if wait > 0:
        raise tl.TotpThrottled(wait)


def _throttle_failure(session: Any, kind: str = "") -> None:
    from . import totp_lock_throttle as store

    with _THROTTLE_GUARD:
        state = _throttle_state(session, kind)
        if state is None:
            state = _THROTTLE.setdefault(_throttle_key(session, kind), {"failures": 0.0, "until": 0.0})
        state["failures"] += 1
        if int(state["failures"]) >= THROTTLE_FREE_TRIES:
            state["until"] = time.monotonic() + _full_wait(int(state["failures"]))
        rid = _record_id(session, kind)
        if rid is not None:
            left = max(0.0, state["until"] - time.monotonic())
            store.save(rid, int(state["failures"]), time.time() + left)


def _throttle_success(session: Any, kind: str) -> None:
    from . import totp_lock_throttle as store

    with _THROTTLE_GUARD:
        _THROTTLE.pop(_throttle_key(session, kind), None)
        rid = _record_id(session, kind)
        if rid is not None:
            store.delete(rid)


def _zero(buffer: bytearray | None) -> None:
    if buffer is not None:
        buffer[:] = b"\0" * len(buffer)


def _shareable(record: Any) -> bool:
    """A typed item the share sync sends to share members: not a web login, not a document (spec section 8;
    ``vault_bridge_view._shared_records``).  Only these can be governed by a share lock."""
    return (isinstance(record, Mapping) and isinstance(record.get("payload"), Mapping)
            and record.get("kind") not in _ENTRY_KINDS and record.get("kind") not in _UNSYNCED_KINDS)


def _record_ids(record: Mapping[str, Any]) -> list[str]:
    ids = record.get("collection_ids")
    return [v for v in ids if isinstance(v, str)] if isinstance(ids, list) else []


class _Gov:
    """Which lock governs each record (spec section 8): ``scope()`` is ``PERSONAL``, a collection id (its share
    lock) or None (in shared collections, none of which has a lock: the key stays plain)."""

    __slots__ = ("locks", "shared", "stale")

    def __init__(self, shared: frozenset[str], locks: dict[str, dict[str, Any]],
                 stale: frozenset[str] = frozenset()) -> None:
        self.shared = shared
        self.locks = locks  # collection id -> its current share lock (only the collections that have one)
        self.stale = stale  # collections whose local pref is stale (turned off elsewhere): dropped on a write

    def scope(self, record: Any) -> str | None:
        if not _shareable(record):
            return PERSONAL
        ids = sorted({v for v in _record_ids(record) if v in self.shared})
        if not ids:
            return PERSONAL
        return next((cid for cid in ids if cid in self.locks), None)

    def share_key_ids(self) -> set[str]:
        return {lock["key_id"] for lock in self.locks.values()}

    def with_lock(self, collection_id: str, lock: dict[str, Any] | None) -> _Gov:
        locks = {k: v for k, v in self.locks.items() if k != collection_id}
        if lock is not None:
            locks[collection_id] = lock
        return _Gov(self.shared, locks, self.stale - {collection_id})

    def shared_of(self, record: Any) -> set[str]:
        """The record's own shared collections."""
        return {v for v in _record_ids(record) if v in self.shared} if isinstance(record, Mapping) else set()

    def multi_locked(self, record: Any) -> bool:
        """A typed item in two or more shared collections, one of which has a share lock (H1: refused)."""
        ids = self.shared_of(record) if _shareable(record) else set()
        return len(ids) > 1 and bool(ids & set(self.locks))


def _in_scope(found: str | None, scope: str) -> bool:
    """Whether a dict found under ``found`` belongs to an operation on ``scope``: a share lock's own dicts; for
    the personal lock also stored copies in shared collections without a lock (an older device's move)."""
    return found == scope or (scope == PERSONAL and found is None)


Change = Callable[[dict[str, Any], "str | None"], Any]


def _walk_totp(node: Any, change: Change, gov: _Gov | None = None, owners: set[int] | None = None,
               scope: str | None = PERSONAL) -> int:
    """Call ``change(totp, scope)`` for every dict stored under a ``"totp"`` key anywhere in ``node``.

    ``scope`` is the governing lock of the nearest record (``_Gov.scope``): a live item, its trash row or a
    stored history copy decides by its own ``collection_ids`` and kind.  Without ``gov`` every dict is
    ``PERSONAL``.  ``change`` returns the replacement dict, ``None`` to clear it (a login keeps ``"totp": None``,
    a typed payload drops the key) or the same object to leave it.  The ``id()`` of every dict whose ``totp``
    changed goes into ``owners``.  Returns how many changed.
    """
    count = 0
    if isinstance(node, dict):
        if gov is not None and isinstance(node.get("collection_ids"), list):
            scope = gov.scope(node)
        for key in list(node):
            value = node[key]
            if key == "totp" and isinstance(value, dict):
                replacement = change(value, scope)
                if replacement is value:
                    continue
                count += 1
                if owners is not None:
                    owners.add(id(node))
                if replacement is not None:
                    node[key] = replacement
                elif node.get("kind") in _ENTRY_KINDS:
                    node[key] = None
                else:
                    node.pop(key)
            else:
                count += _walk_totp(value, change, gov, owners, scope)
    elif isinstance(node, list):
        for value in node:
            count += _walk_totp(value, change, gov, owners, scope)
    return count


def _scope_map(payload: Any, gov: _Gov) -> dict[int, str | None]:
    """``{id(totp): scope}`` of every ``totp`` dict in ``payload`` under ``gov`` (to compare two governances)."""
    found: dict[int, str | None] = {}

    def note(totp: dict[str, Any], scope: str | None) -> Any:
        found[id(totp)] = scope
        return totp

    _walk_totp(payload, note, gov)
    return found


def _live_records(payload: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    """``(record, holder)`` of live logins and typed items: ``holder`` is the dict with the ``totp`` key (the
    login itself, or the typed item's ``payload``)."""
    for entry in payload.get("entries") or ():
        if isinstance(entry, dict):
            yield entry, entry
    for item in payload.get("items") or ():
        typed = item.get("payload") if isinstance(item, dict) else None
        if isinstance(typed, dict):
            yield item, typed


def _lock_buckets(totps: Iterable[Any]) -> dict[str, list[list[Any]]]:
    """``{key_id: [[lock, n], ...]}`` of the sealed dicts: every distinct valid lock of each key id with how
    many dicts carry it, most used first (ties keep the order met)."""
    found: dict[str, list[list[Any]]] = {}
    for totp in totps:
        if not tl.is_sealed(totp):
            continue
        try:
            key_id = tl.sealed_key_id(totp)
            lock = tl.validate_lock(totp.get("lock"))
        except tl.TotpLockFormatError:
            continue
        if lock["key_id"] != key_id:
            continue
        bucket = found.setdefault(key_id, [])
        pair = next((pair for pair in bucket if pair[0] == lock), None)
        if pair is None:
            bucket.append([lock, 1])
        else:
            pair[1] += 1
    for bucket in found.values():
        bucket.sort(key=lambda pair: -pair[1])
    return found


def _best_lock(bucket: list[list[Any]], pref: dict[str, Any] | None) -> dict[str, Any]:
    """The most common lock of one key id (tie: the pref's, then the smallest ``wrapped``)."""
    return copy.deepcopy(min(bucket, key=lambda pair: (-pair[1], pair[0] != pref, pair[0]["wrapped"]))[0])


def _most_common_key(live: dict[str, list[list[Any]]]) -> str:
    """The key id most dicts are sealed under (tie: the smaller key id)."""
    return min(live, key=lambda kid: (-sum(pair[1] for pair in live[kid]), kid))


def _personal_key_id(payload: dict[str, Any], shared: frozenset[str], pref: dict[str, Any] | None) -> str | None:
    """This device's current personal key id (``_totp_current_lock``'s key id) without any share lock: records in
    no shared collection are personal whatever the share locks are."""
    base = _Gov(shared, {})
    live = _lock_buckets(holder.get("totp") for record, holder in _live_records(payload)
                         if base.scope(record) == PERSONAL)
    if not live:
        return pref["key_id"] if pref is not None else None
    if pref is not None and pref["key_id"] in live:
        return str(pref["key_id"])
    return _most_common_key(live)


def _compute_gov(payload: dict[str, Any], prefs: dict[str, dict[str, Any]],
                 no_lock: frozenset[str] = frozenset(), personal_key: str | None = None) -> _Gov:
    """The shared collections and their current share locks (spec section 8, round 4, "Current share lock").

    For a shared collection C only the live typed items whose shared collections are exactly {C} count; their
    dicts sealed under this device's personal key id (``personal_key``) are ignored.  The most common key id
    (tie: the smaller), then its most common lock (tie: the pref's, then the smallest ``wrapped``); the pref
    never picks the key id.  Nothing sealed there: the pref only while none of those items has a 2FA key at all
    (else C has no lock and its pref is stale).  ``no_lock``: collections treated as unlocked (being shared now).
    """
    shared = tl.shared_collection_ids(payload)
    sole: dict[str, list[dict[str, Any]]] = {}
    for record, holder in _live_records(payload):
        if not _shareable(record):
            continue
        mine = {v for v in _record_ids(record) if v in shared}
        if len(mine) == 1:
            sole.setdefault(next(iter(mine)), []).append(holder)
    locks: dict[str, dict[str, Any]] = {}
    stale: set[str] = set()
    for cid in sorted(shared):
        if cid in no_lock:
            continue
        holders = sole.get(cid, [])
        pref = prefs.get(cid)
        live = _lock_buckets(holder.get("totp") for holder in holders)
        if personal_key is not None:
            live.pop(personal_key, None)
        if live:
            locks[cid] = _best_lock(live[_most_common_key(live)], pref)
        elif pref is not None:
            if any(tl.has_totp(holder.get("totp")) for holder in holders):
                stale.add(cid)  # turned off elsewhere: a plain code here outvotes this device's pref
            else:
                locks[cid] = copy.deepcopy(pref)
    return _Gov(shared, locks, frozenset(stale))


def _bump(record: dict[str, Any], now: int) -> None:
    """A rewritten record wins over older copies like any local edit: ``updated_at`` = max(now, old + 1); a
    typed item's revision goes up too (an editor opened before the rewrite then gets a revision conflict)."""
    old = record.get("updated_at")
    record["updated_at"] = max(now, (old if type(old) is int else 0) + 1)
    if type(record.get("revision")) is int and "payload" in record:
        record["revision"] += 1


class _Unlock:
    """One unlocked lock on this device: its TK, the password entered (kept only as long as TK, to open other
    key ids of the same scope), when it was unlocked, and the other key ids opened or refused since."""

    __slots__ = ("key_id", "others", "password", "refused", "tk", "unlocked_at")

    def __init__(self, tk: bytearray, key_id: str, password: SecretText) -> None:
        self.tk: bytearray = tk
        self.key_id = key_id
        self.password: SecretText | None = password
        self.unlocked_at = time.monotonic()
        self.others: dict[str, bytearray] = {}
        self.refused: set[str] = set()

    def wipe(self) -> None:
        _zero(self.tk)
        for buffer in self.others.values():
            _zero(buffer)
        self.others = {}
        if self.password is not None:
            self.password.wipe()
            self.password = None


def _copy_secret(password: str | SecretText) -> SecretText:
    return (SecretText(bytearray(password.buffer), password.char_count)
            if isinstance(password, SecretText) else SecretText.from_str(password))


class _TotpLockMixin(SessionMembers):
    """2FA lock state and operations of an unlocked VaultSession."""

    #: Unlocked locks by scope (``PERSONAL`` or a collection id).
    _totp_unlocks: dict[str, _Unlock] | None = None
    _totp_timer: threading.Timer | None = None
    _totp_rewrite_save: bool = False
    #: Bumped on every wipe / unlock.
    _totp_generation: int = 0
    #: The background task that opens other key ids after an unlock (spec section 2: never on the UI thread,
    #: never while rendering, never holding the state lock).
    _totp_background: threading.Thread | None = None
    #: The unlock timer (AppSettings.totp_unlock_seconds), set by the app after unlock and on change; every
    #: lock (personal and shares) uses it, each from its own unlock moment.
    totp_unlock_seconds: int = tl.DEFAULT_UNLOCK_SECONDS

    # ------------------------------------------------------------ state
    @property
    def _totp_tk(self) -> bytearray | None:
        entry = (self._totp_unlocks or {}).get(PERSONAL)
        return entry.tk if entry is not None else None

    @property
    def _totp_password(self) -> SecretText | None:
        entry = (self._totp_unlocks or {}).get(PERSONAL)
        return entry.password if entry is not None else None

    def _totp_wipe(self, scope: str | None = None) -> None:
        """Forget one scope's keys, or every key (``None``: "Lock 2FA now", vault lock)."""
        unlocks = self._totp_unlocks or {}
        for name in (list(unlocks) if scope is None else [scope]):
            entry = unlocks.pop(name, None)
            if entry is not None:
                entry.wipe()
        self._totp_generation += 1
        self._totp_arm_timer()

    def _totp_seconds(self) -> int:
        return tl.validated_unlock_seconds(getattr(self, "totp_unlock_seconds", tl.DEFAULT_UNLOCK_SECONDS))

    def _totp_deadline_of(self, entry: _Unlock) -> float | None:
        seconds = self._totp_seconds()
        return None if seconds == 0 else entry.unlocked_at + seconds

    def _totp_entry(self, scope: str) -> _Unlock | None:
        """The live unlock of ``scope`` (wiped and None once its time ran out)."""
        entry = (self._totp_unlocks or {}).get(scope)
        if entry is None:
            return None
        deadline = self._totp_deadline_of(entry)
        if deadline is not None and time.monotonic() >= deadline:
            self._totp_wipe(scope)
            return None
        return entry

    def _totp_arm_timer(self) -> None:
        timer, self._totp_timer = self._totp_timer, None
        if timer is not None:
            timer.cancel()
        deadlines = [d for d in (self._totp_deadline_of(e) for e in (self._totp_unlocks or {}).values())
                     if d is not None]
        if not deadlines:
            return
        delay = max(0.0, min(deadlines) - time.monotonic())
        new_timer = threading.Timer(delay + 0.05, self._totp_timer_fired)
        new_timer.daemon = True
        self._totp_timer = new_timer
        new_timer.start()

    def _totp_timer_fired(self) -> None:
        with self._state_lock:
            for scope in list(self._totp_unlocks or {}):
                self._totp_entry(scope)
            self._totp_arm_timer()

    def totp_set_unlock_seconds(self, seconds: Any) -> int:
        """Change the unlock timer; a running unlock now ends ``seconds`` after it began (0: at vault lock)."""
        with self._state_lock:
            self.totp_unlock_seconds = tl.validated_unlock_seconds(seconds)
            for scope in list(self._totp_unlocks or {}):
                self._totp_entry(scope)
            self._totp_arm_timer()
            return self.totp_unlock_seconds

    def totp_unlocked(self, scope: str = PERSONAL) -> bool:
        """Whether the personal lock (or the share lock of collection ``scope``) is unlocked on this device."""
        with self._state_lock:
            return self._totp_entry(scope) is not None

    def _totp_remaining(self, scope: str = PERSONAL) -> int | None:
        with self._state_lock:
            entry = self._totp_entry(scope)
            deadline = self._totp_deadline_of(entry) if entry is not None else None
        if deadline is None:
            return None
        return max(0, int(deadline - time.monotonic() + 0.999))

    # ------------------------------------------------------------ data
    def _totp_pref_lock(self) -> dict[str, Any] | None:
        value = self._read_prefs().get(TOTP_LOCK_PREF)
        if value is None:
            return None
        try:
            return tl.validate_lock(value)
        except tl.TotpLockFormatError:
            return None

    def _totp_share_prefs(self) -> dict[str, dict[str, Any]]:
        raw = self._read_prefs().get(TOTP_SHARE_LOCKS_PREF)
        out: dict[str, dict[str, Any]] = {}
        if isinstance(raw, dict):
            for cid, lock in raw.items():
                try:
                    if isinstance(cid, str):
                        out[cid] = tl.validate_lock(lock)
                except tl.TotpLockFormatError:
                    continue
        return out

    def _totp_gov(self, payload: dict[str, Any] | None = None, *, no_lock: Iterable[str] = ()) -> _Gov:
        payload = payload if payload is not None else self._require_payload()
        personal = _personal_key_id(payload, tl.shared_collection_ids(payload), self._totp_pref_lock())
        return _compute_gov(payload, self._totp_share_prefs(), frozenset(no_lock), personal)

    def _totp_scope_totps(self, payload: dict[str, Any], gov: _Gov, scope: str) -> Iterator[dict[str, Any]]:
        """The ``totp`` dicts of the live records governed by ``scope``."""
        for record, holder in _live_records(payload):
            totp = holder.get("totp")
            if isinstance(totp, dict) and gov.scope(record) == scope:
                yield totp

    def totp_lock_enabled(self, gov: _Gov | None = None) -> bool:
        """On when a live personal secret is sealed, or when no live personal record has a 2FA secret and this
        device has the pref (spec section 2; records governed by a share lock never count)."""
        payload = self._require_payload()
        gov = gov or self._totp_gov(payload)
        any_totp = False
        for totp in self._totp_scope_totps(payload, gov, PERSONAL):
            if tl.is_sealed(totp):
                return True
            any_totp = any_totp or tl.has_totp(totp)
        return not any_totp and self._totp_pref_lock() is not None

    def _totp_shared_ids(self, payload: dict[str, Any] | None = None) -> frozenset[str]:
        return tl.shared_collection_ids(payload if payload is not None else self._require_payload())

    def totp_shared_plain(self, gov: _Gov | None = None) -> int:
        """Live shared records with a plain 2FA key whose shared collections have no lock (``shared_plain``)."""
        payload = self._require_payload()
        gov = gov or self._totp_gov(payload)
        return sum(1 for record, holder in _live_records(payload)
                   if gov.scope(record) is None and tl.has_totp(holder.get("totp")))

    def totp_shared_locked(self, gov: _Gov | None = None) -> int:
        """Live shared records sealed under share locks (``shared_locked``)."""
        payload = self._require_payload()
        gov = gov or self._totp_gov(payload)
        return sum(1 for record, holder in _live_records(payload)
                   if gov.scope(record) and tl.is_sealed(holder.get("totp")))

    def _totp_live_locks(self, scope: str = PERSONAL, gov: _Gov | None = None) -> dict[str, list[list[Any]]]:
        """``{key_id: [[lock, n], ...]}`` of the live sealed dicts governed by ``scope``."""
        payload = self._require_payload()
        gov = gov or self._totp_gov(payload)
        return _lock_buckets(self._totp_scope_totps(payload, gov, scope))

    def _totp_live_key_ids(self) -> set[str]:
        return set(self._totp_live_locks())

    def totp_lock_mixed(self, gov: _Gov | None = None) -> bool:
        """On, but a live personal secret is still plain (an older device saved it) or sealed under another key."""
        payload = self._require_payload()
        gov = gov or self._totp_gov(payload)
        if not self.totp_lock_enabled(gov):
            return False
        plain = any(tl.has_totp(v) and not tl.is_sealed(v) for v in self._totp_scope_totps(payload, gov, PERSONAL))
        return plain or len(self._totp_live_locks(PERSONAL, gov)) > 1

    def _totp_current_lock(self, gov: _Gov | None = None) -> dict[str, Any] | None:
        """The lock new personal secrets are sealed with (spec section 2, "Exact shared rules"), from the live
        personal sealed dicts: the key id the pref names if a dict holds it, else the most common key id (tie:
        the lower); for that key id the most common lock (tie: the pref's, then the smallest ``wrapped``).  With
        no live sealed dict, the pref."""
        pref = self._totp_pref_lock()
        live = self._totp_live_locks(PERSONAL, gov)
        if not live:
            return pref
        if pref is not None and pref["key_id"] in live:
            key_id = pref["key_id"]
        else:
            key_id = min(live, key=lambda kid: (-sum(pair[1] for pair in live[kid]), kid))
        return _best_lock(live[key_id], pref)

    def _totp_lock_of(self, scope: str, gov: _Gov) -> dict[str, Any] | None:
        return self._totp_current_lock(gov) if scope == PERSONAL else gov.locks.get(scope)

    def _totp_sync_pref(self, scope: str = PERSONAL) -> None:
        """This device's pref becomes the current lock when it differs (a password changed on another device:
        the old password stops working here once the newer lock is live)."""
        gov = self._totp_gov()
        current = self._totp_lock_of(scope, gov)
        try:
            if scope == PERSONAL:
                pref = self._totp_pref_lock()
                if pref is not None and current is not None and current != pref:
                    self._commit_prefs({TOTP_LOCK_PREF: current})
            else:
                prefs = self._totp_share_prefs()
                if scope in prefs and current is not None and current != prefs[scope]:
                    self._commit_prefs({TOTP_SHARE_LOCKS_PREF: {**prefs, scope: current}})
        except (OSError, VaultError):
            _log.warning("Could not update the 2FA lock record")  # the next unlock tries again

    def _totp_candidate_locks(self, current: dict[str, Any], scope: str = PERSONAL,
                              gov: _Gov | None = None) -> list[dict[str, Any]]:
        """``current`` then every other distinct live lock of its key id (dicts not yet updated by a password
        change elsewhere); a stale pref that no live dict carries is not tried."""
        out = [current]
        for lock, _count in self._totp_live_locks(scope, gov).get(current["key_id"], ()):
            if lock not in out:
                out.append(lock)
        return out

    def _totp_drop_stale(self, gov: _Gov) -> None:
        """Share prefs of locks turned off elsewhere (``gov.stale``) are dropped as soon as a status reads them
        (spec section 8, N9): kept, such a pref would turn the lock back on here once the collection holds no
        2FA code.  A failed write is not fatal (the next read tries again)."""
        if not gov.stale:
            return
        prefs = {k: v for k, v in self._totp_share_prefs().items() if k not in gov.stale}
        try:
            self._commit_prefs({TOTP_SHARE_LOCKS_PREF: prefs or None})
        except (OSError, VaultError):
            _log.warning("Could not update the 2FA lock record")

    def totp_lock_status(self) -> dict[str, Any]:
        """``{enabled, unlocked, unlock_seconds, remaining, mixed, shared_plain, shared_locked, recovery}``."""
        with self._state_lock:
            gov = self._totp_gov()
            self._totp_drop_stale(gov)
            enabled = self.totp_lock_enabled(gov)
            unlocked = enabled and self.totp_unlocked()
            current = self._totp_current_lock(gov) if enabled else None
            return {"enabled": enabled, "unlocked": unlocked, "unlock_seconds": self._totp_seconds(),
                    "remaining": self._totp_remaining() if unlocked else None,
                    "mixed": self.totp_lock_mixed(gov) if enabled else False,
                    "shared_plain": self.totp_shared_plain(gov), "shared_locked": self.totp_shared_locked(gov),
                    "recovery": tl.has_recovery(current)}

    def totp_lock_collection(self, record: Any) -> str | None:
        """The shared collection whose 2FA lock governs ``record`` (a live login or item), else None."""
        if not _shareable(record):
            return None
        return self._totp_gov().scope(record) or None

    def totp_governed_items(self) -> dict[str, str]:
        """``{item_id: collection_id}`` of the live typed items governed by a share lock (one pass, for lists)."""
        payload = self._require_payload()
        gov = self._totp_gov(payload)
        out: dict[str, str] = {}
        for record, _holder in _live_records(payload):
            scope = gov.scope(record) if _shareable(record) else PERSONAL
            if scope:
                out[str(record.get("id"))] = scope
        return out

    def totp_collection_name(self, collection_id: Any) -> str:
        rows = self._require_payload().get("collections")
        for row in rows if isinstance(rows, list) else ():
            if isinstance(row, dict) and row.get("id") == collection_id:
                return str(row.get("name") or "")
        return ""

    # ------------------------------------------------------------ keys
    def _totp_known_tk(self, key_id: str) -> bytearray | None:
        """The TK in memory that opens ``key_id`` (no Argon2), from any unlocked lock; None when there is none."""
        with self._state_lock:
            for scope in list(self._totp_unlocks or {}):
                entry = self._totp_entry(scope)
                if entry is None:
                    continue
                if entry.key_id == key_id:
                    return entry.tk
                other = entry.others.get(key_id)
                if other is not None:
                    return other
            return None

    def _totp_locked_error(self, key_id: str | None) -> tl.TotpLocked:
        """``TotpLocked`` naming the shared collection whose lock holds ``key_id`` (for its unlock prompt)."""
        exc = tl.TotpLocked()
        if key_id is not None and self._payload is not None:
            try:
                gov = self._totp_gov()
                cid = next((c for c, lock in sorted(gov.locks.items()) if lock["key_id"] == key_id), None)
            except VaultError:
                cid = None
            if cid is not None:
                exc.collection_id = cid
                exc.collection_name = self.totp_collection_name(cid)
        return exc

    def _totp_tk_for(self, key_id: str, _lock: Any = None) -> bytearray:
        """The TK in memory that opens ``key_id``; ``TotpLocked`` when that key is not open (yet).  Never runs
        Argon2: other key ids are opened by the background task started after unlock."""
        known = self._totp_known_tk(key_id)
        if known is None:
            raise self._totp_locked_error(key_id)
        return known

    def _totp_start_background(self, scope: str = PERSONAL) -> None:
        """After an unlock: open the other live key ids of ``scope`` (sealed on another device) with the entered
        password in a background task, without the state lock; results are thrown away if that unlock ended."""
        with self._state_lock:
            entry = self._totp_entry(scope)
            if entry is None or entry.password is None:
                return
            work = [(key_id, bucket[0][0]) for key_id, bucket in self._totp_live_locks(scope).items()
                    if key_id != entry.key_id and key_id not in entry.others and key_id not in entry.refused]
            if not work:
                return
            password = _copy_secret(entry.password)
            thread = threading.Thread(target=self._totp_open_others, args=(scope, entry, work, password),
                                      name="lgk-totp-keys", daemon=True)
            self._totp_background = thread
        thread.start()

    def _totp_open_others(self, scope: str, entry: _Unlock, work: list[tuple[str, dict[str, Any]]],
                          password: SecretText) -> None:
        try:
            for key_id, lock in work:
                tk: bytearray | None
                try:
                    tk = tl.unwrap_tk(password, lock)
                except (tl.TotpPasswordError, tl.TotpLockFormatError):
                    tk = None
                with self._state_lock:
                    if (self._totp_unlocks or {}).get(scope) is not entry:
                        _zero(tk)
                        return
                    if tk is None:
                        entry.refused.add(key_id)
                    elif key_id in entry.others:
                        _zero(tk)
                    else:
                        entry.others[key_id] = tk
        except Exception:  # noqa: BLE001 - a background task must not die loudly; nothing secret is logged
            _log.warning("Could not open the other 2FA keys")
        finally:
            password.wipe()

    def _totp_wait_background(self, timeout: float = 30.0) -> None:
        """For tests: wait for the background task of the last unlock."""
        thread = self._totp_background
        if thread is not None:
            thread.join(timeout)

    def totp_can_open(self, totp: Any) -> bool:
        """Whether a sealed ``totp`` opens with a TK already in memory (never runs Argon2: safe per row)."""
        if not tl.is_sealed(totp):
            return True
        try:
            return self._totp_known_tk(tl.sealed_key_id(totp)) is not None
        except tl.TotpLockFormatError:
            return False

    def totp_locked_collection(self, totp: Any) -> str | None:
        """For a sealed ``totp`` that cannot be opened now: the shared collection whose lock holds it, else None."""
        if not tl.is_sealed(totp) or self.totp_can_open(totp):
            return None
        try:
            return getattr(self._totp_locked_error(tl.sealed_key_id(totp)), "collection_id", None)
        except tl.TotpLockFormatError:
            return None

    def totp_plain(self, totp: Any) -> dict[str, Any]:
        """A copy of a ``totp`` dict with its plain ``secret`` (opened when sealed); ``TotpLocked`` when locked."""
        if not isinstance(totp, dict):
            raise VaultError("2FA key is malformed")
        if not tl.is_sealed(totp):
            return copy.deepcopy(totp)
        key_id = tl.sealed_key_id(totp)
        with self._state_lock:
            return tl.plain_dict(totp, self._totp_tk_for(key_id))

    def totp_secret_of(self, totp: Any) -> str:
        """The plain Base32 secret (``secret_of`` in the spec); ``TotpLocked`` while locked."""
        return str(self.totp_plain(totp).get("secret") or "")

    def totp_for_store(self, new: Any, old: Any = None, *, record: Any = None) -> dict[str, Any] | None:
        """What a write path stores for ``new``: sealed under the lock that governs ``record`` after the save
        (spec sections 2 and 8).

        ``record`` is the login or item being written (with its new ``collection_ids``); without it the
        personal lock governs.  A sealed ``new`` already under the governing lock is kept as is (checked); one
        under another lock moving here (a share key into personal, personal into a share, share to share) is
        opened and sealed again, which needs both keys (``TotpLocked``).  A personal record keeps a sealed key of
        an unknown key id (a concurrent enable elsewhere) as it is.  A plain ``new`` equal to a sealed ``old``
        under the governing lock keeps ``old``'s exact sealed string; an unchanged plain key stays plain while
        that lock is locked; any other new plain key needs the lock unlocked.
        """
        if not isinstance(new, dict) or not tl.has_totp(new):
            return None
        with self._state_lock:
            payload = self._require_payload()
            gov = self._totp_gov(payload)
            if gov.multi_locked(record):
                # (H1) Refused before anything is stored, unless the edit keeps both the secret and the shared
                # collections as they are (old data): then the stored dict stays exactly as it is, no key asked.
                previous = self._totp_previous(record, payload)
                if (previous is not None and gov.shared_of(previous) == gov.shared_of(record)
                        and self._totp_unchanged(new, old)):
                    return copy.deepcopy(old)
                raise tl.TotpShareMulti()
            scope = gov.scope(record) if isinstance(record, Mapping) else PERSONAL
            if scope == PERSONAL:
                lock = self._totp_current_lock(gov) if self.totp_lock_enabled(gov) else None
            else:
                lock = gov.locks.get(scope) if scope is not None else None
            target = lock["key_id"] if lock is not None else None
            if tl.is_sealed(new):
                tl.check_totp_dict(new)
                key_id = tl.sealed_key_id(new)
                if key_id == target or (scope == PERSONAL and key_id not in gov.share_key_ids()):
                    return copy.deepcopy(new)
                opened = self.totp_plain(new)  # TotpLocked: nothing is stored
                try:
                    if lock is None:
                        return copy.deepcopy(opened)
                    return tl.sealed_dict(opened, self._totp_tk_for(lock["key_id"]), lock)
                finally:
                    opened.clear()
            if lock is None:
                return copy.deepcopy(new)
            if tl.is_sealed(old):
                try:
                    keep = tl.sealed_key_id(old) == target or (scope == PERSONAL and tl.sealed_key_id(old)
                                                               not in gov.share_key_ids())
                    reopened: dict[str, Any] | None = self.totp_plain(old) if keep else None
                except (tl.TotpLocked, VaultError):
                    reopened = None
                same = reopened is not None and _same_plain(reopened, new)
                if reopened is not None:
                    reopened.clear()
                if same:
                    return copy.deepcopy(old)
            elif (isinstance(old, dict) and tl.has_totp(old) and _same_plain(old, new)
                  and self._totp_known_tk(lock["key_id"]) is None):
                # An unchanged plain key (stored by an older device) is not a new secret: it stays as it is
                # while its lock is locked instead of blocking an edit of another field.
                return copy.deepcopy(new)
            return tl.sealed_dict(new, self._totp_tk_for(lock["key_id"]), lock)  # TotpLocked while locked

    @staticmethod
    def _totp_previous(record: Any, payload: dict[str, Any]) -> dict[str, Any] | None:
        """The stored live record with ``record``'s id (before this save), or None for a new one."""
        rid = record.get("id") if isinstance(record, Mapping) else None
        if not isinstance(rid, str):
            return None
        return next((found for found, _holder in _live_records(payload) if found.get("id") == rid), None)

    def _totp_unchanged(self, new: dict[str, Any], old: Any) -> bool:
        """Whether ``new`` is the stored ``old`` secret (same dict, or the same plain secret).  A sealed ``old``
        is compared only with a key already in memory: never asks for one (unknown counts as changed)."""
        if not isinstance(old, dict) or not tl.has_totp(old):
            return False
        if new == old:
            return True
        if tl.is_sealed(new):
            return False
        if not tl.is_sealed(old):
            return _same_plain(old, new)
        try:
            opened = self.totp_plain(old)
        except (tl.TotpLocked, VaultError):
            return False
        try:
            return _same_plain(opened, new)
        finally:
            opened.clear()

    # ------------------------------------------------------------ password checks
    def _totp_same_as_master(self, password: str | SecretText) -> bool:
        """Whether the 2FA password is the master password.

        Every check counts as a try (spec section 2, "Throttle"), in its own count that a right 2FA password
        does not reset, so turn on / change cannot be used to guess the master password quickly.
        """
        from .vault_crypto import _header_factor_specs, _resolve_factor_secrets, _zero_all

        specs = _header_factor_specs(self._header)
        if any(spec.kind != "keyfile" for spec in specs):
            return False  # a YubiKey would have to be touched for this check: skipped
        _throttle_check(self, MASTER_CHECK)
        _throttle_failure(self, MASTER_CHECK)
        secret = password if isinstance(password, SecretText) else SecretText.from_str(password)
        factor_secrets: list[bytearray] = []
        try:
            try:
                factor_secrets = _resolve_factor_secrets(specs, None, self._held_factors)
            except (FactorRequired, FactorMismatch):
                return False
            matches: Callable[..., bool] = getattr(self, "_password_wrapper_matches")  # noqa: B009 - not typed on SessionMembers
            try:
                return bool(matches(secret, factor_secrets=factor_secrets))
            except VaultLockedError:
                raise
            except VaultError:
                return False
        finally:
            _zero_all(factor_secrets)
            if secret is not password:
                secret.wipe()

    def _totp_check_length(self, password: Any) -> None:
        problem = tl.password_problem(password)
        if problem is not None:
            raise VaultError(t(problem, count=tl.MIN_PASSWORD_CHARS))

    def _totp_check_new_password(self, password: Any) -> None:
        self._totp_check_length(password)
        if self._totp_same_as_master(password):
            raise VaultError(t("totpLock.sameAsMaster"))

    def _totp_unwrap_checked(self, password: Any, current: dict[str, Any], scope: str = PERSONAL,
                             gov: _Gov | None = None) -> tuple[bytearray, dict[str, Any]]:
        """``(TK, lock that opened it)`` for the current key id of ``scope``, with the throttle applied: one entered
        password is one try (a wrong one counts, a right one resets the count).  Every distinct live lock of
        that key id is tried, so a pref left stale by a password change on another device still opens."""
        if not isinstance(password, (str, SecretText)):
            raise tl.TotpPasswordError()
        count = _key_count(current["key_id"])
        _throttle_check(self, count)
        for lock in self._totp_candidate_locks(current, scope, gov):
            try:
                tk = tl.unwrap_tk(password, lock)
            except (tl.TotpPasswordError, tl.TotpLockFormatError):
                continue
            _throttle_success(self, count)
            return tk, lock
        _throttle_failure(self, count)
        raise tl.TotpPasswordError()

    def _totp_recover_checked(self, code: Any, current: dict[str, Any], scope: str,
                              gov: _Gov) -> tuple[bytearray, dict[str, Any]]:
        """``(TK, lock that opened it)`` from the recovery code (spec section 7).  A malformed code fails before
        any key derivation and does not count; a wrong one counts in the same throttle as passwords."""
        tl.check_recovery_code(code)
        candidates = [lock for lock in self._totp_candidate_locks(current, scope, gov) if tl.has_recovery(lock)]
        if not candidates:
            raise tl.TotpNoRecovery()
        count = _key_count(current["key_id"])
        _throttle_check(self, count)
        for lock in candidates:
            try:
                tk = tl.unwrap_with_recovery(code, lock)
            except (tl.TotpPasswordError, tl.TotpLockFormatError):
                continue
            _throttle_success(self, count)
            return tk, lock
        _throttle_failure(self, count)
        raise tl.TotpPasswordError()

    def _totp_set_unlocked(self, scope: str, tk: bytearray, key_id: str, password: str | SecretText,
                           others: dict[str, bytearray] | None = None) -> None:
        """``scope`` is now unlocked with ``tk`` (the session owns it and ``others`` from here on)."""
        self._totp_wipe(scope)
        entry = _Unlock(tk, key_id, _copy_secret(password))
        entry.others = dict(others or {})
        if self._totp_unlocks is None:
            self._totp_unlocks = {}
        self._totp_unlocks[scope] = entry
        self._totp_arm_timer()

    # ------------------------------------------------------------ rewrite
    def _totp_rewrite(self, change: Callable[[dict[str, Any]], int], *, prefs: dict[str, Any]) -> int:
        """Apply ``change`` to a copy of the payload and commit it in one save; the old payload stays on failure.

        Login history and sync base capture are skipped for this save: the old versions hold the very
        secrets being sealed (or the sealed ones being opened), and the field-merge bases are dropped
        (a missing base only means today's merge for the next concurrent edit).
        """
        with self._state_lock:
            if getattr(self, "_batch_depth", 0):
                raise VaultError("The 2FA lock cannot change inside another change")
            original = self._require_payload()
            updated = copy.deepcopy(original)
            count = change(updated)
            updated.pop("sync_bases", None)
            updated.pop("share_sync_bases", None)
            updated.pop("sync_siblings", None)
            updated.pop("share_sync_siblings", None)
            settings = updated.setdefault("preferences", {})
            if not isinstance(settings, dict):
                raise VaultError("Vault preferences are malformed")
            for name, value in prefs.items():
                if value is None or value == {}:
                    settings.pop(name, None)
                else:
                    settings[name] = copy.deepcopy(value)
            updated["updated_at"] = int(time.time())
            self._payload = updated
            self._totp_rewrite_save = True
            try:
                self.save()
            except BaseException:
                self._payload = original
                raise
            finally:
                self._totp_rewrite_save = False
            sizes = getattr(self, "_history_row_sizes", None)
            if isinstance(sizes, dict):
                sizes.clear()  # the history size cache describes the rows before the rewrite
            return count

    def _totp_walk(self, payload: dict[str, Any], change: Change, gov: _Gov | None = None) -> int:
        """``_walk_totp`` over the whole ``payload``; every live login or item whose key changed is bumped."""
        owners: set[int] = set()
        count = _walk_totp(payload, change, gov or self._totp_gov(payload), owners)
        now = int(time.time())
        for record, holder in _live_records(payload):
            if id(holder) in owners:
                _bump(record, now)
        return count

    def _totp_share_prefs_with(self, collection_id: str, lock: dict[str, Any] | None) -> dict[str, Any]:
        stale = self._totp_gov().stale  # prefs of locks turned off elsewhere go with this write (M2)
        prefs = {k: v for k, v in self._totp_share_prefs().items() if k != collection_id and k not in stale}
        if lock is not None:
            prefs[collection_id] = lock
        return {TOTP_SHARE_LOCKS_PREF: prefs}

    def totp_open_in_collections(self, collection_ids: Any, payload: dict[str, Any] | None = None, *,
                                 check_only: bool = False) -> int:
        """A collection is being shared (spec section 8): open, in place, every sealed key of its live typed items
        that no share lock governs (they now sync to people who have no 2FA password).  Web logins stay personal
        and items governed by another collection's share lock stay as they are.  ``TotpLocked`` (and nothing
        changed) when one cannot be opened; ``check_only`` only checks.  The caller saves.
        """
        payload = payload if payload is not None else self._require_payload()
        wanted = frozenset(v for v in collection_ids or () if isinstance(v, str))
        with self._state_lock:
            gov = self._totp_gov(payload, no_lock=wanted)
            # (H1) A TOTP item already under another collection's share lock cannot also go to this share.
            if any(_shareable(record) and tl.has_totp(holder.get("totp")) and set(_record_ids(record)) & wanted
                   and set(_record_ids(record)) & set(gov.locks)
                   for record, holder in _live_records(payload)):
                raise tl.TotpShareMulti()
            found = [(record, holder) for record, holder in _live_records(payload)
                     if _shareable(record) and set(_record_ids(record)) & wanted
                     and not gov.scope(record) and tl.is_sealed(holder.get("totp"))]
            if not found:
                return 0
            opened = [self.totp_plain(holder["totp"]) for _record, holder in found]  # TotpLocked: nothing changes
            if check_only:
                for value in opened:
                    value.clear()
                return 0
            now = int(time.time())
            for (record, holder), value in zip(found, opened, strict=True):
                holder["totp"] = value
                _bump(record, now)
        return len(found)

    def totp_restore_unshared(self, collection_ids: Any, payload: dict[str, Any] | None = None, *,
                              check_only: bool = False) -> int:
        """A collection stops being shared (owner stops sharing, spec section 8): every key sealed under its
        share lock is stored, in place, under the lock that governs it afterwards: the personal lock when it is
        on (or another shared collection's lock), else plain.  The collection's share lock pref goes too.  Needs
        the share key (and the target key) unlocked: ``TotpLocked`` naming the collection and nothing changed.
        ``check_only`` only checks.  The caller saves (in the same transaction as the stop); returns how many
        keys were re-stored.
        """
        payload = payload if payload is not None else self._require_payload()
        gone = frozenset(v for v in collection_ids or () if isinstance(v, str))
        with self._state_lock:
            before = self._totp_gov(payload)
            keys = {before.locks[cid]["key_id"] for cid in gone if cid in before.locks}
            plan: dict[int, dict[str, Any]] = {}
            if keys:
                after = _Gov(before.shared - gone, {k: v for k, v in before.locks.items() if k not in gone})
                personal = self._totp_current_lock(before) if self.totp_lock_enabled(before) else None
                scopes = _scope_map(payload, after)

                def build(totp: dict[str, Any], found: str | None) -> Any:
                    if found not in gone or not tl.is_sealed(totp):
                        return totp
                    try:
                        if tl.sealed_key_id(totp) not in keys:
                            return totp
                    except tl.TotpLockFormatError:
                        return totp
                    target = scopes.get(id(totp), PERSONAL)
                    lock = personal if target == PERSONAL else after.locks.get(target) if target else None
                    opened = self.totp_plain(totp)  # TotpLocked (naming the collection): nothing changes
                    try:
                        if lock is None:
                            plan[id(totp)] = copy.deepcopy(opened)
                        else:
                            plan[id(totp)] = tl.sealed_dict(opened, self._totp_tk_for(lock["key_id"]), lock)
                    finally:
                        opened.clear()
                    return totp

                try:
                    _walk_totp(payload, build, before)
                except BaseException:
                    for value in plan.values():
                        value.clear()
                    raise
            if check_only:
                for value in plan.values():
                    value.clear()
                return 0
            owners: set[int] = set()
            count = _walk_totp(payload, lambda totp, _scope: plan.get(id(totp), totp), None, owners)
            now = int(time.time())
            for record, holder in _live_records(payload):
                if id(holder) in owners:
                    _bump(record, now)
            self._totp_end_scopes(payload, gone)
        return count

    def _totp_end_scopes(self, payload: dict[str, Any], gone: frozenset[str]) -> None:
        """The share lock prefs of ``gone`` leave ``payload`` and their unlocked keys are wiped."""
        settings = payload.get("preferences")
        share_prefs = settings.get(TOTP_SHARE_LOCKS_PREF) if isinstance(settings, dict) else None
        if isinstance(settings, dict) and isinstance(share_prefs, dict) and gone & set(share_prefs):
            kept = {k: v for k, v in share_prefs.items() if k not in gone}
            if kept:
                settings[TOTP_SHARE_LOCKS_PREF] = kept
            else:
                settings.pop(TOTP_SHARE_LOCKS_PREF, None)
        for cid in gone:
            if cid in (self._totp_unlocks or {}):
                self._totp_wipe(cid)

    def totp_release_share(self, collection_ids: Any, payload: dict[str, Any] | None = None, *,
                           count_only: bool = False) -> int:
        """A member leaves a share, forgets its link or is removed (spec section 8, member leave): never needs a
        key and is never refused for 2FA reasons.  Every key sealed under a leaving collection's share lock
        (live, trash and history copies) is stored under the lock that governs it afterwards when its share key
        is in memory: the personal lock when on and unlocked (or another shared collection's lock), else plain.
        Otherwise it is removed from this device's copy (only the collection password could open it).  The
        collections' prefs and unlocked keys go too.  Returns how many live records lose their key;
        ``count_only`` only counts and changes nothing.  The caller saves (in the same transaction).
        """
        payload = payload if payload is not None else self._require_payload()
        gone = frozenset(v for v in collection_ids or () if isinstance(v, str))
        with self._state_lock:
            before = self._totp_gov(payload)
            if not gone & set(before.locks):
                if not count_only:
                    self._totp_end_scopes(payload, gone)
                return 0
            after = _Gov(before.shared - gone, {k: v for k, v in before.locks.items() if k not in gone})
            personal = self._totp_current_lock(before) if self.totp_lock_enabled(before) else None
            scopes = _scope_map(payload, after)
            plan: dict[int, Any] = {}

            def build(totp: dict[str, Any], found: str | None) -> Any:
                if found not in gone or not tl.is_sealed(totp):
                    return totp
                target = scopes.get(id(totp), PERSONAL)
                lock = personal if target == PERSONAL else after.locks.get(target) if target else None
                try:
                    key_id: str | None = tl.sealed_key_id(totp)
                except tl.TotpLockFormatError:
                    key_id = None
                if lock is not None and key_id == lock["key_id"]:
                    return totp  # already under the lock that governs it afterwards
                if key_id is None or self._totp_known_tk(key_id) is None:
                    plan[id(totp)] = _DROP
                    return totp
                if count_only:
                    return totp
                try:
                    opened = self.totp_plain(totp)
                except VaultError:
                    plan[id(totp)] = _DROP
                    return totp
                try:
                    tk = self._totp_known_tk(lock["key_id"]) if lock is not None else None
                    plan[id(totp)] = (copy.deepcopy(opened) if tk is None or lock is None
                                     else tl.sealed_dict(opened, tk, lock))
                finally:
                    opened.clear()
                return totp

            try:
                _walk_totp(payload, build, before)
            except BaseException:
                for value in plan.values():
                    if isinstance(value, dict):
                        value.clear()
                raise
            dropped = sum(1 for _record, holder in _live_records(payload)
                          if plan.get(id(holder.get("totp"))) is _DROP)
            if count_only:
                return dropped
            owners: set[int] = set()
            _walk_totp(payload, lambda totp, _scope: None if plan.get(id(totp)) is _DROP
                       else plan.get(id(totp), totp), None, owners)
            now = int(time.time())
            for record, holder in _live_records(payload):
                if id(holder) in owners:
                    _bump(record, now)
            self._totp_end_scopes(payload, gone)
        return dropped

    # ------------------------------------------------------------ shared rewrite helpers
    def _totp_tks_for_password(self, password: Any, payload: dict[str, Any], gov: _Gov,
                               scope: str = PERSONAL) -> dict[str, tuple[bytearray, dict[str, Any]]]:
        """Every key id of ``scope`` found in ``payload`` that ``password`` opens: ``{key_id: (TK, lock)}`` (the
        caller wipes).  The current lock is checked first, with the throttle: a wrong password there fails."""
        current = self._totp_lock_of(scope, gov)
        if current is None:
            raise VaultError(t("totpLock.err.notOn"))
        tks = {current["key_id"]: self._totp_unwrap_checked(password, current, scope, gov)}
        locks: dict[str, dict[str, Any]] = {}

        def collect(totp: dict[str, Any], found: str | None) -> Any:
            if _in_scope(found, scope) and tl.is_sealed(totp):
                try:
                    lock = tl.validate_lock(totp.get("lock"))
                except tl.TotpLockFormatError:
                    return totp
                locks.setdefault(lock["key_id"], lock)
            return totp

        _walk_totp(payload, collect, gov)
        for key_id, lock in locks.items():
            if key_id in tks:
                continue
            try:
                tks[key_id] = (tl.unwrap_tk(password, lock), lock)
            except (tl.TotpPasswordError, tl.TotpLockFormatError):
                continue  # another device's lock with another password: left as it is
        return tks

    def _totp_relocker(self, scope: str, new_locks: dict[str, dict[str, Any]],
                       tks: dict[str, bytearray]) -> Change:
        """A walker change that puts ``new_locks[key_id]`` on every sealed dict of ``scope`` (the sealed string
        stays); a personal copy in a shared collection without a lock is opened instead."""
        def relock(totp: dict[str, Any], found: str | None) -> Any:
            if not _in_scope(found, scope) or not tl.is_sealed(totp):
                return totp
            try:
                key_id = tl.sealed_key_id(totp)
                lock = new_locks.get(key_id)
                if lock is not None and found is None:
                    return tl.plain_dict(totp, tks[key_id])
            except tl.TotpLockFormatError:
                return totp
            if lock is None or totp.get("lock") == lock:
                return totp
            out = copy.deepcopy(totp)
            out["lock"] = copy.deepcopy(lock)
            return out
        return relock

    def _totp_sealer(self, scope: str, lock: dict[str, Any], tk: bytearray, left_plain: list[int], *,
                     move: bool = True) -> Change:
        """A walker change that seals every plain key of ``scope`` under ``lock`` and, with ``move``, a key sealed
        under another lock too (opened with its key in memory: ``TotpLocked`` aborts the whole rewrite)."""
        key_id = lock["key_id"]

        def seal(totp: dict[str, Any], found: str | None) -> Any:
            if found != scope or not tl.has_totp(totp):
                return totp
            if tl.is_sealed(totp):
                try:
                    if tl.sealed_key_id(totp) == key_id or not move:
                        return totp
                except tl.TotpLockFormatError:
                    return totp
                opened = self.totp_plain(totp)
                try:
                    return tl.sealed_dict(opened, tk, lock)
                finally:
                    opened.clear()
            if not tl.sealable(totp.get("secret")):
                left_plain[0] += 1  # not Base32 and not compactable: left plain and counted
                return totp
            out = tl.without_lock_fields(totp)
            out["sealed"] = tl.seal_secret(tk, key_id, str(totp.get("secret")), strict=False)
            out["lock"] = copy.deepcopy(lock)
            return out
        return seal

    # ------------------------------------------------------------ personal lock
    def totp_lock_enable(self, password: str | SecretText, unlock_seconds: Any = None) -> dict[str, Any]:
        """Turn the lock on: new TK + lock with a recovery code, every plain personal secret sealed, the local
        pref saved, one save.  The result carries ``recovery_code`` (shown once)."""
        self._require_payload()
        if self.totp_lock_enabled():
            raise VaultError(t("totpLock.err.alreadyOn"))
        self._totp_check_new_password(password)
        if unlock_seconds is not None:
            self.totp_unlock_seconds = tl.validated_unlock_seconds(unlock_seconds)
        tk = tl.new_tk()
        to_wipe: bytearray | None = tk  # wiped unless the session takes it
        key_id = tl.new_key_id()
        code = tl.new_recovery_code()
        try:
            lock = tl.build_lock(password, tk, key_id, recovery=code)
            left_plain = [0]
            seal = self._totp_sealer(PERSONAL, lock, tk, left_plain)

            def seal_plain(totp: dict[str, Any], found: str | None) -> Any:
                return totp if tl.is_sealed(totp) else seal(totp, found)

            with self._state_lock:
                count = self._totp_rewrite(lambda payload: self._totp_walk(payload, seal_plain),
                                           prefs={TOTP_LOCK_PREF: lock})
                self._totp_set_unlocked(PERSONAL, tk, key_id, password)
                to_wipe = None  # owned by the session now
        finally:
            _zero(to_wipe)
        return {"sealed": count, "left_plain": left_plain[0], "recovery_code": code, **self.totp_lock_status()}

    def totp_lock_unlock(self, password: str | SecretText) -> dict[str, Any]:
        self._require_payload()
        gov = self._totp_gov()
        lock = self._totp_current_lock(gov)
        if lock is None or not self.totp_lock_enabled(gov):
            raise VaultError(t("totpLock.err.notOn"))
        tk, opened = self._totp_unwrap_checked(password, lock, PERSONAL, gov)
        with self._state_lock:
            self._totp_set_unlocked(PERSONAL, tk, opened["key_id"], password)
        self._totp_sync_pref()
        self._totp_start_background()
        return self.totp_lock_status()

    def totp_lock_lock(self) -> dict[str, Any]:
        """"Lock 2FA now": every key on this device (personal and shares) is wiped."""
        with self._state_lock:
            self._totp_wipe()
        return self.totp_lock_status() if self._payload is not None else {}

    def _totp_unseal(self, scope: str, password: Any) -> tuple[int, int]:
        """Open every sealed dict of ``scope`` that ``password`` opens; ``(opened, live dicts left sealed)``."""
        payload = self._require_payload()
        gov = self._totp_gov(payload)
        tks = self._totp_tks_for_password(password, payload, gov, scope)
        # A share lock turned off: a key that a higher-id collection's lock governs from now on is stored under
        # that lock when its key is unlocked here, else plain (counted in that collection's ``plain``).
        after = gov.with_lock(scope, None) if scope != PERSONAL else None
        scopes: dict[int, str | None] = {}
        try:
            def unseal(totp: dict[str, Any], found: str | None) -> Any:
                if not _in_scope(found, scope) or not tl.is_sealed(totp):
                    return totp
                try:
                    pair = tks.get(tl.sealed_key_id(totp))
                    if pair is None:
                        return totp  # another key id or damaged: kept as it is (counted below)
                    opened = tl.plain_dict(totp, pair[0])
                except tl.TotpLockFormatError:
                    return totp
                target = after.locks.get(scopes.get(id(totp)) or "") if after is not None else None
                known = self._totp_known_tk(target["key_id"]) if target is not None else None
                if target is None or known is None:
                    return opened
                try:
                    return tl.sealed_dict(opened, known, target)
                finally:
                    opened.clear()

            def change(updated: dict[str, Any]) -> int:
                if after is not None:
                    scopes.update(_scope_map(updated, after))
                return self._totp_walk(updated, unseal, gov)

            if scope == PERSONAL:
                prefs: dict[str, Any] = {TOTP_LOCK_PREF: None}
            else:
                prefs = self._totp_share_prefs_with(scope, None)
            with self._state_lock:
                count = self._totp_rewrite(change, prefs=prefs)
                self._totp_wipe(scope)
        finally:
            for tk, _lock in tks.values():
                _zero(tk)
        payload = self._require_payload()
        after = self._totp_gov(payload)
        left = sum(1 for record, holder in _live_records(payload)
                   if after.scope(record) == scope and tl.is_sealed(holder.get("totp")))
        return count, left

    def totp_lock_disable(self, password: str | SecretText) -> dict[str, Any]:
        """Turn the lock off: every personal sealed secret the password opens is stored plain, the pref dropped."""
        count, left = self._totp_unseal(PERSONAL, password)
        return {"opened": count, "left_sealed": left, **self.totp_lock_status()}

    def _totp_change(self, scope: str, old: Any, new: Any) -> int:
        """New password for ``scope``: TK stays, every ``lock`` of that scope is rewritten (sealed strings and the
        recovery pair stay); ``scope`` is unlocked with the new password."""
        payload = self._require_payload()
        gov = self._totp_gov(payload)
        tks = self._totp_tks_for_password(old, payload, gov, scope)  # the old password first (throttled)
        current = self._totp_lock_of(scope, gov)
        try:
            if current is None:
                raise VaultError(t("totpLock.err.notOn"))
            self._totp_check_new_password(new)
            new_locks = {key_id: tl.build_lock(new, tk, key_id, recovery=lock)
                         for key_id, (tk, lock) in tks.items()}
            relock = self._totp_relocker(scope, new_locks, {k: v[0] for k, v in tks.items()})
            with self._state_lock:
                if scope == PERSONAL:
                    prefs = {TOTP_LOCK_PREF: new_locks[current["key_id"]]} if self._totp_pref_lock() is not None else {}
                else:
                    prefs = self._totp_share_prefs_with(scope, new_locks[current["key_id"]])
                count = self._totp_rewrite(lambda updated: self._totp_walk(updated, relock, gov), prefs=prefs)
                tk, _lock = tks.pop(current["key_id"])
                self._totp_set_unlocked(scope, tk, current["key_id"], new, {k: v[0] for k, v in tks.items()})
                tks = {}
        finally:
            for tk, _lock in tks.values():
                _zero(tk)
        return count

    def totp_lock_change(self, old: str | SecretText, new: str | SecretText) -> dict[str, Any]:
        """New 2FA password: TK stays, every personal ``lock`` is rewritten (sealed strings stay)."""
        count = self._totp_change(PERSONAL, old, new)
        return {"relocked": count, **self.totp_lock_status()}

    def _totp_recover(self, scope: str, code: Any, new: Any) -> int:
        """Recovery (spec section 7): TK from the recovery code, a new lock under ``new`` that keeps the recovery
        pair on every sealed dict of that key id in ``scope``, then unlocked."""
        payload = self._require_payload()
        gov = self._totp_gov(payload)
        current = self._totp_lock_of(scope, gov)
        if current is None:
            raise VaultError(t("totpLock.err.notOn"))
        tl.check_recovery_code(code)  # malformed: no key derivation, not a try
        self._totp_check_length(new)
        tk, opened = self._totp_recover_checked(code, current, scope, gov)
        to_wipe: bytearray | None = tk
        try:
            if self._totp_same_as_master(new):
                raise VaultError(t("totpLock.sameAsMaster"))
            key_id = opened["key_id"]
            lock = tl.build_lock(new, tk, key_id, recovery=opened)
            relock = self._totp_relocker(scope, {key_id: lock}, {key_id: tk})
            with self._state_lock:
                prefs = {TOTP_LOCK_PREF: lock} if scope == PERSONAL else self._totp_share_prefs_with(scope, lock)
                count = self._totp_rewrite(lambda updated: self._totp_walk(updated, relock, gov), prefs=prefs)
                self._totp_set_unlocked(scope, tk, key_id, new)
                to_wipe = None
        finally:
            _zero(to_wipe)
        self._totp_start_background(scope)
        return count

    def totp_lock_recover(self, code: str | SecretText, new_password: str | SecretText) -> dict[str, Any]:
        """Forgot the 2FA password: the recovery code sets a new one (the code keeps working)."""
        count = self._totp_recover(PERSONAL, code, new_password)
        return {"relocked": count, **self.totp_lock_status()}

    def _totp_new_recovery(self, scope: str) -> tuple[str, int]:
        """A new recovery code for the current key of ``scope`` (needs it unlocked): new pair on every lock of that
        key id; the old code stops working once the new lock is live.  Argon2 runs without the state lock (on a
        copy of the key); the lock is checked again before the commit."""
        payload = self._require_payload()
        gov = self._totp_gov(payload)
        current = self._totp_lock_of(scope, gov)
        if current is None:
            raise VaultError(t("totpLock.err.notOn"))
        key_id = current["key_id"]
        with self._state_lock:
            tk = bytearray(self._totp_tk_for(key_id))  # a copy: a timer wipe cannot zero it under the KDF
        try:
            code = tl.new_recovery_code()
            lock = tl.validate_lock({**tl.validate_lock(current), **tl.wrap_recovery(code, tk, current)})
            with self._state_lock:
                gov = self._totp_gov()
                if self._totp_lock_of(scope, gov) != current:
                    raise VaultError(t("totpLock.err.changed"))
                relock = self._totp_relocker(scope, {key_id: lock}, {key_id: tk})
                if scope == PERSONAL:
                    prefs = {TOTP_LOCK_PREF: lock}
                else:
                    prefs = self._totp_share_prefs_with(scope, lock)
                count = self._totp_rewrite(lambda updated: self._totp_walk(updated, relock, gov), prefs=prefs)
        finally:
            _zero(tk)
        return code, count

    def totp_lock_new_recovery_code(self) -> dict[str, Any]:
        """A new recovery code for the personal lock (needs 2FA unlocked): ``{recovery_code, ...status}``."""
        if not self.totp_lock_enabled():
            raise VaultError(t("totpLock.err.notOn"))
        code, count = self._totp_new_recovery(PERSONAL)
        return {"recovery_code": code, "relocked": count, **self.totp_lock_status()}

    def totp_lock_forget(self) -> dict[str, Any]:
        """Last resort (recovery code lost too): every personal sealed secret is dropped and the pref removed.
        Secrets governed by a share lock are left alone."""
        self._require_payload()
        gov = self._totp_gov()
        current = self._totp_current_lock(gov)
        personal = current["key_id"] if current is not None else None

        def drop(totp: dict[str, Any], found: str | None) -> Any:
            # Only dicts sealed under the personal key id: a share key or a foreign key is never dropped (round 4).
            if personal is None or not _in_scope(found, PERSONAL) or not tl.is_sealed(totp):
                return totp
            try:
                return None if tl.sealed_key_id(totp) == personal else totp
            except tl.TotpLockFormatError:
                return totp

        with self._state_lock:
            count = self._totp_rewrite(lambda updated: self._totp_walk(updated, drop, gov),
                                       prefs={TOTP_LOCK_PREF: None})
            self._totp_wipe(PERSONAL)
        return {"removed": count, **self.totp_lock_status()}

    # ------------------------------------------------------------ share locks (spec section 8)
    def _totp_share_id(self, collection_id: Any, *, owner: bool) -> str:
        """``collection_id`` checked: a shared collection here; ``owner`` also needs this person to own it."""
        payload = self._require_payload()
        if not isinstance(collection_id, str) or collection_id not in tl.shared_collection_ids(payload):
            raise VaultError(t("totpLock.errShareOwner") if owner else t("totpLock.err.notOn"))
        if owner and not self.totp_share_owner(collection_id):
            raise tl.TotpShareOwner()
        return collection_id

    def totp_share_owner(self, collection_id: Any) -> bool:
        """Whether this person owns the share of ``collection_id``: a share group record here with role
        ``owner``, or the share link of another of this person's devices that owns it."""
        payload = self._require_payload()
        groups = payload.get("share_groups")
        if isinstance(groups, Mapping):
            for record in groups.values():
                if (isinstance(record, Mapping) and record.get("collection_id") == collection_id
                        and record.get("role") == "owner"):
                    return True
        links = payload.get("collection_links")
        link = links.get(collection_id) if isinstance(links, Mapping) else None
        return isinstance(link, Mapping) and link.get("role") == "owner"

    def totp_share_lock_status(self, collection_id: Any) -> dict[str, Any]:
        """``{collection_id, enabled, unlocked, remaining, owner, plain, recovery, unlock_seconds, leave_locked}``
        of one collection (a collection that is not shared: off, not owner, nothing to count).  ``leave_locked``
        (members): how many live 2FA codes here leaving would remove, because their share key is locked."""
        with self._state_lock:
            payload = self._require_payload()
            if not isinstance(collection_id, str) or collection_id not in tl.shared_collection_ids(payload):
                return {"collection_id": collection_id, "enabled": False, "unlocked": False, "remaining": None,
                        "owner": False, "plain": 0, "recovery": False, "unlock_seconds": self._totp_seconds(),
                        "leave_locked": 0}
            cid = collection_id
            gov = self._totp_gov(payload)
            self._totp_drop_stale(gov)
            lock = gov.locks.get(cid)
            unlocked = lock is not None and self._totp_known_tk(lock["key_id"]) is not None
            plain = sum(1 for record, holder in _live_records(payload)
                        if _shareable(record) and cid in _record_ids(record) and gov.scope(record) in (cid, None)
                        and tl.has_totp(holder.get("totp")) and not tl.is_sealed(holder.get("totp")))
            owner = self.totp_share_owner(cid)
            return {"collection_id": cid, "enabled": lock is not None, "unlocked": unlocked,
                    "remaining": self._totp_remaining(cid) if unlocked else None,
                    "owner": owner, "plain": plain,
                    "recovery": tl.has_recovery(lock), "unlock_seconds": self._totp_seconds(),
                    "leave_locked": 0 if owner else self.totp_release_share([cid], payload, count_only=True)}

    def totp_share_lock_enable(self, collection_id: Any, password: str | SecretText | None) -> dict[str, Any]:
        """Owner: lock the 2FA codes of a shared collection with their own password.  A new lock returns
        ``recovery_code`` (shown once).  When the lock is already on, the remaining plain codes are sealed
        (``password`` unlocks it first when it is locked) and no code is returned."""
        cid = self._totp_share_id(collection_id, owner=True)
        payload = self._require_payload()
        gov = self._totp_gov(payload)
        self._totp_check_single_share(cid, payload, gov)
        current = gov.locks.get(cid)
        left_plain = [0]
        if current is not None:
            if self._totp_known_tk(current["key_id"]) is None:
                if password is None:
                    raise self._totp_locked_error(current["key_id"])
                self.totp_share_lock_unlock(cid, password)
            with self._state_lock:
                tk = self._totp_tk_for(current["key_id"])
                seal = self._totp_sealer(cid, current, tk, left_plain, move=False)
                count = self._totp_rewrite(lambda updated: self._totp_walk(updated, seal, gov), prefs={})
            return {"sealed": count, "left_plain": left_plain[0], **self.totp_share_lock_status(cid)}
        if password is None:
            raise tl.TotpPasswordError()
        self._totp_check_new_password(password)
        tk = tl.new_tk()
        to_wipe: bytearray | None = tk
        key_id = tl.new_key_id()
        code = tl.new_recovery_code()
        try:
            lock = tl.build_lock(password, tk, key_id, recovery=code)
            after = gov.with_lock(cid, lock)
            seal = self._totp_sealer(cid, lock, tk, left_plain)
            with self._state_lock:
                count = self._totp_rewrite(lambda updated: self._totp_walk(updated, seal, after),
                                           prefs=self._totp_share_prefs_with(cid, lock))
                self._totp_set_unlocked(cid, tk, key_id, password)
                to_wipe = None
        finally:
            _zero(to_wipe)
        return {"sealed": count, "left_plain": left_plain[0], "recovery_code": code,
                **self.totp_share_lock_status(cid)}

    def _totp_check_single_share(self, cid: str, payload: dict[str, Any], gov: _Gov) -> None:
        """(H1) A share lock on ``cid`` is refused while a TOTP item in it is also in another shared collection."""
        for record, holder in _live_records(payload):
            if (_shareable(record) and cid in _record_ids(record) and len(gov.shared_of(record)) > 1
                    and tl.has_totp(holder.get("totp"))):
                raise tl.TotpShareMulti()

    def totp_share_lock_disable(self, collection_id: Any, password: str | SecretText) -> dict[str, Any]:
        """Owner: turn a share lock off; every key it governs is stored plain again and the pref dropped."""
        cid = self._totp_share_id(collection_id, owner=True)
        count, left = self._totp_unseal(cid, password)
        return {"opened": count, "left_sealed": left, **self.totp_share_lock_status(cid)}

    def totp_share_lock_change(self, collection_id: Any, old: str | SecretText, new: str | SecretText) -> dict[str, Any]:
        cid = self._totp_share_id(collection_id, owner=True)
        count = self._totp_change(cid, old, new)
        return {"relocked": count, **self.totp_share_lock_status(cid)}

    def totp_share_lock_recover(self, collection_id: Any, code: str | SecretText,
                                new_password: str | SecretText) -> dict[str, Any]:
        cid = self._totp_share_id(collection_id, owner=True)
        count = self._totp_recover(cid, code, new_password)
        return {"relocked": count, **self.totp_share_lock_status(cid)}

    def totp_share_lock_new_recovery_code(self, collection_id: Any) -> dict[str, Any]:
        cid = self._totp_share_id(collection_id, owner=True)
        code, count = self._totp_new_recovery(cid)
        return {"recovery_code": code, "relocked": count, **self.totp_share_lock_status(cid)}

    def totp_share_lock_unlock(self, collection_id: Any, password: str | SecretText) -> dict[str, Any]:
        """Anyone in the share: unlock its 2FA codes on this device (the device's own unlock time)."""
        cid = self._totp_share_id(collection_id, owner=False)
        gov = self._totp_gov()
        lock = gov.locks.get(cid)
        if lock is None:
            raise VaultError(t("totpLock.err.notOn"))
        tk, opened = self._totp_unwrap_checked(password, lock, cid, gov)
        with self._state_lock:
            self._totp_set_unlocked(cid, tk, opened["key_id"], password)
        self._totp_sync_pref(cid)
        self._totp_start_background(cid)
        return self.totp_share_lock_status(cid)

    def totp_share_lock_lock(self, collection_id: Any) -> dict[str, Any]:
        cid = self._totp_share_id(collection_id, owner=False)
        with self._state_lock:
            self._totp_wipe(cid)
        return self.totp_share_lock_status(cid)


_DROP = object()  # totp_release_share: this sealed key is removed


def _same_plain(first: dict[str, Any], second: dict[str, Any]) -> bool:
    """Same secret and code settings (secrets compared normalized)."""
    from .totp import TotpError, normalize_secret

    try:
        a = normalize_secret(str(first.get("secret", ""))).rstrip("=")
        b = normalize_secret(str(second.get("secret", ""))).rstrip("=")
    except TotpError:
        return False
    return (a == b and str(first.get("algorithm", "SHA1")).upper() == str(second.get("algorithm", "SHA1")).upper()
            and first.get("digits", 6) == second.get("digits", 6) and first.get("period", 30) == second.get("period", 30))
