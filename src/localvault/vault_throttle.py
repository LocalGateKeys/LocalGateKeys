"""Unlock attempt throttling (re-exported by localvault.vault)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from . import outside_marks
from .config import read_json
from .vault_constants import (
    _LOG,
    ROLLBACK_ANCHOR_INFO,
    THROTTLE_BASE_SECONDS,
    THROTTLE_BINDING_FIELD,
    THROTTLE_FAIL_CLOSED_FAILURES,
    THROTTLE_FREE_ATTEMPTS,
    THROTTLE_MAX_SECONDS,
    WRAPPED_KEY_VERSIONS,
)
from .vault_crypto import _b64d, _b64e, _canonical_json
from .vault_errors import UnlockThrottled, VaultError
from .vault_rollback import _dpapi_protect

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


# --------------------------------------------------------------------------
# Master-password attempt throttling
# --------------------------------------------------------------------------

_THROTTLE_LOCK = threading.Lock()
_THROTTLE_STATE: dict[str, dict[str, float]] = {}
# Per vault path: the binding this process last derived from a readable, current throttle key.
_THROTTLE_BINDINGS: dict[str, dict[str, str]] = {}


def _unlock_throttle_path(path: Path) -> Path:
    path = Path(path)
    return path.with_name(path.stem + ".unlock-throttle.json")


def _unlock_throttle_key_path(path: Path) -> Path:
    path = Path(path)
    return path.with_name(path.stem + ".unlock-throttle.key")


def _throttle_delay(failures: int) -> float:
    if failures < THROTTLE_FREE_ATTEMPTS:
        return 0.0
    return float(min(THROTTLE_MAX_SECONDS, THROTTLE_BASE_SECONDS * (2 ** (failures - THROTTLE_FREE_ATTEMPTS))))


def _reset_unlock_throttle_state_for_tests() -> None:
    with _THROTTLE_LOCK:
        _THROTTLE_STATE.clear()
        _THROTTLE_BINDINGS.clear()


def _throttle_location(path: Path) -> str:
    """Hash of the vault's absolute path: a copy elsewhere (a restore, a verified backup) is not bound."""
    text = os.path.normcase(str(Path(path).absolute()))
    return hashlib.sha256(b"localgatekeys|unlock-throttle-location|v1|" + text.encode("utf-8")).hexdigest()[:32]


def _throttle_key_id(key: bytes) -> str:
    return hmac.new(key, b"localgatekeys|unlock-throttle-key-id|v1", hashlib.sha256).hexdigest()[:32]


#: DPAPI entropy of the high-water mark kept outside the vault folder (``outside_marks``).
_THROTTLE_MARK_ENTROPY = b"localgatekeys|unlock-throttle-mark|v1"
_THROTTLE_MARK_PURPOSE = "unlock-throttle"
_THROTTLE_ID_MARK_PURPOSE = "unlock-throttle-id"


def _valid_throttle_binding(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == {"key_id", "location"}
            and all(isinstance(value[name], str) and len(value[name]) == 32
                    and all(c in "0123456789abcdef" for c in value[name]) for name in ("key_id", "location")))


class UnlockThrottle:
    """Persisted per-profile wrong-password counter with exponential backoff.

    The counter file is HMAC-protected with a per-profile random key (DPAPI
    sealed on Windows when available).  Timing uses a monotonic clock inside
    the process; after a restart the persisted counter re-arms a full wait so
    restarting the application never shortens the delay.

    Once a key exists the counter file is never removed: a reset writes a
    MAC'd zero record, and a missing counter next to a current (version 2)
    key fails closed, so deleting the counter file does not clear failures.
    Version 1 keys come from releases that deleted the counter on reset;
    they are upgraded at the next reset.

    Every save of a v3 vault records the current key's id and the vault's
    location in the authenticated header (``THROTTLE_BINDING_FIELD``).  At
    that location a missing, replaced or version-1 key then fails closed
    (the maximum delay, never a permanent lock-out), so deleting both files
    no longer clears the failures.  A vault without the field (older
    release, not saved since) keeps the behaviour above until its next save.

    Audit 2026-11-10: all of these files sit in the vault folder, so copying
    the folder before guessing and putting it back reset the count.  Each
    failure therefore also raises a high-water mark kept outside the folder
    (``outside_marks``: HKCU on Windows, DPAPI-sealed when available), and the
    count read at start is the larger of the two.  A missing or unreadable
    mark falls back to the folder counter (never a lock-out, never lower); a
    malformed one fails closed like a forged counter.  A success clears both.
    """

    def __init__(self, path: Path):
        self.path = Path(path)
        self._id = str(self.path.absolute())

    # -- key handling -----------------------------------------------------
    def _key_record(self) -> dict[str, Any] | None:
        key_path = _unlock_throttle_key_path(self.path)
        try:
            raw = json.loads(key_path.read_text(encoding="utf-8")) if key_path.exists() else None
        except (OSError, ValueError, RecursionError):
            raw = None
        return raw if isinstance(raw, dict) else None

    def _key_version(self) -> int:
        record = self._key_record()
        version = record.get("version") if record is not None else None
        return version if type(version) is int else 0

    def _key(self, *, create: bool) -> bytes | None:
        raw = self._key_record()
        if isinstance(raw, dict):
            try:
                if isinstance(raw.get("dpapi"), str):
                    opened = _vault._dpapi_unprotect(raw["dpapi"], ROLLBACK_ANCHOR_INFO)
                    if opened is not None and len(opened) == 32:
                        return opened
                elif isinstance(raw.get("key"), str):
                    key = _b64d(raw["key"])
                    if len(key) == 32:
                        return key
            except (ValueError, VaultError):
                # Expected failure for this optional step: fall back to the default behaviour.
                pass
        if not create:
            return None
        key = os.urandom(32)
        return key if self._write_key_record(key) else None

    def _write_key_record(self, key: bytes) -> bool:
        key_path = _unlock_throttle_key_path(self.path)
        _THROTTLE_BINDINGS.pop(self._id, None)
        record: dict[str, Any] = {"version": 2}
        sealed = _dpapi_protect(key, "LocalGateKeys unlock throttle", ROLLBACK_ANCHOR_INFO)
        if sealed is not None:
            record["dpapi"] = sealed
        else:
            record["key"] = _b64e(key)
        try:
            _vault.atomic_write_json(key_path, record)
        except OSError:
            return False
        return True

    def _mac(self, key: bytes, failures: int, updated_at: int) -> str:
        body = _canonical_json({"failures": int(failures), "updated_at": int(updated_at), "profile": self.path.name})
        return _b64e(hmac.new(key, body, hashlib.sha256).digest())

    # -- persisted counter --------------------------------------------------
    def _header_binding(self) -> dict[str, str] | None:
        """The binding recorded in this vault's header at this location, if any (read before any key)."""
        try:
            if not self.path.is_file() or self.path.stat().st_size > _vault.MAX_VAULT_BYTES:
                return None
            header = json.loads(self.path.read_bytes())
        except (OSError, ValueError, RecursionError):  # deep nesting: _read_vault_header refuses it
            return None
        if not isinstance(header, dict) or header.get("version") not in WRAPPED_KEY_VERSIONS:
            return None
        binding: Any = header.get(THROTTLE_BINDING_FIELD)
        if not _valid_throttle_binding(binding) or binding["location"] != _throttle_location(self.path):
            return None
        return cast(dict[str, str], binding)

    def _binding_broken(self) -> bool:
        binding = self._header_binding()
        if binding is None:
            return False
        key = self._key(create=False)
        return (key is None or self._key_version() < 2
                or not hmac.compare_digest(_throttle_key_id(key), binding["key_id"]))

    def binding(self) -> dict[str, str] | None:
        """The header binding for the next save; creates (or upgrades) the key and its counter when needed."""
        with _THROTTLE_LOCK:
            cached = _THROTTLE_BINDINGS.get(self._id)
            if cached is not None:
                return dict(cached)
            state = self._state()
            key = self._key(create=False)
            fresh = key is None
            if key is None:
                key = self._key(create=True)
                if key is None:
                    return None
            elif self._key_version() < 2 and not self._write_key_record(key):
                return None
            if fresh or not _unlock_throttle_path(self.path).exists():
                self._store_failures(int(state["failures"]), key=key)
                if not _unlock_throttle_path(self.path).exists():
                    return None
            binding = {"key_id": _throttle_key_id(key), "location": _throttle_location(self.path)}
            _THROTTLE_BINDINGS[self._id] = binding
            return dict(binding)

    # -- high-water mark outside the vault folder (audit 2026-11-10) ----------
    def _mark_name(self) -> str:
        return outside_marks.name_for(_THROTTLE_MARK_PURPOSE, self.path)

    def _header_vault_id(self) -> str | None:
        return header_vault_id(self.path)

    def _id_mark_name(self) -> str | None:
        """Design decision 2026-11-12: a second mark keyed by the vault id, so a copy of the folder opened from
        another path still finds the count (the path mark alone starts at zero there)."""
        vault_id = self._header_vault_id()
        if vault_id is None:
            return None
        return outside_marks.name_for_id(_THROTTLE_ID_MARK_PURPOSE, vault_id)

    def _outside_failures(self) -> int | None:
        """The larger count of the path and vault-id marks; None when neither can be read (the folder counter
        then decides)."""
        counts = [self._path_mark_failures()]
        vault_id = self._header_vault_id()
        if vault_id is not None:
            counts.append(self._read_mark(outside_marks.name_for_id(_THROTTLE_ID_MARK_PURPOSE, vault_id),
                                          "vault_id", vault_id))
        known = [count for count in counts if count is not None]
        return max(known) if known else None

    def _path_mark_failures(self) -> int | None:
        return self._read_mark(self._mark_name(), "location", _throttle_location(self.path))

    def _read_mark(self, name: str, bound_field: str, bound_value: str) -> int | None:
        """One mark's count; None when it is missing or cannot be read; malformed fails closed."""
        try:
            raw = outside_marks.read(name)
        except OSError:
            return None
        if raw is None:
            return None
        try:
            record = json.loads(raw)
            if not isinstance(record, dict):
                raise ValueError
            if "dpapi" in record:
                if not isinstance(record["dpapi"], str):
                    raise ValueError
                opened = _vault._dpapi_unprotect(record["dpapi"], _THROTTLE_MARK_ENTROPY)
                if opened is None:
                    return None  # no DPAPI here: cannot read it, which must not lock the owner out
                record = json.loads(opened)
                if not isinstance(record, dict):
                    raise ValueError
            failures = record.get("failures")
            if type(failures) is not int or failures < 0 or record.get(bound_field) != bound_value:
                raise ValueError
            return failures
        except (ValueError, TypeError, RecursionError):
            _LOG.warning("Unlock attempt mark for %s is malformed; failing closed.", self.path.name)
            return THROTTLE_FAIL_CLOSED_FAILURES

    def _raise_outside_mark(self, failures: int, *, undo_one: bool = False) -> None:
        """Best effort; never lowers a mark another process raised meanwhile (*undo_one*: by one at most)."""
        outside = self._outside_failures() or 0
        failures = max(int(failures), outside - 1 if undo_one else outside)
        marks = [(self._mark_name(), {"failures": failures, "location": _throttle_location(self.path)})]
        vault_id = self._header_vault_id()
        if vault_id is not None:
            marks.append((outside_marks.name_for_id(_THROTTLE_ID_MARK_PURPOSE, vault_id),
                          {"failures": failures, "vault_id": vault_id}))
        for name, record in marks:
            body = _canonical_json(record)
            sealed = _dpapi_protect(body, "LocalGateKeys unlock attempts", _THROTTLE_MARK_ENTROPY)
            value = json.dumps({"dpapi": sealed}) if sealed is not None else body.decode("utf-8")
            outside_marks.write(name, value)

    def _delete_outside_marks(self) -> None:
        outside_marks.delete(self._mark_name())
        id_mark = self._id_mark_name()
        if id_mark is not None:
            outside_marks.delete(id_mark)

    def _load_failures(self) -> int:
        folder = self._load_folder_failures()
        outside = self._outside_failures()
        return folder if outside is None else max(folder, outside)

    def _load_folder_failures(self) -> int:
        state_path = _unlock_throttle_path(self.path)
        if self._binding_broken():
            _LOG.warning("Unlock attempt key for %s is missing or replaced; failing closed.", self.path.name)
            return THROTTLE_FAIL_CLOSED_FAILURES
        if not state_path.exists():
            if self._key_version() >= 2:
                # A current key always has a counter beside it: a missing
                # counter was deleted, which must not clear the failures.
                _LOG.warning("Unlock attempt counter for %s is missing; failing closed.", self.path.name)
                return THROTTLE_FAIL_CLOSED_FAILURES
            return 0
        try:
            if state_path.stat().st_size > 4096:
                raise ValueError
            raw = read_json(state_path)
            failures, updated_at, mac = raw.get("failures"), raw.get("updated_at"), raw.get("mac")
            if type(failures) is not int or type(updated_at) is not int or not isinstance(mac, str):
                raise ValueError
            key = self._key(create=False)
            if key is None or not hmac.compare_digest(mac, self._mac(key, failures, updated_at)):
                raise ValueError
            return max(0, failures)
        except (OSError, ValueError, TypeError, AttributeError):
            _LOG.warning("Unlock attempt counter for %s is unreadable or forged; failing closed.", self.path.name)
            return THROTTLE_FAIL_CLOSED_FAILURES

    def _store_failures(self, failures: int, *, key: bytes | None = None) -> None:
        state_path = _unlock_throttle_path(self.path)
        failures = max(0, int(failures))
        try:
            if key is not None:
                pass  # binding(): the key was just created or checked
            elif failures == 0:
                if self._key_record() is None:
                    # No failure was ever persisted: nothing to keep.
                    state_path.unlink(missing_ok=True)
                    return
                # An unreadable key (profile copied to another Windows
                # account) is replaced so the zero record can be authenticated.
                key = self._key(create=False)
                if key is None:
                    key = self._key(create=True)
                elif self._key_version() < 2:
                    # Upgrade a key from a release that deleted the counter on reset.
                    self._write_key_record(key)
                if key is None:
                    return
            else:
                key = self._key(create=True)
                if key is None:
                    return
            updated_at = int(time.time())
            _vault.atomic_write_json(state_path, {"version": 1, "failures": failures, "updated_at": updated_at,
                                           "mac": self._mac(key, failures, updated_at)})
        except OSError:
            # Persistence is best effort; the in-process state still applies.
            pass

    def _state(self) -> dict[str, float]:
        state = _THROTTLE_STATE.get(self._id)
        if state is None:
            failures = self._load_failures()
            state = {"failures": float(failures), "not_before": _vault._monotonic() + _throttle_delay(failures)}
            _THROTTLE_STATE[self._id] = state
        return state

    # -- public surface -----------------------------------------------------
    @property
    def failures(self) -> int:
        with _THROTTLE_LOCK:
            return int(self._state()["failures"])

    def remaining_backoff_seconds(self) -> float:
        with _THROTTLE_LOCK:
            return max(0.0, self._state()["not_before"] - _vault._monotonic())

    def check(self) -> None:
        remaining = self.remaining_backoff_seconds()
        if remaining > 0:
            raise UnlockThrottled(remaining)

    def record_failure(self) -> None:
        with _THROTTLE_LOCK:
            state = self._state()
            failures = int(state["failures"]) + 1
            state["failures"] = float(failures)
            state["not_before"] = _vault._monotonic() + _throttle_delay(failures)
            self._store_failures(failures)
            self._raise_outside_mark(failures)

    def reserve(self) -> None:
        """``check()`` and a failure counted in memory as one step, taken before the password is tried.

        Attempts running at the same time each count, so none of them skips the back-off.  The attempt then
        ends with ``confirm_failure()`` (a wrong password: the count is written), ``reset()`` (a success) or
        ``undo_failure()`` (no answer about the password).  Nothing is written before that, so a probe of a
        copy leaves no files beside it.  Failures another process recorded since this one read the counter
        (the mark outside the folder) are taken in first; they re-arm the full wait, as a restart does."""
        with _THROTTLE_LOCK:
            state = self._state()
            outside = self._outside_failures()
            if outside is not None and outside > int(state["failures"]):
                state["failures"] = float(outside)
                state["not_before"] = max(state["not_before"], _vault._monotonic() + _throttle_delay(outside))
            remaining = state["not_before"] - _vault._monotonic()
            if remaining > 0:
                raise UnlockThrottled(remaining)
            failures = int(state["failures"]) + 1
            state["failures"] = float(failures)
            state["not_before"] = _vault._monotonic() + _throttle_delay(failures)

    def confirm_failure(self) -> None:
        """A reserved attempt was a wrong password: write the count (at least this one failure)."""
        with _THROTTLE_LOCK:
            state = self._state()
            failures = max(1, int(state["failures"]))
            if failures != int(state["failures"]):  # a success elsewhere reset it meanwhile
                state["failures"] = float(failures)
                state["not_before"] = _vault._monotonic() + _throttle_delay(failures)
            self._store_failures(failures)
            self._raise_outside_mark(failures)

    def undo_failure(self) -> None:
        """Take back the one failure this attempt recorded, keeping the earlier ones (a second-vault open:
        that password is not a wrong guess, but it must not clear the guesses made before it)."""
        with _THROTTLE_LOCK:
            state = self._state()
            failures = max(0, int(state["failures"]) - 1)
            state["failures"] = float(failures)
            # The wait follows the count that is left, so an attempt reserved meanwhile keeps its back-off.
            state["not_before"] = min(state["not_before"], _vault._monotonic() + _throttle_delay(failures))
            self._store_failures(failures)
            if failures == 0 and (self._outside_failures() or 0) <= 1:
                self._delete_outside_marks()
            else:
                # Failures another process recorded meanwhile stay: the mark is lowered by one at most.
                self._raise_outside_mark(failures, undo_one=True)

    def reset(self) -> None:
        with _THROTTLE_LOCK:
            _THROTTLE_STATE[self._id] = {"failures": 0.0, "not_before": _vault._monotonic()}
            self._store_failures(0)
            self._delete_outside_marks()


def header_vault_id(path: Path | str) -> str | None:
    """The v3/v4 header's ``vault_id`` (authenticated by the catalog AAD), read without unlocking; None when the
    file is missing, unreadable or older.  Keys the outside marks that must follow a copy to another folder."""
    path = Path(path)
    try:
        if not path.is_file() or path.stat().st_size > _vault.MAX_VAULT_BYTES:
            return None
        header = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(header, dict) or header.get("version") not in WRAPPED_KEY_VERSIONS:
        return None
    vault_id = header.get("vault_id")
    return vault_id if isinstance(vault_id, str) and 0 < len(vault_id) <= 128 else None


def unlock_throttle(path: Path) -> UnlockThrottle:
    return UnlockThrottle(path)


def remaining_backoff_seconds(path: Path) -> float:
    """Seconds until the next master-password attempt for this vault is accepted."""
    return UnlockThrottle(path).remaining_backoff_seconds()
