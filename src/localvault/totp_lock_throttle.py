"""The 2FA lock's wrong-try counts, kept across restarts (owner decision D7; the same rule on every platform).

One small file in the app data folder, readable while the vault is locked: ``totp-lock-throttle.json`` holds
``{"v": 1, "records": {<id>: <record>}}``.  A record is ``{"id", "failures", "locked_until"}`` (``locked_until``
in wall-clock seconds).  On Windows each record is sealed with the user's DPAPI key and bound to its id, so another
Windows user can neither read, forge nor move one; where DPAPI is missing (not Windows) it is plain JSON in the
owner-only data folder, and a plain record is refused wherever DPAPI exists.  Every write replaces the file
atomically.

An id never depends on a tried secret: it is a hash of the vault file's path and the count's kind (the stored
lock's random key id).  Nothing derived from a tried password or code is ever written.

``load`` answers ``None`` (no record: fresh state), ``DAMAGED`` (a record, or the whole file, that cannot be read
or fails its integrity check) or ``(failures, locked_until)``.  The caller applies the rule (``vault_totp_lock``).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import threading
from pathlib import Path
from typing import Any

from . import config
from .vault_errors import VaultError

FILE_NAME = "totp-lock-throttle.json"
_VERSION = 1
_MAX_FILE_BYTES = 256 * 1024
_MAX_RECORDS = 512
_MAX_FAILURES = 1_000_000
_ENTROPY_PREFIX = b"localgatekeys|totp-lock-throttle|v1|"
_DESCRIPTION = "LocalGateKeys 2FA lock attempts"

_LOCK = threading.Lock()


class _Damaged:
    __slots__ = ()

    def __repr__(self) -> str:
        return "DAMAGED"


#: ``load`` result for a record that exists but cannot be read or fails its integrity check.
DAMAGED = _Damaged()
# Set once this process found the whole file unreadable: every count it loads afterwards counts as damaged too,
# since which records the file held can no longer be told.
_FILE_DAMAGED = False


def store_path() -> Path:
    return config.data_dir() / FILE_NAME


def record_id(vault_path: Path | str, kind: str) -> str:
    """The id of one count: a hash of the vault's absolute path and the count's kind (never of a tried secret)."""
    location = os.path.normcase(os.path.abspath(str(vault_path)))
    body = (
        b"localgatekeys|totp-lock-throttle-id|v1|"
        + location.encode("utf-8")
        + b"\n"
        + kind.encode("utf-8")
    )
    return hashlib.sha256(body).hexdigest()[:32]


def _dpapi_api() -> Any:
    from . import vault as _vault

    return _vault._dpapi()


def _seal(record: dict[str, Any]) -> dict[str, Any]:
    from .vault_crypto import _canonical_json
    from .vault_rollback import _dpapi_protect

    body = _canonical_json(record)
    if _dpapi_api() is None:
        return {"plain": record}
    sealed = _dpapi_protect(body, _DESCRIPTION, _ENTROPY_PREFIX + str(record["id"]).encode("ascii"))
    if sealed is None:
        raise OSError("DPAPI could not seal the 2FA lock attempt record")
    return {"dpapi": sealed}


def _open(rid: str, stored: Any) -> tuple[int, float] | _Damaged:
    """The record's ``(failures, locked_until)``, or DAMAGED when it cannot be read or fails its checks."""
    from . import vault as _vault

    try:
        if not isinstance(stored, dict) or len(stored) != 1:
            return DAMAGED
        if "dpapi" in stored:
            if not isinstance(stored["dpapi"], str):
                return DAMAGED
            opened = _vault._dpapi_unprotect(stored["dpapi"], _ENTROPY_PREFIX + rid.encode("ascii"))
            if opened is None:
                return DAMAGED  # sealed on a computer with DPAPI, read where there is none
            record = json.loads(opened)
        elif "plain" in stored:
            if _dpapi_api() is not None:
                return DAMAGED  # where DPAPI exists every record is sealed: a plain one was not written here
            record = stored["plain"]
        else:
            return DAMAGED
        if (
            not isinstance(record, dict)
            or set(record) != {"id", "failures", "locked_until"}
            or record["id"] != rid
        ):
            return DAMAGED
        failures, locked_until = record["failures"], record["locked_until"]
        if type(failures) is not int or not 0 <= failures <= _MAX_FAILURES:
            return DAMAGED
        if (
            type(locked_until) not in (int, float)
            or not math.isfinite(locked_until)
            or locked_until < 0
        ):
            return DAMAGED
        return failures, float(locked_until)
    except (ValueError, TypeError, RecursionError, VaultError):
        return DAMAGED


def _read_records() -> dict[str, Any] | None:
    """The stored records ({} when there is no file); None when the file exists but cannot be read."""
    path = store_path()
    try:
        if not path.exists():
            return {}
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        document = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or document.get("v") != _VERSION:
        return None
    records = document.get("records")
    if not isinstance(records, dict) or len(records) > _MAX_RECORDS:
        return None
    if not all(
        isinstance(key, str) and len(key) == 32 and all(c in "0123456789abcdef" for c in key)
        for key in records
    ):
        return None
    return records


def _write_records(records: dict[str, Any]) -> None:
    path = store_path()
    if not records:
        path.unlink(missing_ok=True)
        return
    config.atomic_write_json(path, {"v": _VERSION, "records": records})


def load(rid: str) -> tuple[int, float] | _Damaged | None:
    global _FILE_DAMAGED
    with _LOCK:
        records = _read_records()
        if records is None:
            _FILE_DAMAGED = True
            return DAMAGED
        stored = records.get(rid)
        if stored is None:
            return DAMAGED if _FILE_DAMAGED else None
        return _open(rid, stored)


def save(rid: str, failures: int, locked_until: float) -> None:
    """Write one record (best effort: a failed write leaves the count in memory only)."""
    record = {"id": rid, "failures": int(failures), "locked_until": max(0.0, float(locked_until))}
    with _LOCK:
        try:
            sealed = _seal(record)
            records = (
                _read_records() or {}
            )  # an unreadable file is replaced: its counts were taken as damaged
            records[rid] = sealed
            if len(records) > _MAX_RECORDS:
                records.pop(next(key for key in records if key != rid))
            _write_records(records)
        except OSError:
            pass


def delete(rid: str) -> None:
    """Remove one record (a success on that key)."""
    with _LOCK:
        try:
            records = _read_records()
            if records is None:
                return  # unreadable: left for the next write, which replaces it
            if records.pop(rid, None) is not None:
                _write_records(records)
        except OSError:
            pass


def _reset_for_tests(*, keep_file: bool = False) -> None:
    """Forget the in-process damaged flag; ``keep_file`` False also removes the file (a fresh install)."""
    global _FILE_DAMAGED
    with _LOCK:
        _FILE_DAMAGED = False
        if not keep_file:
            store_path().unlink(missing_ok=True)


__all__ = ["DAMAGED", "FILE_NAME", "delete", "load", "record_id", "save", "store_path"]
