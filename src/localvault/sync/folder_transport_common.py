"""Folder sync names, limits, errors and file helpers (re-exported by folder_transport)."""
from __future__ import annotations

import contextlib
import os
import secrets
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from .engine import is_valid_id
from .group import (
    View,
)
from .keyring import (
    KeyringError,
    WeakSyncPassword,
)
from .runner import SyncIssue
from .vault_bridge import (
    MAX_INSTALL_ID,
    TOMBSTONE_MAX_AGE_DAYS,
)
from .witness import Observation

if TYPE_CHECKING:
    from . import folder_transport as _ft
else:  # looked up on folder_transport when used, so a monkeypatched folder_transport.<name> reaches this code
    _ft = ModuleLookup("localvault.sync.folder_transport")


SYNC_DIR_NAME = "LocalGateKeys Sync"
KEYRING_NAME = "keyring.lgkkeys"
DEVICES_DIR_NAME = "devices"
DEVICE_SUFFIX = ".lgksync"
SIGNATURES_DIR_NAME = "signatures"
SIGNATURE_SUFFIX = ".lgksig"
WITNESS_DIR_NAME = "witness"
#: A witness file holds no records; its header has at most 64 witness entries.
MAX_WITNESS_BYTES = 16 * 1024
#: Highest counter accepted from a device's file without a last-seen counter to compare with.
MAX_FILE_COUNTER = 2**40
#: Largest step above the last accepted counter of a device.
MAX_COUNTER_JUMP = 2**24
STALE_AFTER_SECONDS = TOMBSTONE_MAX_AGE_DAYS * 86400
OWN_REFRESH_DAYS = 30
OWN_REFRESH_SECONDS = OWN_REFRESH_DAYS * 86400
MAX_IGNORED_NAMES = 20
KEYRING_TEMP_MAX_AGE = 3600
#: At most this many ``removed/*.lgkrec`` files are read per run (each up to ``MAX_RECORD_BYTES``).
MAX_RECORD_FILES = 1024
#: How long a folder key file one epoch behind the held one is waited for (cloud lag) before restoring.
CLOUD_LAG_GRACE_SECONDS = 24 * 3600

_RESTORE_KINDS = frozenset({"tampered", "rollback"})
# accept_keyring reasons at trusted epoch + 1 that stop the run without restoring.
_NEXT_EPOCH_STOP_REASONS = frozenset({"tampered", "device-wrap", "key-mismatch"})
_REMOVED_OR_CONFLICT = SyncIssue(
    "removed-or-conflict", "This device may have been removed from sync. Re-join if that isn't expected."
)
_ROTATION_CONFLICT = SyncIssue(
    "rotation-conflict", "another device rotated at the same time; re-join with the newest sync password"
)
_REJOIN_REASONS = frozenset({"missed-rotation", "not-member"})
_TAMPER_REASONS = frozenset({"device-wrap", "key-mismatch"})
_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"} | {f"COM{n}" for n in range(10)} | {f"LPT{n}" for n in range(10)}
)
# Delays before retrying os.replace after a PermissionError (sync clients hold brief locks).
_REPLACE_BACKOFF = (0.05, 0.1, 0.2)


class FolderSyncError(Exception):
    """A folder group operation (create/join/rotate/leave) was refused; ``reason`` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass(frozen=True)
class PeerRead:
    """Accepted peer views plus issues; ``seen``/``digests`` are the counters and
    sha256 of every file accepted (or recognised as stale) in this read."""

    views: tuple[View, ...] = ()
    issues: tuple[SyncIssue, ...] = ()
    seen: dict[str, int] = field(default_factory=dict)
    digests: dict[str, str] = field(default_factory=dict)
    #: device id -> base64 signing key of every accepted view that carried a valid signature.
    signers: dict[str, str] = field(default_factory=dict)
    #: Generations and witnesses published with the accepted views (``witness.observation``).
    observations: tuple[Observation, ...] = ()
    #: device id -> view counter of every accepted view that published a generation (format 2 or witness).
    witnessed: dict[str, int] = field(default_factory=dict)
    #: device id -> view counter of every accepted signed format-1 view without a matching witness file.
    unwitnessed: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class OwnFile:
    """What this device's own file in the folder says (``FolderSync._own_file_status``)."""

    needs_write: bool
    counter: int = 0
    stale: bool = False
    present: bool = False
    #: The file carries a valid signature by this device's own key.
    self_signed: bool = False
    #: View format of the file (1 or 2), 0 when absent or unreadable.
    format: int = 0
    #: A format-1 file has a valid own-signed witness file for the same counter.
    witnessed: bool = False


def counter_verdict(counter: int, last: int | None) -> str | None:
    """``"rollback"`` or ``"implausible-counter"`` for a peer file's *counter*, None to accept it.

    *last* is the last counter accepted from that device (None: none at this epoch).  Mirrored by
    Kotlin and Swift ``FolderSync.counterVerdict`` (shared cases in ``hardening_cases.json``).
    """
    if last is None:
        return "implausible-counter" if counter > MAX_FILE_COUNTER else None
    if counter < last:
        return "rollback"
    return "implausible-counter" if counter - last > MAX_COUNTER_JUMP else None


def is_safe_device_id(device_id: object) -> bool:
    """A format-1 id that is also a safe Windows/macOS file name stem."""
    if not isinstance(device_id, str) or not is_valid_id(device_id):
        return False
    if ":" in device_id or device_id.startswith(".") or device_id.endswith((".", " ")):
        return False
    return device_id.split(".", 1)[0].upper() not in _RESERVED_NAMES


def _check_install(install_id: object) -> str:
    if (not isinstance(install_id, str) or not install_id or len(install_id) > MAX_INSTALL_ID
            or "\x00" in install_id):
        raise FolderSyncError("bad-install-id", "install id must be a non-empty bounded string")
    return install_id


def _atomic_write(path: Path, data: bytes) -> None:
    """Write *data* to *path* through a temp file in the same directory and ``os.replace``."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with open(tmp, "xb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        for delay in (*_ft._REPLACE_BACKOFF, None):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if delay is None:
                    raise
                time.sleep(delay)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _read_bounded(path: Path, limit: int) -> bytes:
    """Read at most ``limit + 1`` bytes so oversized files fail their decoder's bound."""
    with open(path, "rb") as fh:
        return fh.read(limit + 1)


def _member_ids(ring: Mapping[str, Any]) -> set[str]:
    return {m["device_id"] for m in ring["members"]}


def _now(now: int | None) -> int:
    return int(time.time()) if now is None else now


def _ignored_issue(names: list[str]) -> SyncIssue:
    shown = ", ".join(names[:MAX_IGNORED_NAMES])
    more = f", +{len(names) - MAX_IGNORED_NAMES} more" if len(names) > MAX_IGNORED_NAMES else ""
    noun = "file" if len(names) == 1 else "files"
    return SyncIssue("ignored-file", f"{len(names)} {noun}: {shown}{more}")


def _keyring_kind(reason: str) -> str:
    if reason == "group-mismatch":
        return "folder-has-other-group"
    if reason in _RESTORE_KINDS:
        return reason
    if reason in _REJOIN_REASONS:
        return "rejoin-required"
    if reason in _TAMPER_REASONS:
        return "tampered"
    return "keyring-corrupt"


@contextlib.contextmanager
def _helper_errors() -> Iterator[None]:
    """Translate library errors of the group helpers into ``FolderSyncError`` (cause kept)."""
    try:
        yield
    except KeyringError as exc:
        raise FolderSyncError(exc.reason, str(exc)) from exc
    except WeakSyncPassword as exc:
        raise FolderSyncError("weak-password", str(exc)) from exc
    except OSError as exc:
        raise FolderSyncError("folder-error", str(exc)) from exc
