"""Wi-Fi sync limits, errors and message encoding (re-exported by lan_sync)."""
from __future__ import annotations

import base64
import binascii
import json
import math
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from . import attachment_sync
from .engine import is_valid_id
from .group import MAX_BYTES, GroupKey
from .keyring import MAX_KEYRING_BYTES
from .pairing import (
    PairingError,
    check_device_name,
)
from .removal_records import FEATURE as REMOVAL_FEATURE
from .removal_records import MAX_RECORD_BYTES, MAX_RECORDS
from .rotation_note import MAX_NOTE_BYTES
from .transport import (
    MAX_MESSAGE_BYTES,
)
from .vault_bridge import (
    MAX_INSTALL_ID,
    SyncGroupState,
)

if TYPE_CHECKING:
    from . import lan_sync as _lan
else:  # looked up on lan_sync when used, so a monkeypatched lan_sync.<name> reaches this code
    _lan = ModuleLookup("localvault.sync.lan_sync")


#: Raw view bytes per message when sending.
CHUNK_BYTES = 512 * 1024
#: Largest chunk accepted; base64 plus the envelope still seals into one transport frame.
CHUNK_LIMIT = 560 * 1024
MAX_VIEW_BYTES = MAX_BYTES
MAX_CHUNKS = 65536
TRANSFER_TTL_SECONDS = 300
#: Licences a responder keeps between runs (several peers, each at most ``MAX_SYNC_LICENSES``).
MAX_KEPT_LICENSES = 64
#: In-flight chunked transfers a responder keeps per direction (one per peer at most).
MAX_TRANSFERS = 2
#: Pause before the one retry of a chunk request the peer did not answer.
CHUNK_RETRY_DELAY = 0.05
#: Hello counters reserved per vault save.
HELLO_COUNTER_BLOCK = 64
#: How long the inviting device waits for Accept or Decline before it declines on its own.
ACCEPT_TIMEOUT_SECONDS = 60.0
#: How long the new device waits for the inviter's answer (the Accept prompt plus the network).
ENROLL_REPLY_SECONDS = ACCEPT_TIMEOUT_SECONDS + 15.0

_FIELDS = {
    "view": frozenset({"type", "group_id", "epoch", "transfer", "seq", "total", "size", "view"}),
    "next": frozenset({"type", "transfer", "seq"}),
    "ack": frozenset({"type", "transfer", "seq"}),
    "error": frozenset({"type", "reason"}),
    "witness": frozenset({"type", "group_id", "epoch", "view"}),
    "blob-get": frozenset({"type", "blob", "seq"}),
    "blob": frozenset({"type", "blob", "seq", "total", "size", "data"}),
    "features": frozenset({"type", "features"}),
    "heir-hello": frozenset({"type"}),
    "name": frozenset({"type", "device_id", "name"}),
    # Removal v2 (docs/formats/LAN_SYNC_V3.md section 7)
    "removals": frozenset({"type", "records"}),
    "key-update": frozenset({"type", "group_id", "epoch", "key", "keyring", "records", "note"}),
    "key-ok": frozenset({"type", "epoch"}),
}
#: Custom item icon states (contract 2026-11-30 I4): a peer that lists it is recorded in ``icon_peers``.
ICONS_FEATURE = "icons"
#: What this version tells a peer in a ``features`` message (``removal-v2``: LAN_SYNC_V3.md section 7).
FEATURES = ("collections", REMOVAL_FEATURE, ICONS_FEATURE)
MAX_FEATURES = 16
#: Error reasons of the attachment messages (kept apart from ``ERROR_REASONS``, which the vectors pin).
ATTACHMENT_ERROR_REASONS = ("no-blob",)
#: Blob id of the capability probe (never a real blob).
PROBE_BLOB = "0" * 64
#: Largest witness file accepted in a ``witness`` message.
MAX_WITNESS_BYTES = 16 * 1024
#: A peer generation is saved once it is this far above the stored one (see the module docstring).
LAN_GENERATION_SLACK = 32
_MAX_INT = 2**53 - 1
_HEX = frozenset("0123456789abcdef")
#: Every reason a responder can send in an ``error`` message (the iOS app and the test vectors use this list).
ERROR_REASONS = (
    "bad-chunk", "bad-message", "bad-view", "device-mismatch", "epoch-behind", "group-mismatch",
    "key-mismatch", "local-data", "not-joined", "peer-epoch-behind", "rejoin-required", "revoked", "too-large",
    "unknown-peer",
)
# Responder error reasons as the initiator reports them.
_REPLY_ISSUES = {
    "busy": "busy",
    "epoch-behind": "epoch-behind",
    "peer-epoch-behind": "peer-epoch-behind",
    "rejoin-required": "peer-rejoin-required",
    "not-joined": "peer-not-joined",
    # Removal v2 (LAN_SYNC_V3.md section 7): the views are of the same epoch under different keys.
    "key-mismatch": "key-mismatch",
}


USED_OR_EXPIRED_MESSAGE = "This pairing code was used up or expired. Show a new code."
DECLINED_MESSAGE = ("The other device declined, or nobody chose Accept there in time. "
                    "Show a new code and choose Accept when the codes match.")
#: Rule 5 (keep the device id on rejoin): an older host refused this device's earlier id.
PAIR_AGAIN_MESSAGE = ("The other device could not pair this device under its earlier name. "
                      "Show a new code there and scan it again.")


class LanSyncError(ValueError):
    """A LAN pairing step or message was refused; ``reason`` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


# --- small helpers ------------------------------------------------------------------------


def _check_install(install_id: object) -> str:
    if (not isinstance(install_id, str) or not install_id or len(install_id) > MAX_INSTALL_ID
            or "\x00" in install_id):
        raise ValueError("install id must be a non-empty bounded string")
    return install_id


def encode_message(message: Mapping[str, Any]) -> bytes:
    return json.dumps(message, ensure_ascii=True, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode("ascii")


def _error(reason: str) -> dict[str, Any]:
    return {"type": "error", "reason": reason}


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def _is_int(value: object, low: int = 0, high: int = _MAX_INT) -> bool:
    return type(value) is int and low <= value <= high


def parse_message(raw: bytes) -> dict[str, Any]:
    """Parse and shape-check one message; raises ``LanSyncError`` (too-large / bad-message)."""
    if not isinstance(raw, bytes) or len(raw) > MAX_MESSAGE_BYTES:
        raise LanSyncError("too-large")
    try:
        msg = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                         parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise LanSyncError("bad-message") from None
    if (not isinstance(msg, dict) or not isinstance(msg.get("type"), str) or msg["type"] not in _FIELDS
            or set(msg) != _FIELDS[msg["type"]]):
        raise LanSyncError("bad-message")
    kind = msg["type"]
    if kind in ("view", "next", "ack"):
        transfer = msg["transfer"]
        if (not isinstance(transfer, str) or len(transfer) != 32 or not set(transfer) <= _HEX
                or not _is_int(msg["seq"], 0, MAX_CHUNKS - 1)):
            raise LanSyncError("bad-message")
    if kind == "view":
        if not isinstance(msg["group_id"], str) or not _is_int(msg["epoch"], 1):
            raise LanSyncError("bad-message")
        if not _is_int(msg["total"], 1) or not _is_int(msg["size"], 1) or not isinstance(msg["view"], str):
            raise LanSyncError("bad-message")
        if msg["size"] > MAX_VIEW_BYTES or msg["total"] > MAX_CHUNKS:
            raise LanSyncError("too-large")
        if msg["seq"] >= msg["total"] or msg["total"] > msg["size"]:
            raise LanSyncError("bad-message")
        if len(msg["view"]) > 4 * math.ceil(CHUNK_LIMIT / 3):
            raise LanSyncError("too-large")
    if kind == "error" and (not isinstance(msg["reason"], str) or not 1 <= len(msg["reason"]) <= 64):
        raise LanSyncError("bad-message")
    if kind in ("blob-get", "blob"):
        try:
            attachment_sync.parse_message(msg)
        except attachment_sync.AttachmentSyncError as exc:
            raise LanSyncError("too-large" if exc.reason == "too-large" else "bad-message") from None
    if kind == "features":
        feats = msg["features"]
        if (not isinstance(feats, list) or len(feats) > MAX_FEATURES
                or not all(isinstance(f, str) and 1 <= len(f) <= 32 for f in feats)):
            raise LanSyncError("bad-message")
    if kind in ("removals", "key-update"):
        _check_records(msg["records"])
    if kind == "key-update":
        if not is_valid_id(msg["group_id"]) or not _is_int(msg["epoch"], 1) or not isinstance(msg["key"], str):
            raise LanSyncError("bad-message")
        if len(_b64d(msg["key"])) != 32:
            raise LanSyncError("bad-message")
        ring = msg["keyring"]
        if ring is not None:
            if not isinstance(ring, str) or len(ring) > 4 * math.ceil(MAX_KEYRING_BYTES / 3):
                raise LanSyncError("bad-message")
            if not _b64d(ring):
                raise LanSyncError("bad-message")
        note = msg["note"]
        if not isinstance(note, str) or len(note) > 4 * math.ceil(MAX_NOTE_BYTES / 3) or not _b64d(note):
            raise LanSyncError("bad-message")
    if kind == "key-ok" and not _is_int(msg["epoch"], 1):
        raise LanSyncError("bad-message")
    if kind == "name":
        if not isinstance(msg["device_id"], str) or not 1 <= len(msg["device_id"]) <= 64:
            raise LanSyncError("bad-message")
        try:
            check_device_name(msg["name"])
        except PairingError:
            raise LanSyncError("bad-message") from None
    if kind == "witness":
        if not isinstance(msg["group_id"], str) or not _is_int(msg["epoch"], 1) or not isinstance(msg["view"], str):
            raise LanSyncError("bad-message")
        if len(msg["view"]) > 4 * math.ceil(MAX_WITNESS_BYTES / 3):
            raise LanSyncError("too-large")
    return msg


def _check_records(records: object) -> None:
    """0..64 removal records, each strict base64 of 1..4096 bytes (``removal_records`` checks the rest)."""
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise LanSyncError("bad-message")
    for entry in records:
        if not isinstance(entry, str) or len(entry) > 4 * math.ceil(MAX_RECORD_BYTES / 3):
            raise LanSyncError("bad-message")
        if not 1 <= len(_b64d(entry)) <= MAX_RECORD_BYTES:
            raise LanSyncError("bad-message")


def _b64d(value: str) -> bytes:
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise LanSyncError("bad-message") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise LanSyncError("bad-message")
    return raw


def split_view(raw: bytes) -> list[bytes]:
    size = max(1, min(_lan.CHUNK_BYTES, CHUNK_LIMIT))
    return [raw[i:i + size] for i in range(0, len(raw), size)]


def _view_message(gk: GroupKey, transfer: str, seq: int, parts: list[bytes], size: int) -> dict[str, Any]:
    return {"type": "view", "group_id": gk.group_id, "epoch": gk.epoch, "transfer": transfer, "seq": seq,
            "total": len(parts), "size": size, "view": base64.b64encode(parts[seq]).decode("ascii")}


def _group_key(state: SyncGroupState) -> GroupKey:
    return GroupKey(state.group_id, state.epoch, state.key)
