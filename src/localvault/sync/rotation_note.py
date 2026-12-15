"""Rotation note: the device ids a key rotation to epoch N was made against, signed by the rotating device.

Format and rules: ``docs/formats/REMOVAL_RECORDS_V2.md`` §6.  A device that rotates the group key to epoch N
writes ``LocalGateKeys Sync/removed/epoch-<N>.lgkrot`` BEFORE the key file.  Every device that adopts N keeps
the note and hands the key for N on over Wi-Fi only with it, and never to a device the note names: a removed
or lost device cannot get the new key from a device that has not seen its removal record yet.

Note (canonical JSON, at most ``MAX_NOTE_BYTES``)::

    {"format":2,"group_id","epoch":N,"removed":[sorted unique device ids],"signer","mac","sig"}

The body is the note without ``mac`` and ``sig``.  ``mac`` is standard base64 of HMAC-SHA256 over the
canonical body, keyed with HKDF-SHA256(G(N), salt=group_id UTF-8, info=``NOTE_INFO`` + str(N) ASCII, 32
bytes): only a holder of the key for N can make one.  ``sig`` is standard base64 of the Ed25519 signature
of ``SIGN_LABEL`` + canonical body by ``signer``'s record-signing key (security re-review R4-I1: a key
change is not signed, so the MAC alone does not say who made it).  ``verify_note`` checks the shape and
the MAC; :func:`signed_by` checks the signature against a key the caller trusts for ``signer``.  A note
never lists its own signer.  Older builds ignore the file.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..updates import canonical_json
from .engine import is_valid_id
from .group import GroupKey
from .removal import _is_int, _loads

if TYPE_CHECKING:
    from .pairing import DeviceIdentity

NOTE_FORMAT = 2
NOTE_INFO = b"localgatekeys|sync|rotation-note|v1|"
SIGN_LABEL = b"localgatekeys|sync|rotation-note|v2|"
NOTE_SUFFIX = ".lgkrot"
#: At most this many removed ids per note: every kept record (``removal_records.MAX_RECORDS``, 512) plus
#: every Wi-Fi peer and key-file member a rotation can add (16 each) fit twice over, so the bound never
#: blocks a rotation (security re-review N3).
MAX_NOTE_REMOVED = 1024
#: At most this many bytes per note (1024 ids of 128 characters fit: 1024 * 131 + the other fields, the
#: 128-character signer and the signature included).
MAX_NOTE_BYTES = 136 * 1024
_FIELDS = frozenset({"format", "group_id", "epoch", "removed", "signer", "mac", "sig"})


class NoteError(Exception):
    """A note that is not accepted; ``code`` is one of ``malformed``, ``too-many``, ``wrong-group``,
    ``wrong-epoch``, ``bad-mac``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Note:
    group_id: str
    epoch: int
    removed: tuple[str, ...]
    signer: str
    raw: bytes
    #: ``SIGN_LABEL`` + canonical body and the raw 64-byte signature (checked by :func:`signed_by`).
    message: bytes = field(default=b"", repr=False, compare=False)
    sig: bytes = field(default=b"", repr=False, compare=False)


def note_name(epoch: int) -> str:
    """The file name of the note for *epoch* (in the folder's ``removed/`` directory)."""
    return f"epoch-{epoch}{NOTE_SUFFIX}"


def _mac(gk: GroupKey, body: dict[str, Any]) -> bytes:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=gk.group_id.encode("utf-8"),
               info=NOTE_INFO + str(gk.epoch).encode("ascii")).derive(gk.key)
    return hmac.new(key, canonical_json(body), hashlib.sha256).digest()


def make_note(gk: GroupKey, removed: Iterable[str], signer: DeviceIdentity) -> bytes:
    """The note bytes for the rotation to *gk* made by *signer* against *removed* (sorted, duplicates
    dropped); ``NoteError("too-many")`` over ``MAX_NOTE_REMOVED`` ids, ``"malformed"`` for an invalid id
    or a list naming *signer*."""
    ids = sorted(set(removed))
    if not all(is_valid_id(d) for d in ids) or not is_valid_id(signer.device_id) or signer.device_id in ids:
        raise NoteError("malformed")
    if len(ids) > MAX_NOTE_REMOVED:
        raise NoteError("too-many")
    body: dict[str, Any] = {"format": NOTE_FORMAT, "group_id": gk.group_id, "epoch": gk.epoch, "removed": ids,
                            "signer": signer.device_id}
    sig = signer.signing_key.sign(SIGN_LABEL + canonical_json(body))
    return canonical_json({**body, "mac": base64.b64encode(_mac(gk, body)).decode("ascii"),
                           "sig": base64.b64encode(sig).decode("ascii")})


def _b64_field(value: object, length: int) -> bytes:
    if not isinstance(value, str):
        raise NoteError("malformed")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise NoteError("malformed") from exc
    if len(raw) != length or base64.b64encode(raw).decode("ascii") != value:
        raise NoteError("malformed")
    return raw


def verify_note(raw: bytes, gk: GroupKey) -> Note:
    """The note *raw* if it is a valid note for *gk* (its shape, its group, its epoch, MAC under its key);
    else ``NoteError``.  The signature is NOT checked here (:func:`signed_by`)."""
    if not isinstance(raw, bytes) or len(raw) > MAX_NOTE_BYTES:
        raise NoteError("malformed")
    try:
        doc = _loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise NoteError("malformed") from exc
    if not isinstance(doc, dict) or set(doc) != _FIELDS:
        raise NoteError("malformed")
    removed = doc["removed"]
    if (type(doc["format"]) is not int or doc["format"] != NOTE_FORMAT or not is_valid_id(doc["group_id"])
            or not _is_int(doc["epoch"]) or doc["epoch"] == 0 or not is_valid_id(doc["signer"])
            or not isinstance(removed, list) or len(removed) > MAX_NOTE_REMOVED
            or not all(is_valid_id(d) for d in removed) or removed != sorted(set(removed))
            or doc["signer"] in removed):
        raise NoteError("malformed")
    if canonical_json(doc) != raw:
        raise NoteError("malformed")
    mac = _b64_field(doc["mac"], 32)
    sig = _b64_field(doc["sig"], 64)
    if doc["group_id"] != gk.group_id:
        raise NoteError("wrong-group")
    if doc["epoch"] != gk.epoch:
        raise NoteError("wrong-epoch")
    body = {k: v for k, v in doc.items() if k not in ("mac", "sig")}
    if not hmac.compare_digest(mac, _mac(gk, body)):
        raise NoteError("bad-mac")
    return Note(doc["group_id"], doc["epoch"], tuple(removed), doc["signer"], raw,
                SIGN_LABEL + canonical_json(body), sig)


def signed_by(note: Note, public_key: bytes) -> bool:
    """True when *note* (from :func:`verify_note`) carries a valid signature by *public_key* (raw 32-byte
    Ed25519), the key the caller trusts for ``note.signer``."""
    if not isinstance(public_key, bytes) or len(public_key) != 32 or not note.message:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(note.sig, note.message)
    except (InvalidSignature, ValueError):
        return False
    return True
