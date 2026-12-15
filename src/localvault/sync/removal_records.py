"""Removal records v2: "device X was removed from this group", signed by the device that removed it.

Format and rules: ``docs/formats/REMOVAL_RECORDS_V2.md``.  A record reaches every device of the group,
through the folder (``LocalGateKeys Sync/removed/<device_id>.lgkrec``) and over Wi-Fi (``removals``
message), and a device that accepts one stops syncing with the removed device.  Unlike a removal
notice (``removal.py``, format 1) a record never leads to an erase and has no epoch replay guard:
removed device ids never come back, so a record is permanent and replaying it changes nothing.

Record (canonical JSON, at most 4096 bytes)::

    {"format":2,"kind":"drop"|"lost","group_id","device_id","epoch","signer","issued_at","sig"}

``sig`` is standard base64 of the Ed25519 signature over ``RECORD_LABEL + canonical_json(body)``
(the record without ``sig``).  ``drop``: a plain removal at ``epoch`` (no key change); ``lost``: a
removal that came with the rotation to ``epoch``.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import time
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..updates import canonical_json
from . import rotation_note
from .engine import is_valid_id
from .group import GroupKey
from .keyring import KeyringError, member_signing_keys, parse_keyring
from .removal import _is_int, _loads

if TYPE_CHECKING:
    from .vault_bridge_state import SyncGroupState

RECORD_FORMAT = 2
RECORD_LABEL = b"localgatekeys|sync|removal-record|v2|"
RECORD_SUFFIX = ".lgkrec"
MAX_RECORD_BYTES = 4096
#: At most this many records are kept per group (stored, read from the folder, sent over Wi-Fi).
MAX_RECORDS = 512
#: At most this many kept records per signer (a trusted device cannot fill the group's quota).
MAX_PER_SIGNER = 64
#: At most this many pinned record-signing keys per group (``SyncGroupState.record_signers``).
MAX_RECORD_SIGNERS = 128
#: The ``features`` entry of a build that reads removal records and the key handover over Wi-Fi.
FEATURE = "removal-v2"
KINDS = ("drop", "lost")
_FIELDS = frozenset({"format", "kind", "group_id", "device_id", "epoch", "signer", "issued_at", "sig"})


class RecordError(Exception):
    """A record that is not accepted; ``code`` is one of ``malformed``, ``wrong-group``, ``self-signed``,
    ``unknown-signer``, ``removed-signer``, ``bad-signature``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Record:
    kind: str
    group_id: str
    device_id: str
    epoch: int
    signer: str
    issued_at: int
    raw: bytes


def _body_ok(kind: object, group_id: object, device_id: object, epoch: object, signer: object,
             issued_at: object) -> bool:
    return (kind in KINDS and isinstance(kind, str)
            and all(is_valid_id(v) for v in (group_id, device_id, signer))
            and _is_int(epoch) and epoch != 0 and _is_int(issued_at))


def make_record(signing_key: ed25519.Ed25519PrivateKey, *, kind: str, group_id: str, device_id: str, epoch: int,
                signer: str, now: int | None = None) -> bytes:
    """The record bytes that *signer* removed *device_id* from *group_id* (``kind``, at *epoch*)."""
    issued = int(time.time()) if now is None else now
    if not _body_ok(kind, group_id, device_id, epoch, signer, issued):
        raise RecordError("malformed")
    if signer == device_id:
        raise RecordError("self-signed")
    body = {"format": RECORD_FORMAT, "kind": kind, "group_id": group_id, "device_id": device_id,
            "epoch": epoch, "signer": signer, "issued_at": issued}
    sig = signing_key.sign(RECORD_LABEL + canonical_json(body))
    return canonical_json({**body, "sig": base64.b64encode(sig).decode("ascii")})


def _parse(raw: bytes) -> tuple[Record, bytes, bytes]:
    if not isinstance(raw, bytes) or len(raw) > MAX_RECORD_BYTES:
        raise RecordError("malformed")
    try:
        doc = _loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise RecordError("malformed") from exc
    if not isinstance(doc, dict) or set(doc) != _FIELDS:
        raise RecordError("malformed")
    if (type(doc["format"]) is not int or doc["format"] != RECORD_FORMAT or not isinstance(doc["sig"], str)
            or not _body_ok(doc["kind"], doc["group_id"], doc["device_id"], doc["epoch"], doc["signer"],
                            doc["issued_at"])):
        raise RecordError("malformed")
    if canonical_json(doc) != raw:  # one byte form per record: stored and relayed as received
        raise RecordError("malformed")
    try:
        sig = base64.b64decode(doc["sig"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RecordError("malformed") from exc
    if len(sig) != 64 or base64.b64encode(sig).decode("ascii") != doc["sig"]:
        raise RecordError("malformed")
    body = {k: v for k, v in doc.items() if k != "sig"}
    record = Record(doc["kind"], doc["group_id"], doc["device_id"], doc["epoch"], doc["signer"],
                    doc["issued_at"], raw)
    return record, RECORD_LABEL + canonical_json(body), sig


def parse_record(raw: bytes) -> Record:
    """The record *raw* if its shape is valid (signature NOT checked); else ``RecordError("malformed")``."""
    return _parse(raw)[0]


def verify_record(raw: bytes, *, group_id: str, signers: Mapping[str, bytes]) -> Record:
    """The record *raw* if it is of *group_id* and signed by one of *signers* (device id -> raw 32-byte
    Ed25519 public key), naming another device; else ``RecordError``."""
    record, message, sig = _parse(raw)
    if record.group_id != group_id:
        raise RecordError("wrong-group")
    if record.signer == record.device_id:
        raise RecordError("self-signed")
    key = signers.get(record.signer)
    if not isinstance(key, bytes) or len(key) != 32:
        raise RecordError("unknown-signer")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
    except (InvalidSignature, ValueError) as exc:
        raise RecordError("bad-signature") from exc
    return record


@dataclass(frozen=True)
class Merged:
    """The result of :func:`merge`.

    ``kept``: every kept record (raw bytes; the known ones first, in their order, then the new ones);
    ``new``: the records of *incoming* newly accepted; ``conflicts``: (a, b) pairs of devices that removed
    each other, both kept, where at least one of the two records is new (``removal-conflict``);
    ``refused``: verified incoming records refused because another record names their signer
    (``removed-signer``); ``full``: verified incoming records not kept because their signer or the
    group is over its quota (``removal-records-full``).
    """

    kept: tuple[bytes, ...]
    new: tuple[Record, ...]
    conflicts: tuple[tuple[str, str], ...] = ()
    refused: tuple[Record, ...] = ()
    full: tuple[Record, ...] = ()


def _order(record: Record) -> tuple[str, str, bytes]:
    return record.device_id, record.signer, record.raw


def merge(known: Sequence[bytes], incoming: Sequence[bytes], *, group_id: str,
          signers: Mapping[str, bytes], note_removed: Collection[str] = ()) -> Merged:
    """Merge *incoming* records into the *known* ones; the result does not depend on the order of either.

    *known* holds records this device accepted earlier: each one whose shape is valid and whose group
    is *group_id* is kept as is (no signer lookup, no ``removed-signer`` check; the first per device, at
    most ``MAX_RECORDS``), so an accepted removal is permanent whatever happens to its signer later.

    *incoming*: every record is verified against *signers* first (failures are skipped silently).  A
    verified record naming a device a known record names is a replay or a duplicate (not new).  The rest
    are refused (``removed-signer``) when a known record names their signer and is not their mirror
    image (it names this record's signer and is signed by this record's device), or when another of
    them (whose own signer no known record names, or whose known namer is its mirror) names their
    signer, unless every such record is the mirror image.  A mirror means mutual removal: both records
    are kept and reported as a conflict, so both devices are out on every device whatever the order the
    records arrived in (security re-review N1).  Before all that, a record whose signer is in
    *note_removed* (the ids of the verified rotation note this device holds) is refused: the note is
    authenticated by a key the removed device never got, so a lost device cannot use the mirror rule
    to take its remover out with it (re-review round 3).  Of the records left, one per device is kept,
    taken in (device_id, signer, raw bytes) order, while its signer has fewer than ``MAX_PER_SIGNER``
    kept records and the group fewer than ``MAX_RECORDS``; a record over a quota is reported in
    ``full``.  Nothing depends on ``issued_at`` (chosen by the signer).
    """
    kept: list[Record] = []
    for raw in known:
        if len(kept) >= MAX_RECORDS:
            break
        try:
            record = parse_record(raw)
        except RecordError:
            continue
        if record.group_id == group_id and not any(r.device_id == record.device_id for r in kept):
            kept.append(record)
    known_ids = {r.device_id for r in kept}
    known_by_device = {r.device_id: r for r in kept}
    verified: dict[bytes, Record] = {}
    for raw in incoming:
        try:
            record = verify_record(raw, group_id=group_id, signers=signers)
        except RecordError:
            continue
        if record.device_id not in known_ids:
            verified[record.raw] = record
    refused: list[Record] = []
    live: list[Record] = []
    for record in verified.values():
        namer = known_by_device.get(record.signer)
        if record.signer in note_removed:
            refused.append(record)  # the rotation note removed its signer: no mirror
        elif namer is not None and namer.signer != record.device_id:
            refused.append(record)  # a known record removed its signer
        else:
            live.append(record)  # its signer is not removed, or only by this record's mirror
    candidates: list[Record] = []
    for record in live:
        namers = [r for r in live if r.device_id == record.signer]
        if namers and not all(r.signer == record.device_id for r in namers):
            refused.append(record)
        else:
            candidates.append(record)
    per_signer: dict[str, int] = {}
    for record in kept:
        per_signer[record.signer] = per_signer.get(record.signer, 0) + 1
    new: list[Record] = []
    full: list[Record] = []
    taken: set[str] = set()
    for record in sorted(candidates, key=_order):
        if record.device_id in taken:
            continue  # another signer's record for this device was kept
        if per_signer.get(record.signer, 0) >= MAX_PER_SIGNER or len(kept) >= MAX_RECORDS:
            full.append(record)
            continue
        kept.append(record)
        new.append(record)
        taken.add(record.device_id)
        per_signer[record.signer] = per_signer.get(record.signer, 0) + 1
    by_device = {r.device_id: r for r in kept}
    fresh = {r.raw for r in new}
    conflicts = sorted({tuple(sorted((r.device_id, r.signer))) for r in kept
                        if (other := by_device.get(r.signer)) is not None and other.signer == r.device_id
                        and (r.raw in fresh or other.raw in fresh)})
    return Merged(tuple(r.raw for r in kept), tuple(new), tuple((a, b) for a, b in conflicts),
                  tuple(sorted(refused, key=_order)), tuple(full))


def void_by_note(known: Sequence[bytes], *, group_id: str, note_removed: Collection[str],
                 members: Collection[str]) -> tuple[tuple[bytes, ...], tuple[Record, ...]]:
    """(*known* without the records a rotation overrode, those records), in *known*'s order.

    A known record of this group is voided when its signer is in *note_removed* (the ids of a verified
    rotation note) and the device it names is in *members* (the key file of the note's epoch) and not in
    *note_removed*: the rotation kept that device in, and the note and key file are authenticated by a
    key the removed signer never got (re-review round 3).  Every other record is kept as it is (one that
    does not parse, or of another group, too: :func:`merge` drops it).
    """
    if not note_removed:
        return tuple(known), ()
    kept: list[bytes] = []
    voided: list[Record] = []
    for raw in known:
        try:
            record = parse_record(raw)
        except RecordError:
            kept.append(raw)
            continue
        if (record.group_id == group_id and record.signer in note_removed and record.device_id in members
                and record.device_id not in note_removed):
            voided.append(record)
        else:
            kept.append(raw)
    return tuple(kept), tuple(voided)


def merge_records(known: Sequence[bytes], incoming: Sequence[bytes], *, group_id: str,
                  signers: Mapping[str, bytes]) -> tuple[tuple[bytes, ...], tuple[Record, ...]]:
    """(every kept record, the records of *incoming* newly accepted): :func:`merge` without the reports."""
    result = merge(known, incoming, group_id=group_id, signers=signers)
    return result.kept, result.new


def check_signer_not_removed(record: Record, kept: Sequence[Record]) -> None:
    """``RecordError("removed-signer")`` if a record in *kept* removed *record*'s signer."""
    if any(r.device_id == record.signer for r in kept):
        raise RecordError("removed-signer")


# --- sync group state ------------------------------------------------------------------------------


def _b64_key(value: object) -> bytes | None:
    """The raw 32-byte key of canonical standard base64 *value*, else None."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != value:
        return None
    return raw


def _stored(state: SyncGroupState) -> tuple[bytes, ...]:
    """The record bytes of ``state.removals`` (each entry is canonical base64, checked by the state)."""
    return tuple(base64.b64decode(r.encode("ascii"), validate=True) for r in state.removals)


def _kept_device_ids(state: SyncGroupState) -> set[str]:
    out: set[str] = set()
    for raw in _stored(state):
        try:
            record = parse_record(raw)
        except RecordError:
            continue
        if record.group_id == state.group_id:
            out.add(record.device_id)
    return out


def removed_device_ids(state: SyncGroupState) -> set[str]:
    """The device ids named by the records *state* keeps (removed devices: never synced with again)."""
    return _kept_device_ids(state)


def plainly_removed(state: SyncGroupState, device_id: str) -> bool:
    """*device_id* is named by kept records of kind ``drop`` only (a plain removal, never ``lost``), all of
    the current key's epoch or later, and no Wi-Fi device of this group was removed as lost this epoch.

    Such a peer's Wi-Fi hello is still accepted, only so that it can fetch the records and learn that it
    was removed (``docs/formats/LAN_SYNC_V3.md`` section 7); a ``lost`` record refuses it at the hello.
    Also refused (security re-review 2026-11-27): while ``lan_removed`` is set (a lost removal without a
    cloud folder also writes ``drop``, LIVE-M1; the flag does not say which device, so every removed one is
    refused until the next key change), and a record older than the key (a password change since cut the
    device off, LIVE-M2; every record is made with the epoch it was written in).
    """
    if device_id == state.device_id or state.lan_removed:
        return False
    found = False
    for raw in _stored(state):
        try:
            record = parse_record(raw)
        except RecordError:
            continue
        if record.group_id == state.group_id and record.device_id == device_id:
            if record.kind != "drop" or record.epoch < state.epoch:
                return False
            found = True
    return found


def _ring_keys(state: SyncGroupState) -> dict[str, str]:
    """Device id -> base64 signing key of each member of *state*'s stored keyring of this group."""
    if state.keyring is None:
        return {}
    try:
        ring = parse_keyring(state.keyring)
    except KeyringError:
        return {}
    if ring.get("group_id") != state.group_id:
        return {}
    return {d: k for d, k in member_signing_keys(ring).items() if is_valid_id(d) and _b64_key(k) is not None}


def changed_signers(state: SyncGroupState, keys: Mapping[str, str]) -> set[str]:
    """The ids of *keys* (device id -> base64 signing key, from a keyring) whose key differs from the one
    pinned in ``state.record_signers``."""
    return {d for d, k in keys.items() if d != state.device_id and state.record_signers.get(d) not in (None, k)}


def held_signers(state: SyncGroupState, keys: Mapping[str, str]) -> set[str]:
    """The ids of *keys* whose views stay held: the key differs from its pin, or no pin could be stored
    for it (the map is full at ``MAX_RECORD_SIGNERS``), so a key change could not be noticed."""
    pinned = pin_signers(state, keys)
    return changed_signers(pinned, keys) | {d for d in keys if d != state.device_id
                                            and d not in pinned.record_signers}


def pin_signers(state: SyncGroupState, keys: Mapping[str, str] | None = None) -> SyncGroupState:
    """*state* with a pin in ``record_signers`` for each member of *keys* (default: the stored keyring)
    that has none yet: the first signing key seen per member.  A pin is never replaced here (only
    :func:`repin_signers`, when the user confirms the member).  When the map would exceed
    ``MAX_RECORD_SIGNERS``, pins of ids that are neither a member of the stored keyring or *keys* nor a
    Wi-Fi peer are dropped first; a pin that still does not fit is not added (that member stays an
    untrusted signer).
    """
    keys = _ring_keys(state) if keys is None else keys
    missing = {d: k for d, k in keys.items() if d != state.device_id and d not in state.record_signers
               and is_valid_id(d) and _b64_key(k) is not None}
    if not missing:
        return state
    pins = dict(state.record_signers)
    if len(pins) + len(missing) > MAX_RECORD_SIGNERS:
        live = set(_ring_keys(state)) | set(keys) | {p.get("device_id") for p in state.lan_peers}
        pins = {d: k for d, k in pins.items() if d in live}
    for dev, key in sorted(missing.items()):
        if len(pins) >= MAX_RECORD_SIGNERS:
            break
        pins[dev] = key
    return dataclasses.replace(state, record_signers=pins)


def repin_signers(state: SyncGroupState, device_ids: Iterable[str]) -> SyncGroupState:
    """*state* with the pins of *device_ids* set to their key in the stored keyring (the user confirmed
    them with **These are my devices**)."""
    keys = _ring_keys(state)
    pins = dict(state.record_signers)
    for dev in device_ids:
        if dev in keys and dev != state.device_id:
            pins[dev] = keys[dev]
    if pins == state.record_signers or len(pins) > MAX_RECORD_SIGNERS:
        return state
    return dataclasses.replace(state, record_signers=pins)


def _signer_keys(state: SyncGroupState, *, with_removed: bool) -> dict[str, bytes]:
    own_id = state.device_id
    candidates: dict[str, set[bytes]] = {}
    revoked: set[str] = set()
    removed = _kept_device_ids(state)
    if state.members_epoch is not None:
        unconfirmed = set(state.unacked_members)
        for dev, key in _ring_keys(state).items():
            raw = _b64_key(key)
            if raw is not None and dev not in unconfirmed and state.record_signers.get(dev) == key:
                candidates.setdefault(dev, set()).add(raw)
    if with_removed:  # the pinned key of a removed device: only to see its records, never to accept them
        for dev in removed:
            raw = _b64_key(state.record_signers.get(dev))
            if raw is not None:
                candidates.setdefault(dev, set()).add(raw)
    for peer in state.lan_peers:
        peer_id = peer.get("device_id")
        if not isinstance(peer_id, str) or not is_valid_id(peer_id):
            continue
        if peer.get("revoked") is True and not (with_removed and peer_id in removed):
            revoked.add(peer_id)
            continue
        raw = _b64_key(peer.get("signing_public"))
        if raw is not None:
            candidates.setdefault(peer_id, set()).add(raw)
    out = {dev: next(iter(keys)) for dev, keys in candidates.items()
           if len(keys) == 1 and dev != own_id and dev not in revoked and (with_removed or dev not in removed)}
    out[own_id] = state.identity().signing_public_key
    return dict(sorted(out.items()))


def held_note(state: SyncGroupState) -> rotation_note.Note | None:
    """The rotation note *state* holds for its own group, epoch and key, verified; else None (the Wi-Fi
    handover gate: any note of this epoch, bound or not)."""
    if state.rotation_note is None:
        return None
    try:
        return rotation_note.verify_note(state.rotation_note, GroupKey(state.group_id, state.epoch, state.key))
    except rotation_note.NoteError:
        return None


def bound_note(state: SyncGroupState) -> rotation_note.Note | None:
    """The held note when it came together with this epoch's key (``note_bound``) and does not list this
    device, else None: the only note that refuses records (security re-review R3-C1)."""
    note = held_note(state) if state.note_bound else None
    if note is None or state.device_id in note.removed:
        return None
    return note


def ring_members(state: SyncGroupState, epoch: int) -> frozenset[str]:
    """The member ids of *state*'s stored key file when it is of this group and of *epoch*, else none."""
    if state.keyring is None:
        return frozenset()
    try:
        ring = parse_keyring(state.keyring)
    except KeyringError:
        return frozenset()
    if ring.get("group_id") != state.group_id or ring.get("epoch") != epoch:
        return frozenset()
    return frozenset(member_signing_keys(ring))


def note_authority(state: SyncGroupState, note: rotation_note.Note, incoming: Sequence[bytes] = (),
                   members: Collection[str] | None = None) -> bool:
    """True when *note* (verified under its epoch's key by the caller) may refuse and void records on
    *state*'s device, decided when the device takes the note's key (security re-review R4-I1).

    A key change is not signed, so any holder of the previous key (a device removed without a new sync
    password included) can make one and write its note.  The note counts only when its ``signer`` is a
    trusted record signer here (:func:`trusted_signers`: this device itself, a pinned and confirmed
    member of the accepted key file, an unrevoked Wi-Fi peer; never a removed device) whose key signed it,
    when it lists neither this device nor its signer, and when no record of *incoming* verified against
    the trusted signers names its signer (records arriving in the same run or message: which came first
    is unknown, so the note gets no say, the round 2 rule applies).  With *members* (the key file of the
    note's epoch) a note that lists one of them has none either: a genuine rotation never lists a device
    its key file keeps (security re-review R6-M1, rule 2).
    """
    if state.device_id in note.removed or note.signer in note.removed:
        return False
    if members is not None and not set(note.removed).isdisjoint(members):
        return False
    key = trusted_signers(state).get(note.signer)
    if key is None or not rotation_note.signed_by(note, key):
        return False
    signers = trusted_signers(state)
    for raw in incoming:
        try:
            record = verify_record(raw, group_id=state.group_id, signers=signers)
        except RecordError:
            continue
        if record.device_id == note.signer:
            return False
    return True


def names_signer(incoming: Sequence[bytes], *, group_id: str, signers: Mapping[str, bytes],
                 note_signer: str) -> bool:
    """True when a record of *incoming* that verifies against *signers* names *note_signer*: a bound note
    signed by that device loses its authority for good (security re-review R5-M1)."""
    for raw in incoming:
        try:
            record = verify_record(raw, group_id=group_id, signers=signers)
        except RecordError:
            continue
        if record.device_id == note_signer:
            return True
    return False


def trusted_signers(state: SyncGroupState) -> dict[str, bytes]:
    """Device id -> raw Ed25519 key of every device whose removal records *state*'s device accepts.

    This device's own identity key; the members of the stored (accepted) keyring of this group whose
    signing key equals the one pinned for them in ``record_signers`` (the first key seen: anyone with the
    group key can rewrite a member's key at the same epoch), except the ones the user has not confirmed
    (``unacked_members``: anyone with the sync password can add one, with a key of their choosing), and
    none while the state has not recorded its members (``members_epoch`` None: a state from before
    member tracking, whose members nobody confirmed); and the unrevoked ``lan_peers`` with a
    ``signing_public`` (the key pinned at Wi-Fi pairing).  An id with a kept record (a removed device), a
    revoked ``lan_peers`` entry, or two different keys from these sources is left out; no source can
    replace this device's own key.
    """
    return _signer_keys(state, with_removed=False)


@dataclass(frozen=True)
class Applied:
    """The result of :func:`apply`: the new state, the records newly accepted, and the reports as
    (kind, detail) pairs: ``removal-conflict`` "<a>: <b>" (two devices removed each other, both are out),
    ``removal-records-full`` "<signer>: <device>" (a record not kept: over quota), ``removal-refused``
    "<signer>" (a record naming this device refused because its signer was removed),
    ``removal-refused-member`` "<signer>" (once per signer: a refused record naming another current
    member), ``removal-refused-note`` "<signer>" (once per signer, instead of the two before: its records
    naming this device or a current member were refused only because the bound note lists it),
    ``removal-voided`` "<signer>: <device>" (a known record a rotation note overrode: that device is back),
    ``removal-note-dropped`` "<note signer>" (once: the bound note lost its authority).  ``voided``: those
    records (:func:`void_by_note`).  ``bound``: the caller's *note* had authority (:func:`note_authority`)
    and was used; the caller keeps it as ``note_bound``."""

    state: SyncGroupState
    new: tuple[Record, ...]
    issues: tuple[tuple[str, str], ...] = ()
    voided: tuple[Record, ...] = ()
    bound: bool = False
    #: the held bound note lost its authority in this call (``note_bound`` is false in ``state``: save it)
    dropped: bool = False


def apply(state: SyncGroupState, incoming: Sequence[bytes], *, self_id: str,
          note: rotation_note.Note | None = None, members: Collection[str] | None = None) -> Applied:
    """*state* with *incoming* merged into ``removals`` (:func:`merge`), with the reports.

    Only *state*'s own ``removals`` are passed to :func:`merge` as known; every record in *incoming*
    (read from the folder or received over Wi-Fi) is verified against ``trusted_signers(state)`` (plus
    the pinned keys of removed devices, so that their records are seen and refused as
    ``removed-signer``, never accepted).  For each newly accepted record naming another device, its
    ``lan_peers`` entry is marked ``revoked`` (``lan_removed`` is NOT set: a plain removal is no reason
    to change the sync password) and it is dropped from ``members``, ``unacked_members``,
    ``rekey_peers``, ``collection_peers``, ``icon_peers``, ``heir_peers``, ``attachment_peers`` and ``witness_peers``
    (dead ids there would count toward their caps).  A record naming *self_id* is kept and returned
    (the caller reports ``removed-by-device``); nothing about this device changes.

    Rotation note (re-review rounds 3 to 5): records signed by an id the note lists are refused
    (:func:`merge` ``note_removed``).  The note is *note* when the caller takes a new epoch's key together
    with it (its own rotation, the folder run that adopts a newer key file, a Wi-Fi ``key-update``) and it
    has authority here (:func:`note_authority` with *incoming*: a trusted signer that no record removes
    signed it), else the held note only when it was bound that way (:func:`bound_note`); a note listing
    this device is ignored.  Voiding happens only in that adopting call, with *members* (the member ids of the new
    epoch's key file): the known records the note overrides (:func:`void_by_note`; the records this device
    had accepted before it took the key, so a removed device cannot place one later) are dropped and
    reported ``removal-voided``; each device they named is no longer removed (its ``lan_peers`` entry is
    un-revoked unless another kept record still names it).  Without *members* (a Wi-Fi-only group) nothing
    is voided.

    A held bound note loses its authority for good (``note_bound`` false in the returned state, reported
    ``removal-note-dropped`` once) as soon as a record of *incoming* that verifies against the trusted
    signers names the note's signer, even one signed by a device the note lists (security re-review
    R5-M1: the signer may have suppressed that record before minting the key change).  This merge already
    runs without the note, so the records it refused are accepted when they arrive again.
    """
    if note is not None and (self_id in note.removed or not note_authority(state, note, incoming, members)):
        note, members = None, None  # a genuine note never lists a device that holds its key
    bound = note is not None
    dropped: str | None = None
    if note is None:
        note, members = bound_note(state), None
        # A device the note lists counts only as a member of the note epoch's key file (R6-M1, rule 1): a
        # lost Wi-Fi-only device, still a trusted Wi-Fi peer while its record is suppressed, does not.
        kept_in = ring_members(state, note.epoch) if note is not None else frozenset()
        enders = {d: k for d, k in trusted_signers(state).items()
                  if note is not None and (d not in note.removed or d in kept_in)}
        if note is not None and names_signer(incoming, group_id=state.group_id, signers=enders,
                                             note_signer=note.signer):
            dropped, note = note.signer, None  # re-review R5-M1: for good, saved by the caller
            state = dataclasses.replace(state, note_bound=False)
    note_removed = frozenset(note.removed) if note is not None else frozenset()
    known, voided = void_by_note(_stored(state), group_id=state.group_id, note_removed=note_removed,
                                 members=members or ())
    merged = merge(known, tuple(incoming), group_id=state.group_id,
                   signers=_signer_keys(state, with_removed=True), note_removed=note_removed)
    issues: list[tuple[str, str]] = [("removal-conflict", f"{a}: {b}") for a, b in merged.conflicts]
    issues += [("removal-records-full", f"{r.signer}: {r.device_id}") for r in merged.full]
    current = (set(state.members) | {p["device_id"] for p in state.lan_peers
                                     if p.get("revoked") is not True and isinstance(p.get("device_id"), str)})
    current -= {self_id} | removed_device_ids(state)
    out: set[str] = set()
    for raw in merged.kept:
        try:
            out.add(parse_record(raw).device_id)
        except RecordError:
            continue
    # Re-review R5-M2: a signer refused only because the bound note lists it was left out by a key change,
    # it is no removed device.
    listed = sorted({r.signer for r in merged.refused if r.signer in note_removed and r.signer not in out
                     and (r.device_id == self_id or r.device_id in current)})
    issues += [("removal-refused", r.signer) for r in merged.refused
               if r.device_id == self_id and r.signer not in listed]
    others = sorted({r.signer for r in merged.refused if r.device_id in current and r.signer not in listed})
    issues += [("removal-refused-member", signer) for signer in others]  # re-review R4-M2
    issues += [("removal-refused-note", signer) for signer in listed]
    issues += [("removal-voided", f"{r.signer}: {r.device_id}") for r in voided]
    if dropped is not None:
        issues.append(("removal-note-dropped", dropped))
    if not merged.new and not voided:
        return Applied(state, (), tuple(issues), bound=bound, dropped=dropped is not None)
    gone = {r.device_id for r in merged.new if r.device_id != self_id}
    back = {r.device_id for r in voided} - out
    peers: list[dict[str, Any]] = []
    for peer in state.lan_peers:
        entry = dict(peer)
        if entry.get("device_id") in gone:
            entry["revoked"] = True
        elif entry.get("device_id") in back:
            entry.pop("revoked", None)
        peers.append(entry)

    def keep(ids: Sequence[str]) -> tuple[str, ...]:
        return tuple(d for d in ids if d not in gone)

    updated = dataclasses.replace(
        state,
        removals=tuple(base64.b64encode(raw).decode("ascii") for raw in merged.kept),
        lan_peers=tuple(peers),
        members=keep(state.members),
        unacked_members=keep(state.unacked_members),
        rekey_peers=keep(state.rekey_peers),
        collection_peers=keep(state.collection_peers),
        icon_peers=keep(state.icon_peers),
        heir_peers=keep(state.heir_peers),
        attachment_peers=keep(state.attachment_peers),
        witness_peers=keep(state.witness_peers),
    )
    return Applied(updated, merged.new, tuple(issues), voided, bound, dropped is not None)


def apply_records(state: SyncGroupState, incoming: Sequence[bytes], *,
                  self_id: str) -> tuple[SyncGroupState, tuple[Record, ...]]:
    """(*state* with *incoming* merged into ``removals``, the records newly accepted): :func:`apply`
    without the reports."""
    result = apply(state, incoming, self_id=self_id)
    return result.state, result.new
