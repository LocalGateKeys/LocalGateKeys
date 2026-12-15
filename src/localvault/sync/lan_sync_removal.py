"""Removal v2 over Wi-Fi: removal records and the key handover (re-exported by lan_sync).

``docs/formats/LAN_SYNC_V3.md`` section 7 and ``docs/formats/REMOVAL_RECORDS_V2.md``.  Only with a peer in
``SyncGroupState.rekey_peers`` (its ``features`` named ``removal-v2``):

* ``removals``: BEFORE the view (after ``features`` when they are due) the initiator sends its kept
  records; the responder merges them (``removal_records.apply``, every record verified against
  ``trusted_signers``) and answers with its own kept records, which the initiator merges.  So a device on
  another key still learns the records; the view then fails with ``key-mismatch``.
* ``key-update`` / ``key-ok``: a device one epoch ahead of the peer hands it the group key.  As responder it
  answers a ``view`` of epoch ``state.epoch - 1`` with ``key-update`` instead of ``epoch-behind``; as
  initiator, when its ``view`` gets ``peer-epoch-behind`` and the last view it received from that peer
  (``seen_epoch`` on the peer's ``lan_peers`` entry) was of ``state.epoch - 1``, it sends ``key-update``
  and the peer answers ``key-ok``.

Sender rule (:func:`key_update_message`): also a held rotation note (``rotation_note``) that verifies for
this group, epoch and key, and does not name the peer; no note (a rotation by an older build): no handover.
Receiver rule (:func:`accept_key_update`): same group, exactly ``state.epoch + 1``, the sender an
unrevoked paired peer without a kept record; the message's records are merged first and none of them may
name the sender; the message's note verifies under the sent key and epoch and names neither this device
nor the sender (then it is stored, so this device can hand the key on); a device that holds a key file
needs one that ``keyring.accept_keyring`` accepts from the held key, giving exactly the sent key.
Accepted risk (owner's decision): no signature on the key or the handover, so a device that still holds
the old key can race a real key change.

A kept record naming this device stops Wi-Fi sync (``removed-by-device``; never an erase), and every id a
kept record names is refused as a peer, never gets a key and cannot enroll again.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import hmac
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from . import removal_records, rotation_note
from .group import GroupKey
from .keyring import MAX_KEYRING_BYTES, KeyringError, accept_keyring, parse_keyring
from .lan_sync_peers import _with_peer, peer_entry
from .lan_sync_protocol import LanSyncError, _b64d, _group_key
from .runner import RunReport, SyncIssue
from .state import SyncState, SyncStateError
from .transport import PeerNotAnswering, TransportError
from .vault_bridge import (
    MAX_LAN_PEERS,
    MAX_MEMBERS_SEEN,
    SyncGroupState,
    _check_lease,
    epoch_reset_fields,
)

if TYPE_CHECKING:
    from . import lan_sync as _lan
else:  # looked up on lan_sync when used, so a monkeypatched lan_sync.<name> reaches this code
    _lan = ModuleLookup("localvault.sync.lan_sync")

#: The ``features`` entry of a build that reads removal records and the key handover.
FEATURE = removal_records.FEATURE
#: ``lan_peers`` entry field: the epoch of the last view this device received from that peer.
SEEN_EPOCH = "seen_epoch"

_asked_lock = threading.Lock()
#: (group id, own id, peer id) asked for its features in this process although it was already in
#: ``collection_peers`` (a peer of an older build is asked once per run of the app, not on every exchange).
_asked: set[tuple[str, str, str]] = set()
_MAX_ASKED = 4 * MAX_LAN_PEERS


def _records(state: SyncGroupState) -> list[removal_records.Record]:
    out = []
    for value in state.removals:
        try:
            record = removal_records.parse_record(base64.b64decode(value.encode("ascii"), validate=True))
        except (removal_records.RecordError, binascii.Error, ValueError):
            continue
        if record.group_id == state.group_id:
            out.append(record)
    return out


def removed_by(state: SyncGroupState) -> str | None:
    """The signer of the kept record naming this device (it was removed: no Wi-Fi sync), else None."""
    for record in _records(state):
        if record.device_id == state.device_id:
            return record.signer
    return None


def is_gone(state: SyncGroupState, peer_id: str) -> bool:
    """*peer_id* is named by a kept record: refused as a peer, never given a key."""
    return peer_id in removal_records.removed_device_ids(state)


def _usable_peer(state: SyncGroupState, peer_id: str) -> bool:
    entry = peer_entry(state, peer_id)
    return (entry is not None and entry.get("revoked") is not True and peer_id != state.device_id
            and not is_gone(state, peer_id))


def peer_epoch(state: SyncGroupState, peer_id: str) -> int | None:
    """The epoch of the last view this device received from *peer_id* (``seen_epoch``), else None."""
    entry = peer_entry(state, peer_id)
    value = entry.get(SEEN_EPOCH) if entry is not None else None
    return value if type(value) is int and value >= 1 else None


def note_peer_epoch(session: Any, lease: Any, peer_id: str, epoch: int) -> bool:
    """Store *epoch* as ``seen_epoch`` of *peer_id*'s entry (only when it changed); whether it saved."""
    state = _lan.load_sync_state(session)
    entry = None if state is None else peer_entry(state, peer_id)
    if state is None or entry is None or entry.get("revoked") is True or entry.get(SEEN_EPOCH) == epoch:
        return False
    entry[SEEN_EPOCH] = epoch
    _check_lease(session, lease)
    _lan.save_sync_state(session, _with_peer(state, entry))
    return True


def set_rekey_peer(session: Any, lease: Any, peer_id: str, capable: bool) -> bool:
    """Add *peer_id* to (or remove it from) ``rekey_peers``; whether the state changed.

    Only a listed, unrevoked peer without a kept record is added."""
    state = _lan.load_sync_state(session)
    if state is None:
        return False
    peers = set(state.rekey_peers)
    if capable and not _usable_peer(state, peer_id):
        return False
    peers = peers | {peer_id} if capable else peers - {peer_id}
    if peers == set(state.rekey_peers) or (capable and len(peers) > MAX_LAN_PEERS):
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, rekey_peers=tuple(sorted(peers))))
    return True


def features_due(state: SyncGroupState, peer_id: str) -> bool:
    """Whether the initiator asks *peer_id* for its features on this exchange.

    Always while it is not in ``collection_peers``; never once it is in ``rekey_peers`` and ``icon_peers``;
    otherwise once per run of the app (a peer paired before an update learns the newer features)."""
    if peer_id not in state.collection_peers:
        return True
    if peer_id in state.rekey_peers and peer_id in state.icon_peers:
        return False
    with _asked_lock:
        return (state.group_id, state.device_id, peer_id) not in _asked


def note_features_asked(state: SyncGroupState, peer_id: str) -> None:
    with _asked_lock:
        if len(_asked) >= _MAX_ASKED:
            _asked.clear()
        _asked.add((state.group_id, state.device_id, peer_id))


def _revoke_on(transport: Any, ids: Sequence[str], state: SyncGroupState | None = None) -> None:
    """Revoke *ids* on a running *transport*; a peer *state* names by ``drop`` records only stays trusted, so
    its hello still gets the records (``removal_records.plainly_removed``)."""
    tstate = getattr(transport, "state", None)
    if isinstance(tstate, SyncState):
        for dev in ids:
            if state is None or not removal_records.plainly_removed(state, dev):
                tstate.revoke_peer(dev)


@dataclasses.dataclass(frozen=True)
class Incoming:
    """The result of :func:`apply_incoming`: the saved state (None: not joined), the records newly
    accepted, and the merge reports (``removal-conflict``, ``removal-records-full``, ``removal-refused``)."""

    state: SyncGroupState | None
    new: tuple[removal_records.Record, ...] = ()
    issues: tuple[SyncIssue, ...] = ()


def apply_incoming(session: Any, lease: Any, records: Sequence[str], *, transport: Any = None) -> Incoming:
    """Merge the base64 *records* a peer sent (always verified: ``removal_records.apply``) and save.

    Newly removed peers are also revoked on a running *transport*."""
    state = _lan.load_sync_state(session)
    if state is None:
        return Incoming(None)
    raws = []
    for value in records:
        try:
            raws.append(_b64d(value))
        except LanSyncError:
            continue
    result = removal_records.apply(state, raws, self_id=state.device_id)
    if result.new or result.dropped:  # dropped: the held note lost its authority for good (R5-M1)
        _check_lease(session, lease)
        _lan.save_sync_state(session, result.state)
        _revoke_on(transport, [r.device_id for r in result.new if r.device_id != state.device_id], result.state)
    return Incoming(result.state, result.new, tuple(SyncIssue(kind, detail) for kind, detail in result.issues))


def removals_message(state: SyncGroupState) -> dict[str, Any]:
    return {"type": "removals", "records": list(state.removals)}


def _stop_issue(state: SyncGroupState | None, peer_id: str) -> SyncIssue | None:
    """Why the exchange with *peer_id* stops after records were merged, else None."""
    if state is None:
        return SyncIssue("not-joined")
    remover = removed_by(state)
    if remover is not None:
        return SyncIssue("removed-by-device", remover)
    if not _usable_peer(state, peer_id):
        return SyncIssue("peer-revoked", peer_id)
    return None


#: The reply of a peer whose own exchange with this device is in flight (``lan_sync_responder.BUSY_REASON``).
_BUSY = {"type": "error", "reason": "busy"}


def exchange_removals(call: Callable[..., dict[str, Any]], session: Any, lease: Any, peer_id: str, *,
                      transport: Any = None, first: bool = False) -> RunReport | tuple[SyncIssue, ...]:
    """Initiator, before the view: send this device's kept records to a peer in ``rekey_peers``, merge its
    answer.

    The report that ends the exchange (this device or the peer is now removed; ``busy`` on the *first*
    request of the exchange), else the merge reports to carry.  As the *first* request it is sent once
    (``retry=False``) and a ``PeerNotAnswering`` propagates (the caller reports it as for the view);
    otherwise a lost connection or another answer says nothing (the next exchange tries again)."""
    state = _lan.load_sync_state(session)
    if state is None or peer_id not in state.rekey_peers:
        return ()
    try:
        reply = call(removals_message(state), retry=not first)
    except PeerNotAnswering:
        if first:
            raise
        return ()
    except (LanSyncError, TransportError, SyncStateError, OSError):
        return ()
    if first and reply == _BUSY:
        return RunReport()
    if reply.get("type") != "removals":
        return ()
    got = apply_incoming(session, lease, reply["records"], transport=transport)
    stop = _stop_issue(got.state, peer_id) if got.new else None
    if stop is not None:
        return RunReport(issues=(*got.issues, stop), wrote=True)
    return got.issues


def serve_removals(session: Any, lease: Any, peer_id: str,
                   msg: Mapping[str, Any]) -> tuple[dict[str, Any], RunReport | None]:
    """Responder: merge the initiator's records and answer with this device's kept records."""
    got = apply_incoming(session, lease, msg["records"])
    stop = _stop_issue(got.state, peer_id) if got.new else None
    if stop is not None or got.state is None:
        return {"type": "error", "reason": "revoked"}, RunReport(issues=(*got.issues, *((stop,) if stop else ())))
    return removals_message(got.state), RunReport(issues=got.issues) if got.issues else None


# --- key handover ----------------------------------------------------------------------------------


held_note = removal_records.held_note


def key_update_message(state: SyncGroupState, peer_id: str, peer_at: int | None) -> dict[str, Any] | None:
    """The ``key-update`` for *peer_id* at epoch *peer_at*, or None when the sender rule forbids it.

    Sent only to a peer in ``rekey_peers``, listed and unrevoked, without a kept record, exactly one epoch
    behind, and only with a held rotation note of this epoch and key (:func:`held_note`) that does not
    name the peer.  Carries this device's key file when it holds one of the current epoch, every kept
    record, and the note.
    """
    if peer_at is None or peer_at != state.epoch - 1 or peer_id not in state.rekey_peers:
        return None
    if not _usable_peer(state, peer_id):
        return None
    note = held_note(state)
    if note is None or peer_id in note.removed:
        return None
    ring: str | None = None
    if state.keyring is not None and len(state.keyring) <= MAX_KEYRING_BYTES:
        try:
            parsed = parse_keyring(state.keyring)
        except (KeyringError, ValueError):
            parsed = None
        if isinstance(parsed, dict) and parsed.get("group_id") == state.group_id and parsed.get("epoch") == state.epoch:
            ring = base64.b64encode(state.keyring).decode("ascii")
    return {"type": "key-update", "group_id": state.group_id, "epoch": state.epoch,
            "key": base64.b64encode(state.key).decode("ascii"), "keyring": ring, "records": list(state.removals),
            "note": base64.b64encode(note.raw).decode("ascii")}


def _names_sender(records: Sequence[str], peer_id: str) -> bool:
    """Any record of the message (verified or not) names the sender."""
    for value in records:
        try:
            if removal_records.parse_record(_b64d(value)).device_id == peer_id:
                return True
        except (LanSyncError, removal_records.RecordError):
            continue
    return False


def accept_key_update(session: Any, lease: Any, peer_id: str, msg: Mapping[str, Any], *,
                      transport: Any = None) -> tuple[bool, tuple[SyncIssue, ...]]:
    """Receiver rule of ``key-update`` from the authenticated *peer_id*; (accepted, issues).

    A refusal reports today's ``epoch-behind``; a record naming this device ``removed-by-device``.  The
    merge reports of the message's records come with either answer; an accepted key file whose signing key
    of a member differs from the one pinned for it adds ``signer-changed`` (that member is unconfirmed).
    """
    _check_lease(session, lease)
    state = _lan.load_sync_state(session)
    refused: tuple[bool, tuple[SyncIssue, ...]] = (False, (SyncIssue("epoch-behind", peer_id),))
    if state is None:
        return False, (SyncIssue("not-joined"),)
    if (not _usable_peer(state, peer_id) or msg["group_id"] != state.group_id
            or msg["epoch"] != state.epoch + 1):
        return refused
    named = _names_sender(msg["records"], peer_id)
    got = apply_incoming(session, lease, msg["records"], transport=transport)
    if got.state is None:
        return False, (SyncIssue("not-joined"),)
    state = got.state
    remover = removed_by(state)
    if remover is not None:
        return False, (*got.issues, SyncIssue("removed-by-device", remover))
    refused = (False, (*got.issues, *refused[1]))
    if named or not _usable_peer(state, peer_id) or msg["epoch"] != state.epoch + 1:
        return refused
    key = _b64d(msg["key"])
    note_raw = _b64d(msg["note"])
    try:
        note = rotation_note.verify_note(note_raw, GroupKey(state.group_id, msg["epoch"], key))
    except rotation_note.NoteError:
        return refused
    if state.device_id in note.removed or peer_id in note.removed:
        return refused
    changes: dict[str, Any] = {}
    issues = got.issues
    bound = removal_records.note_authority(state, note)  # a Wi-Fi-only device: refusal only, no voiding
    ring_keys: dict[str, str] | None = None
    if state.keyring is not None:
        if msg["keyring"] is None:
            return refused
        raw = _b64d(msg["keyring"])
        try:
            ring = parse_keyring(raw)
            gk = accept_keyring(ring, _group_key(state), state.identity())
        except (KeyringError, ValueError):
            return refused
        if gk.group_id != state.group_id or gk.epoch != msg["epoch"] or not hmac.compare_digest(gk.key, key):
            return refused
        # The note and the key file of the new epoch are authoritative (re-review round 3): the known records
        # of a device the note lists that name a device the key file keeps in are voided.
        # Only a note with authority (a trusted signer that no record here removes, the message's records
        # included: they were merged above) voids and refuses (re-review R4-I1).
        voided = removal_records.apply(state, (), self_id=state.device_id, note=note,
                                       members={m["device_id"] for m in ring["members"]})
        bound = voided.bound
        state = voided.state
        issues = (*issues, *(SyncIssue(kind, detail) for kind, detail in voided.issues
                             if kind == "removal-voided"))
        # As the folder's epoch change: members of the new key file (minus removed ones), new arrivals
        # reported, Wi-Fi entries of members the key change removed dropped.
        removed = removal_records.removed_device_ids(state)
        current = {m["device_id"] for m in ring["members"]} - removed
        unacked = set(state.unacked_members) & current
        if state.members_epoch is not None:
            unacked |= current - set(state.members) - {state.device_id}
        unacked -= removed
        dropped = set(state.members) - current - {peer_id}
        # As the folder: a member whose signing key differs from its pin, or that has no pin (the map is
        # full), is unconfirmed; a changed key is also reported.
        ring_keys = removal_records._ring_keys(dataclasses.replace(state, keyring=raw))
        unacked |= removal_records.held_signers(state, ring_keys) & current
        rekeyed = removal_records.changed_signers(state, ring_keys) & current
        issues = (*issues, *(SyncIssue("signer-changed", dev) for dev in sorted(rekeyed)))
        changes = {"keyring": raw, "members_epoch": gk.epoch, "members": tuple(sorted(current)),
                   "unacked_members": tuple(sorted(unacked)[:MAX_MEMBERS_SEEN]),
                   "lan_peers": tuple(p for p in state.lan_peers if p.get("device_id") not in dropped)}
    new_state = dataclasses.replace(state, epoch=msg["epoch"], key=key, lan_removed=False, rotation_note=note_raw,
                                    note_bound=bound,
                                    cloud_lag_since=0, **epoch_reset_fields(state), **changes)
    if ring_keys is not None:
        new_state = removal_records.pin_signers(new_state, ring_keys)
    _check_lease(session, lease)
    _lan.save_sync_state(session, new_state)
    note_peer_epoch(session, lease, peer_id, msg["epoch"])
    return True, issues


def initiator_handover(call: Callable[..., dict[str, Any]], session: Any, lease: Any, state: SyncGroupState,
                       peer_id: str, reply: Mapping[str, Any], *, transport: Any = None) -> RunReport | None:
    """Initiator, after the reply to its first ``view`` chunk: the report that ends the exchange, else None.

    A ``view`` notes the peer's epoch; a ``key-update`` (the peer is one epoch ahead) is checked and taken;
    ``peer-epoch-behind`` from a peer the sender rule allows gets this device's ``key-update``.
    """
    if reply.get("type") == "view":
        if reply["group_id"] == state.group_id:
            note_peer_epoch(session, lease, peer_id, reply["epoch"])
        return None
    if reply.get("type") == "key-update":
        accepted, issues = accept_key_update(session, lease, peer_id, reply, transport=transport)
        return RunReport(issues=issues, wrote=True) if accepted else RunReport(issues=issues)
    if reply != {"type": "error", "reason": "peer-epoch-behind"}:
        return None
    message = key_update_message(state, peer_id, peer_epoch(state, peer_id))
    if message is None:
        return None
    try:
        answer = call(message, retry=False)
    except (LanSyncError, PeerNotAnswering, TransportError, SyncStateError, OSError):
        return None
    if answer != {"type": "key-ok", "epoch": state.epoch}:
        return None
    note_peer_epoch(session, lease, peer_id, state.epoch)
    return RunReport()


def serve_key_update(session: Any, lease: Any, peer_id: str,
                     msg: Mapping[str, Any]) -> tuple[dict[str, Any], RunReport | None]:
    """Responder: take the initiator's key (``key-ok``) or refuse it as today (``peer-epoch-behind``)."""
    accepted, issues = accept_key_update(session, lease, peer_id, msg)
    if accepted:
        return {"type": "key-ok", "epoch": msg["epoch"]}, RunReport(issues=issues, wrote=True)
    if any(issue.kind == "removed-by-device" for issue in issues):
        return {"type": "error", "reason": "revoked"}, RunReport(issues=issues)
    return {"type": "error", "reason": "peer-epoch-behind"}, RunReport(issues=issues)
