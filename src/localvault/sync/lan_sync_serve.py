"""Serving a Wi-Fi peer: views, witnesses, chunks, attachments, names (re-exported by lan_sync)."""
from __future__ import annotations

import base64
import dataclasses
import math
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from localvault.module_lookup import ModuleLookup

from . import attachment_sync, removal_records, seen, witness_memory
from .attachment_flow import import_missing, own_blob
from .group import GroupKey, SyncFormatError, View, decode_view, encode_view
from .lan_sync_peers import _matches, peer_entry
from .lan_sync_protocol import (
    ATTACHMENT_ERROR_REASONS,
    CHUNK_LIMIT,
    FEATURES,
    ICONS_FEATURE,
    MAX_CHUNKS,
    MAX_TRANSFERS,
    MAX_VIEW_BYTES,
    MAX_WITNESS_BYTES,
    PROBE_BLOB,
    TRANSFER_TTL_SECONDS,
    LanSyncError,
    _b64d,
    _check_install,
    _error,
    _group_key,
    _view_message,
    encode_message,
    parse_message,
    split_view,
)
from .lan_sync_removal import (
    FEATURE,
    is_gone,
    key_update_message,
    note_features_asked,
    note_peer_epoch,
    removals_message,
    removed_by,
    serve_key_update,
    serve_removals,
    set_rekey_peer,
)
from .pairing import (
    DEFAULT_ENROLL_NAME,
    PairedDevice,
    PairingError,
    check_device_name,
)
from .runner import RunReport, SyncIssue
from .state import SyncStateError
from .transport import (
    PeerNotAnswering,
    TransportError,
)
from .transport_frames import CloseAtOnce
from .vault_bridge import (
    MAX_LAN_PEERS,
    BridgeError,
    SyncGroupState,
    _check_lease,
    licenses_in_views,
    publishable,
)
from .witness import Observation, observation, own_witness, prune, session_generation
from .witness import check as witness_check

if TYPE_CHECKING:
    from . import lan_sync as _lan
else:  # looked up on lan_sync when used, so a monkeypatched lan_sync.<name> reaches this code
    _lan = ModuleLookup("localvault.sync.lan_sync")


# --- responder ------------------------------------------------------------------------------------


@dataclass
class _Incoming:
    transfer: str
    total: int
    size: int
    started: float
    parts: list[bytes] = field(default_factory=list)
    received: int = 0


@dataclass
class _Outgoing:
    transfer: str
    parts: list[bytes]
    size: int
    gk: GroupKey
    started: float
    sent: int = 1


class LanInbox:
    """Chunk buffers of one responder, keyed by peer device id (one transfer per peer, two in total)."""

    def __init__(self) -> None:
        self.incoming: dict[str, _Incoming] = {}
        self.outgoing: dict[str, _Outgoing] = {}
        self.blobs: dict[str, tuple[str, bytes]] = {}  # peer -> (blob id, blob) being served
        #: (store revision key, {blob id: ref}) of this device's live documents, so a run of
        #: ``blob-get seq 0`` requests does not rebuild ``local_view`` for every file.
        self.live_documents: tuple[tuple[Any, ...], dict[str, Any]] | None = None

    def expire(self, now: float) -> None:
        for table in (self.incoming, self.outgoing):
            for key in [k for k, v in table.items() if v.started < now - TRANSFER_TTL_SECONDS]:
                del table[key]

    @staticmethod
    def _bounded(table: dict[str, Any]) -> None:
        while len(table) > MAX_TRANSFERS:
            del table[min(table, key=lambda k: table[k].started)]


def _serve(session: Any, lease: Any, peer: PairedDevice, request: bytes, *,
           install_id: str, now: int, inbox: LanInbox,
           licence_only: bool = False,
           own_name: str = DEFAULT_ENROLL_NAME) -> tuple[dict[str, Any], RunReport | None]:
    """One request.  *licence_only* (a free PC): a peer's view gives only its licences and is
    answered with an empty view; witness and document requests are refused; nothing is written."""
    _check_install(install_id)
    if not isinstance(peer, PairedDevice):
        raise ValueError("an authenticated peer record is required")
    _check_lease(session, lease)
    inbox.expire(now)
    try:
        msg = parse_message(request)
    except LanSyncError as exc:
        return _error(exc.reason), None
    state = _lan.load_sync_state(session)
    if state is None:
        return _error("not-joined"), None
    if state.install_id != install_id:
        return _error("rejoin-required"), RunReport(issues=(SyncIssue("rejoin-required", "install-mismatch"),))
    remover = removed_by(state)
    if remover is not None:  # a kept record removed this device: no Wi-Fi sync (never an erase)
        return _error("revoked"), RunReport(issues=(SyncIssue("removed-by-device", remover),))
    if not _lan.EXCHANGES.serve(state.device_id, peer.device_id):
        return _error(_lan.BUSY_REASON), None  # this device's own exchange with the peer is in flight (PeerExchanges)
    entry = peer_entry(state, peer.device_id)
    if (entry is not None and entry.get("revoked") is True) or is_gone(state, peer.device_id):
        if _matches(entry, peer) and removal_records.plainly_removed(state, peer.device_id):
            # A plain removal: the peer only learns of it. ``features`` (so it sends ``removals``) and
            # ``removals`` (this device's kept records, the peer's are not merged) are answered, nothing saved.
            if msg["type"] == "features":
                return _ToRemovedPeer(type="features", features=list(FEATURES)), None
            if msg["type"] == "removals":
                return _ToRemovedPeer(removals_message(state)), None
        return _ToRemovedPeer(_error("revoked")), RunReport(issues=(SyncIssue("peer-revoked", peer.device_id),))
    if not _matches(entry, peer) or peer.revoked or peer.group_id != state.group_id:
        return _error("unknown-peer"), RunReport(issues=(SyncIssue("unknown-peer", peer.device_id),))
    if msg["type"] == "next":
        return _next_chunk(inbox, peer.device_id, msg), None
    if licence_only and msg["type"] in ("witness", "blob-get", "features", "heir-hello", "name", "removals",
                                        "key-update"):
        return _error("bad-message"), None  # what an older app answers: the peer carries on quietly
    if msg["type"] == "name":
        if msg["device_id"] == peer.device_id:  # a name claimed for another device is ignored
            _lan.set_peer_name(session, lease, peer.device_id, msg["name"])
        return name_message(state.device_id, own_name), None
    if msg["type"] == "heir-hello":
        set_heir_peer(session, lease, peer.device_id, True)
        return {"type": "heir-hello"}, None
    if msg["type"] == "witness":
        return _serve_witness(session, lease, state, peer.device_id, msg, now)
    if msg["type"] == "blob-get":
        return _serve_blob(session, lease, peer.device_id, msg, inbox, now), None
    if msg["type"] == "features":
        set_collection_peer(session, lease, peer.device_id, "collections" in msg["features"])
        set_rekey_peer(session, lease, peer.device_id, FEATURE in msg["features"])
        set_icon_peer(session, lease, peer.device_id, ICONS_FEATURE in msg["features"])
        return {"type": "features", "features": list(FEATURES)}, None
    if msg["type"] == "removals":
        return serve_removals(session, lease, peer.device_id, msg)
    if msg["type"] == "key-update":
        return serve_key_update(session, lease, peer.device_id, msg)
    if msg["type"] != "view":
        return _error("bad-message"), None
    if msg["group_id"] != state.group_id:
        return _error("group-mismatch"), RunReport(issues=(SyncIssue("group-mismatch", peer.device_id),))
    if msg["seq"] == 0 and not licence_only:
        note_peer_epoch(session, lease, peer.device_id, msg["epoch"])
    if msg["epoch"] < state.epoch:
        # Removal v2: a peer in rekey_peers exactly one epoch behind gets the key (LAN_SYNC_V3.md section 7).
        update = None if licence_only else key_update_message(state, peer.device_id, msg["epoch"])
        if update is not None:
            inbox.incoming.pop(peer.device_id, None)
            return update, None
        return _error("epoch-behind"), RunReport(issues=(SyncIssue("peer-epoch-behind", peer.device_id),))
    if msg["epoch"] > state.epoch:
        return _error("peer-epoch-behind"), RunReport(issues=(SyncIssue("epoch-behind", peer.device_id),))

    try:
        raw = _receive_chunk(inbox, peer.device_id, msg, now)
    except LanSyncError as exc:
        return _error(exc.reason), None
    if raw is None:
        return {"type": "ack", "transfer": msg["transfer"], "seq": msg["seq"]}, None
    try:
        view = decode_view(_group_key(state), raw, expected_device_id=peer.device_id)
    except SyncFormatError as exc:
        if exc.reason == "auth-failed" and peer.device_id in state.rekey_peers:
            # Removal v2: a view of this epoch under another key (LAN_SYNC_V3.md section 7).
            return _error("key-mismatch"), RunReport(issues=(SyncIssue("key-mismatch", peer.device_id),))
        reason = "device-mismatch" if exc.reason == "device-mismatch" else "bad-view"
        kind = "device-mismatch" if reason == "device-mismatch" else "bad-peer-data"
        return _error(reason), RunReport(issues=(SyncIssue(kind, f"{peer.device_id}: {exc.reason}"),))

    if licence_only:
        report = RunReport(own_states=(), licenses=licenses_in_views([view]))
        try:
            reply, _out = _prepare_view(session, lease, (), now)
        except LanSyncError as exc:
            return _error(exc.reason), None
        inbox.outgoing.pop(peer.device_id, None)  # an empty view is always one chunk
        return reply, report

    report = _lan.run_merge(session, lease, device_id=state.device_id, views=[view], now=now,
                       collections=peer.device_id in state.collection_peers,
                       icons=peer.device_id in state.icon_peers)
    note_peer_synced(session, lease, peer.device_id, report, now)
    inline = view.format == 2
    obs = observation(view)
    if obs is not None:
        report = dataclasses.replace(report, issues=(*report.issues, *apply_witness(session, lease, [obs])))
    if report.own_states is None:
        return _error("local-data"), report
    report = dataclasses.replace(report, own_states=publishable(
        report.own_states, documents=peer.device_id in state.attachment_peers,
        heir=peer.device_id in state.heir_peers))
    try:
        reply, out = _prepare_view(session, lease, report.own_states, now, inline=inline)
    except LanSyncError as exc:
        return _error(exc.reason), dataclasses.replace(
            report, issues=(*report.issues, SyncIssue(exc.reason, str(exc))))
    if out is not None:
        inbox.outgoing[peer.device_id] = out
        LanInbox._bounded(inbox.outgoing)
    else:
        inbox.outgoing.pop(peer.device_id, None)
    return reply, dataclasses.replace(report, wrote=True)


def apply_witness(session: Any, lease: Any, observations: list[Observation], *,
                  drop_capable: str | None = None) -> tuple[SyncIssue, ...]:
    """Check *observations* against this vault and save the witness state when it matters.

    The check runs against the session's in-memory generations (``witness_memory``), never
    against a stale stored value.  Saved: a new peer, a change of ``witness_peers`` or
    ``rollback_suspected``, or a risen generation of a peer not saved in the last
    ``SAVE_INTERVAL_SECONDS``.  *drop_capable* removes that peer from ``witness_peers``.
    """
    _check_lease(session, lease)
    state = _lan.load_sync_state(session)
    own_generation = session_generation(session)
    if state is None or own_generation is None:
        return ()
    mem = witness_memory.memory(session, state.group_id, state.device_id)
    known = witness_memory.merged(state.peer_generations, mem)
    checked = witness_check(state.device_id, own_generation, observations, known, state.rollback_suspected)
    keep = _witness_ids(state)
    generations = prune(checked.peer_generations, keep)
    capable = set(state.witness_peers) | set(checked.capable)
    capable.discard(drop_capable)
    capable_t = tuple(prune(dict.fromkeys(capable, 0), keep))
    stored = state.peer_generations
    now = witness_memory.monotonic()
    if mem is not None:
        mem.generations = dict(generations)
    risen = [d for d, g in generations.items() if d in stored and g > stored[d]]
    due = mem is None or any(now - mem.saved_at.get(d, -math.inf) >= witness_memory.SAVE_INTERVAL_SECONDS
                             for d in risen)
    worth = (checked.rollback_suspected != state.rollback_suspected or capable_t != state.witness_peers
             or any(d not in stored for d in generations) or (bool(risen) and due))
    if worth:
        new_state = dataclasses.replace(state, peer_generations=generations,
                                        rollback_suspected=checked.rollback_suspected, witness_peers=capable_t)
        _check_lease(session, lease)
        _lan.save_sync_state(session, new_state)
        if mem is not None:
            for d in generations:
                mem.saved_at[d] = now
    return checked.issues


def flush_witness(session: Any, lease: Any) -> bool:
    """Save the session's in-memory peer generations that are above the stored ones.

    Call it at the end of the sync service (before the vault locks) so a rise that the
    save throttle held back is not lost.  Returns True when it saved.
    """
    _check_lease(session, lease)
    state = _lan.load_sync_state(session)
    if state is None:
        return False
    mem = witness_memory.memory(session, state.group_id, state.device_id)
    generations = prune(witness_memory.merged(state.peer_generations, mem), _witness_ids(state))
    if generations == dict(state.peer_generations):
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, peer_generations=generations))
    if mem is not None:
        now = witness_memory.monotonic()
        for d in generations:
            mem.saved_at[d] = now
    return True


def _known_generations(session: Any, state: SyncGroupState) -> dict[str, int]:
    """Stored peer generations raised to the session's in-memory ones (what this device publishes)."""
    return witness_memory.merged(state.peer_generations,
                                 witness_memory.memory(session, state.group_id, state.device_id))


def _witness_ids(state: SyncGroupState) -> set[str]:
    """Peers whose generations this device keeps and publishes: keyring members and LAN peers."""
    ids = set(state.members) | {p.get("device_id") for p in state.lan_peers}
    ids.discard(state.device_id)
    return {i for i in ids if isinstance(i, str)}


def witness_file(session: Any, state: SyncGroupState, now: int) -> bytes | None:
    """This device's witness file for a LAN exchange (counter = the stored own counter), or None."""
    generation = session_generation(session)
    if generation is None:
        return None
    return encode_view(_group_key(state), state.device_id, state.own_counter, (), now,
                       vault_generation=generation,
                       witness=own_witness(_known_generations(session, state), _witness_ids(state),
                                           state.device_id))


def _witness_message(state: SyncGroupState, raw: bytes) -> dict[str, Any]:
    return {"type": "witness", "group_id": state.group_id, "epoch": state.epoch,
            "view": base64.b64encode(raw).decode("ascii")}


def _open_witness(state: SyncGroupState, peer_id: str, msg: Mapping[str, Any]) -> Observation | SyncIssue:
    """The observation of a ``witness`` message from *peer_id*, or the issue it raises."""
    if msg["group_id"] != state.group_id:
        return SyncIssue("group-mismatch", peer_id)
    if msg["epoch"] != state.epoch:
        return SyncIssue("epoch-behind" if msg["epoch"] > state.epoch else "peer-epoch-behind", peer_id)
    try:
        raw = _b64d(msg["view"])
        view = decode_view(_group_key(state), raw, expected_device_id=peer_id, max_bytes=MAX_WITNESS_BYTES,
                           max_records=0)
    except LanSyncError:
        return SyncIssue("bad-peer-data", f"{peer_id}: witness")
    except SyncFormatError as exc:
        kind = "device-mismatch" if exc.reason == "device-mismatch" else "bad-peer-data"
        return SyncIssue(kind, f"{peer_id}: witness {exc.reason}")
    if view.format != 2:
        return SyncIssue("bad-peer-data", f"{peer_id}: witness format")
    return Observation(peer_id, cast(int, view.vault_generation), view.witness)  # format 2


def _serve_witness(session: Any, lease: Any, state: SyncGroupState, peer_id: str,
                   msg: Mapping[str, Any], now: int) -> tuple[dict[str, Any], RunReport | None]:
    obs = _open_witness(state, peer_id, msg)
    if isinstance(obs, SyncIssue):
        reason = {"group-mismatch": "group-mismatch", "device-mismatch": "device-mismatch",
                  "epoch-behind": "peer-epoch-behind", "peer-epoch-behind": "epoch-behind"}.get(obs.kind, "bad-view")
        return _error(reason), RunReport(issues=(obs,))
    issues = apply_witness(session, lease, [obs])
    state = _lan.load_sync_state(session) or state
    raw = witness_file(session, state, now)
    if raw is None:
        return _error("local-data"), RunReport(issues=issues) if issues else None
    return _witness_message(state, raw), RunReport(issues=issues) if issues else None


def _receive_chunk(inbox: LanInbox, peer_id: str, msg: Mapping[str, Any], now: float) -> bytes | None:
    """Buffer one chunk; returns the whole view after the last chunk, else None."""
    data = _b64d(msg["view"])
    if not data:
        raise LanSyncError("bad-chunk")
    if len(data) > CHUNK_LIMIT:
        inbox.incoming.pop(peer_id, None)
        raise LanSyncError("too-large")
    seq, total, size = msg["seq"], msg["total"], msg["size"]
    current = inbox.incoming.get(peer_id)
    if seq == 0:
        current = _Incoming(msg["transfer"], total, size, now)
        inbox.incoming[peer_id] = current
        LanInbox._bounded(inbox.incoming)
    elif (current is None or current.transfer != msg["transfer"] or len(current.parts) != seq
          or current.total != total or current.size != size):
        inbox.incoming.pop(peer_id, None)
        raise LanSyncError("bad-chunk")
    current.parts.append(data)
    current.received += len(data)
    if current.received > size:
        inbox.incoming.pop(peer_id, None)
        raise LanSyncError("bad-chunk")
    if seq < total - 1:
        return None
    inbox.incoming.pop(peer_id, None)
    if current.received != size:
        raise LanSyncError("bad-chunk")
    return b"".join(current.parts)



def note_peer_synced(session: Any, lease: Any, peer_id: str, report: RunReport, now: float) -> bool:
    """Record ``peer_synced_at[peer_id] = now`` when a Wi-Fi merge changed records (local only).

    Same rule as Android's ``PeerSyncedAt``: an exchange that changed nothing leaves the time
    (and the vault) as they were.  Whether the state was saved.  Any exchange that merged
    cleanly is also kept in memory (``peer_seen_at``), so the status shows syncs that changed nothing.
    """
    state = _lan.load_sync_state(session)
    if state is None or peer_id == state.device_id:
        return False
    if report.own_states is not None:
        seen.note(state.group_id, peer_id, int(now))
    if not (report.applied or report.deleted or report.conflicts):
        return False
    new_state = state.synced_with([peer_id], int(now))
    if new_state == state:
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, new_state)
    return True


def set_collection_peer(session: Any, lease: Any, peer_id: str, capable: bool) -> bool:
    """Add *peer_id* to (or remove it from) ``collection_peers``; whether the state changed."""
    state = _lan.load_sync_state(session)
    if state is None:
        return False
    peers = set(state.collection_peers)
    peers = peers | {peer_id} if capable else peers - {peer_id}
    if peers == set(state.collection_peers) or (capable and len(peers) > MAX_LAN_PEERS):
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, collection_peers=tuple(sorted(peers))))
    return True


def set_icon_peer(session: Any, lease: Any, peer_id: str, capable: bool) -> bool:
    """Add *peer_id* to (or remove it from) ``icon_peers`` (its ``features`` named ``icons``); whether the state
    changed."""
    state = _lan.load_sync_state(session)
    if state is None:
        return False
    peers = set(state.icon_peers)
    peers = peers | {peer_id} if capable else peers - {peer_id}
    if peers == set(state.icon_peers) or (capable and len(peers) > MAX_LAN_PEERS):
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, icon_peers=tuple(sorted(peers))))
    return True


def _exchange_features(call: Callable[..., dict[str, Any]], session: Any, lease: Any, peer_id: str, *,
                       first: bool = False) -> dict[str, Any] | None:
    """Tell a peer this version's features and record its answer (``collection_peers``, ``rekey_peers``,
    ``icon_peers``).

    Asked before the view of a peer not yet in ``collection_peers``, and once per run of the app of one in
    it but not in both ``rekey_peers`` and ``icon_peers`` (``lan_sync_removal.features_due``).  ``features`` lists what the peer
    reads; ``bad-message`` is an older app; anything else (a lost connection, another error) says nothing
    and the next exchange asks again.  As the *first* request of an exchange it is sent once
    (``retry=False``) and every error propagates (the caller reports it as for the view).  Returns the
    reply (None: no reply).
    """
    try:
        reply = call({"type": "features", "features": list(FEATURES)}, retry=not first)
    except (LanSyncError, TransportError, SyncStateError, OSError):
        if first:
            raise
        return None
    _take_features(session, lease, peer_id, reply)
    return reply


def _take_features(session: Any, lease: Any, peer_id: str, reply: Mapping[str, Any]) -> None:
    state = _lan.load_sync_state(session)
    if reply.get("type") == "features":
        set_collection_peer(session, lease, peer_id, "collections" in reply.get("features", ()))
        set_rekey_peer(session, lease, peer_id, FEATURE in reply.get("features", ()))
        set_icon_peer(session, lease, peer_id, ICONS_FEATURE in reply.get("features", ()))
    elif reply.get("type") == "error" and reply.get("reason") == "bad-message":
        set_collection_peer(session, lease, peer_id, False)
        set_rekey_peer(session, lease, peer_id, False)
        set_icon_peer(session, lease, peer_id, False)
    else:
        return
    if state is not None:
        note_features_asked(state, peer_id)


def set_attachment_peer(session: Any, lease: Any, peer_id: str, capable: bool) -> bool:
    """Add *peer_id* to (or remove it from) ``attachment_peers``; whether the state changed."""
    state = _lan.load_sync_state(session)
    if state is None:
        return False
    peers = set(state.attachment_peers)
    peers = peers | {peer_id} if capable else peers - {peer_id}
    if peers == set(state.attachment_peers) or (capable and len(peers) > MAX_LAN_PEERS):
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, attachment_peers=tuple(sorted(peers))))
    return True


def _attachment_error(reason: str) -> dict[str, Any]:
    """An error of the attachment messages (``ATTACHMENT_ERROR_REASONS``, outside the pinned ``ERROR_REASONS``)."""
    if reason not in ATTACHMENT_ERROR_REASONS:
        raise ValueError(f"unknown attachment error reason: {reason!r}")
    return {"type": "error", "reason": reason}


def _live_documents(session: Any, lease: Any, inbox: LanInbox, now: int) -> dict[str, Any] | None:
    """{blob id: ref} of this device's live documents, cached per store revision.

    The revision key is the session object, the sync device id and the committed vault
    generation (it grows with every save), so any saved change (a document added, edited or
    deleted, a group change) rebuilds the map.  None when the local view cannot be built.
    """
    state = _lan.load_sync_state(session)
    if state is None:
        return None
    generation = session_generation(session)
    key = (id(session), state.device_id, generation)
    cached = inbox.live_documents
    if generation is not None and cached is not None and cached[0] == key:
        return cached[1]
    try:
        local = _lan.local_view(session, lease, device_id=state.device_id, now=now)
    except BridgeError:
        return None
    live = {r.blob: r for r in _lan.document_refs(local.values())}
    inbox.live_documents = (key, live) if generation is not None else None
    return live


def _serve_blob(session: Any, lease: Any, peer_id: str, msg: Mapping[str, Any], inbox: LanInbox,
                now: int) -> dict[str, Any]:
    """One chunk of the blob of one of this device's own live documents, else ``no-blob``."""
    set_attachment_peer(session, lease, peer_id, True)
    blob_id = msg["blob"]
    cached = inbox.blobs.get(peer_id)
    if cached is None or cached[0] != blob_id or msg["seq"] == 0:
        inbox.blobs.pop(peer_id, None)
        if blob_id == PROBE_BLOB:
            return _attachment_error("no-blob")
        live = _live_documents(session, lease, inbox, now)
        ref = live.get(blob_id) if live is not None else None
        blob = own_blob(session, ref) if ref is not None else None
        if blob is None:
            return _attachment_error("no-blob")
        cached = inbox.blobs[peer_id] = (blob_id, blob)
        while len(inbox.blobs) > MAX_TRANSFERS:
            del inbox.blobs[next(iter(inbox.blobs))]
    try:
        reply = attachment_sync.blob_chunk(cached[1], msg["seq"])
    except attachment_sync.AttachmentSyncError:
        inbox.blobs.pop(peer_id, None)
        return _error("bad-chunk")
    if msg["seq"] == reply["total"] - 1:
        inbox.blobs.pop(peer_id, None)
    return reply


def _note_support(answered: list[bool], reply: Mapping[str, Any]) -> None:
    """Only a chunk or ``no-blob`` shows support and only ``bad-message`` shows an older app; any other
    error (revoked, busy, ...) says nothing about the peer's support."""
    if reply.get("type") == "blob" or reply.get("reason") == "no-blob":
        answered.append(True)
    elif reply.get("reason") == "bad-message":
        answered.append(False)


def _fetch_blobs(call: Callable[..., dict[str, Any]], session: Any, lease: Any, peer_id: str,
                 view: View) -> list[SyncIssue]:
    """Fetch the files of the peer's documents this vault lacks; probe once to learn the peer's support."""
    answered: list[bool] = []  # True: the peer knows blob-get; False: an older app

    def fetch(ref: attachment_sync.AttachmentRef) -> bytes | None:
        download = attachment_sync.BlobDownload(ref)
        seq = 0
        while True:
            reply = call(attachment_sync.blob_get(ref.blob, seq))
            if reply.get("type") == "error":
                _note_support(answered, reply)
                return None
            answered.append(True)
            try:
                blob = download.add(reply)
            except attachment_sync.AttachmentSyncError:
                return None
            if blob is not None:
                return blob
            seq += 1

    issues = import_missing(session, lease, view.states, fetch)
    state = _lan.load_sync_state(session)
    if not answered and state is not None and peer_id not in state.attachment_peers:
        _note_support(answered, call(attachment_sync.blob_get(PROBE_BLOB)))
    if answered:
        set_attachment_peer(session, lease, peer_id, answered[-1])
    return issues


def name_message(device_id: str, name: str) -> dict[str, Any]:
    """The ``name`` message of this device (its own id and its name)."""
    return {"type": "name", "device_id": device_id, "name": check_device_name(name)}


def set_peer_name(session: Any, lease: Any, peer_id: str, name: Any) -> bool:
    """Store *name* (``check_device_name`` rules) on the ``lan_peers`` entry of *peer_id*; whether it changed.

    Call it only with a name the authenticated *peer_id* sent about itself.
    """
    try:
        name = check_device_name(name)
    except PairingError:
        return False
    state = _lan.load_sync_state(session)
    entry = None if state is None else peer_entry(state, peer_id)
    if entry is None or entry.get("revoked") is True or entry.get("name") == name:
        return False
    entry["name"] = name
    state = cast("SyncGroupState", state)  # entry is None whenever state is None
    others = [p for p in state.lan_peers if p.get("device_id") != peer_id]
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, lan_peers=(*others, entry)))
    return True


def _exchange_names(call: Callable[..., dict[str, Any]], session: Any, lease: Any, own_id: str,
                    peer_id: str, own_name: str) -> None:
    """Send this device's name and store the peer's answer; an older app answers ``bad-message`` (ignored)."""
    try:
        reply = call(name_message(own_id, own_name), retry=False)
    except (LanSyncError, PeerNotAnswering, TransportError, SyncStateError, OSError, PairingError):
        return
    if reply.get("type") == "name" and reply.get("device_id") == peer_id:
        _lan.set_peer_name(session, lease, peer_id, reply.get("name"))


def _probe_heir(call: Callable[..., dict[str, Any]], session: Any, lease: Any, peer_id: str) -> None:
    """Ask a peer not yet in ``heir_peers`` once whether it reads the emergency access plan."""
    state = _lan.load_sync_state(session)
    if state is None or peer_id in state.heir_peers:
        return
    try:
        reply = call({"type": "heir-hello"})
    except (LanSyncError, PeerNotAnswering):
        return  # review M2: the run still merges what it fetched; the next run asks again
    if reply.get("type") == "heir-hello":
        set_heir_peer(session, lease, peer_id, True)


def set_heir_peer(session: Any, lease: Any, peer_id: str, capable: bool) -> bool:
    """Add *peer_id* to (or remove it from) ``heir_peers``; whether the state changed."""
    state = _lan.load_sync_state(session)
    if state is None:
        return False
    peers = set(state.heir_peers)
    if capable:
        # Pruned on each add (review M3): a device no longer paired or in the group is dropped, so the cap never
        # keeps a newly paired device out.
        known = {p.get("device_id") for p in state.lan_peers if p.get("revoked") is not True} | set(state.members)
        peers = {p for p in peers if p in known} | {peer_id}
    else:
        peers = peers - {peer_id}
    if peers == set(state.heir_peers) or (capable and len(peers) > MAX_LAN_PEERS):
        return False
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, heir_peers=tuple(sorted(peers))))
    return True


def _next_chunk(inbox: LanInbox, peer_id: str, msg: Mapping[str, Any]) -> dict[str, Any]:
    out = inbox.outgoing.get(peer_id)
    if out is None or out.transfer != msg["transfer"] or msg["seq"] != out.sent:
        inbox.outgoing.pop(peer_id, None)
        return _error("bad-chunk")
    reply = _view_message(out.gk, out.transfer, out.sent, out.parts, out.size)
    out.sent += 1
    if out.sent >= len(out.parts):
        del inbox.outgoing[peer_id]
    return reply


def _prepare_view(session: Any, lease: Any, own_states: Any, now: int, *,
                  inline: bool = False) -> tuple[dict[str, Any], _Outgoing | None]:
    """Encode this device's view; first chunk + the rest.  *inline*: format 2 (generation and witness).

    The header carries the stored ``own_counter`` as is: LAN never checks view
    counters, so no counter is reserved and nothing is saved here (saving on
    every exchange made each run look like a local edit, see C1).
    """
    _check_lease(session, lease)
    state = _lan.load_sync_state(session)
    if state is None:
        raise LanSyncError("not-joined")
    gk = _group_key(state)
    counter = state.own_counter
    generation = session_generation(session) if inline else None
    witness = (own_witness(_known_generations(session, state), _witness_ids(state), state.device_id)
               if inline else None)
    try:
        raw = encode_view(gk, state.device_id, counter, own_states, now, vault_generation=generation,
                          witness=witness if generation is not None else None)
    except SyncFormatError as exc:
        raise LanSyncError("too-large", exc.reason) from exc
    if len(raw) > MAX_VIEW_BYTES or math.ceil(len(raw) / max(1, _lan.CHUNK_BYTES)) > MAX_CHUNKS:
        raise LanSyncError("too-large", "view exceeds the LAN bound")
    parts = split_view(raw)
    transfer = secrets.token_hex(16)
    first = _view_message(gk, transfer, 0, parts, len(raw))
    out = _Outgoing(transfer, parts, len(raw), gk, float(now)) if len(parts) > 1 else None
    return first, out


class _ToRemovedPeer(dict):  # type: ignore[type-arg]
    """A reply to a revoked or removed peer: :func:`encode_reply` sends it without the reply linger."""


def encode_reply(reply: Mapping[str, Any]) -> bytes:
    """*reply* encoded; a :class:`_ToRemovedPeer` one as ``CloseAtOnce`` (security re-review LIVE-M3)."""
    data = encode_message(reply)
    return CloseAtOnce(data) if isinstance(reply, _ToRemovedPeer) else data


def serve_request(session: Any, lease: Any, peer: PairedDevice, request: bytes, *,
                  install_id: str, now: int, inbox: LanInbox | None = None) -> bytes:
    """Answer one authenticated request from *peer* (see the module docstring).

    *inbox* keeps chunk buffers between requests; without one only single-chunk
    views can be exchanged.  Lock and lease errors propagate (the transport then
    closes the connection without a reply).
    """
    reply, _report = _lan._serve(session, lease, peer, request, install_id=install_id, now=now,
                            inbox=inbox if inbox is not None else LanInbox())
    return encode_reply(reply)
