"""Wi-Fi LAN sync on the group model, with one-use QR enrollment.

Two devices that trust each other talk over the authenticated
:class:`~localvault.sync.transport.SyncTransport` (signed hellos, AES-GCM
channel, literal private IPs, no discovery).  Inside that channel they exchange
the same sealed views as the cloud folder (:func:`localvault.sync.group.encode_view`)
and merge them with the shared :func:`localvault.sync.runner.run_merge`, so an
edit that arrives over LAN and through the folder is merged by the same code.

Enrollment (spec "LAN enrollment")
----------------------------------
1. A device that has a group calls :func:`begin_pairing`, shows
   ``pairing.offer_qr_payload(offer)`` as a QR code and arms its listener with
   ``LanResponder.start_enrollment(offer, transport)``.
2. The new device scans it and calls :func:`enroll_from_qr`: it sends the one
   pre-authentication request the listener accepts (encrypted to the inviter's
   exchange key from the QR, MAC under the pairing secret, signed by the new
   identity; see :func:`localvault.sync.pairing.build_enrollment_request`).
3. The inviter verifies it inside a ``PairingSession`` (one success consumes the
   offer, at most 5 failures counted only for requests that decrypt, 120 s TTL;
   a device id already in ``lan_peers``, the keyring members or the inviter's own
   is refused as a failure, except a listed, unrevoked ``lan_peers`` device whose
   request carries exactly its pinned signing and exchange keys: it left and pairs
   again under its kept id, and on Accept its entry is replaced, not added; a full
   peer list is refused without consuming anything, except for such a device;
   a used or expired offer gets a clear refusal).  Then it asks: the
   screen shows the new device's name and the 6-digit verification code
   (``pairing.verification_code``) that the new device shows too, with Accept and
   Decline (``LanResponder.pending``, ``LanResponder.decide``).  Only Accept pins
   the new device in ``lan_peers`` (with the optional listening endpoint) and
   answers with (group_id, epoch, G) sealed to the new device and signed by the
   inviter; Decline, or no answer within ``ACCEPT_TIMEOUT_SECONDS``, answers
   ``declined`` and the offer stays used up.  The new device waits up to
   ``ENROLL_REPLY_SECONDS`` for the answer.  The wait holds no sync gate.  After
   Accept the screen still offers Undo, which removes the device again
   (``remove_lan_peer``: the entry stays listed as revoked, so its id stays
   reserved; or a rotation in a cloud-folder group).  A version-1
   request (an app without the Accept step) gets ``update-needed``.
   Frames for no armed offer, an expired one or another offer id are answered by
   :meth:`LanResponder.enroll_prefilter` without the sync gate.
4. The new device verifies the reply against the QR-pinned inviter key, checks it
   pinned its own identity, and stores the group with its identity, install id
   and the inviter as its LAN peer.  Its identity is new, or the one it kept when it
   left this same group (with its counters continued; see :func:`enroll_from_qr`).

Removal v2 (``lan_sync_removal``, ``docs/formats/LAN_SYNC_V3.md`` section 7): a device one epoch
ahead hands the group key to a paired peer in ``rekey_peers`` that is exactly one epoch behind
(``key-update``), so a Wi-Fi-only device follows a key change without pairing again.  A device removed
(a kept removal record, or a revoked entry) never gets a newer key over LAN.  Any other gap, or a peer of
an older build, stays as before: the device with the lower epoch reports ``epoch-behind`` and does not
merge until it pairs again.

Messages (inside the authenticated channel)
-------------------------------------------
Every message is canonical JSON (sorted keys, compact, ASCII).  Duplicate keys
and non-finite numbers are rejected; requests over ``transport.MAX_MESSAGE_BYTES``
get ``too-large``.

* ``{"type":"view","group_id","epoch","transfer","seq","total","size","view"}``:
  ``view`` is standard base64 of chunk ``seq`` (0-based) of ``total`` chunks of
  one encoded view of ``size`` bytes.  The transport carries one request and one
  response per connection and one frame is about 1 MiB, so a view is split into
  chunks of ``CHUNK_BYTES``.  The responder acknowledges every chunk but the
  last with ``{"type":"ack","transfer","seq"}``; it answers the last with the
  first chunk of its own view, and the initiator fetches the others with
  ``{"type":"next","transfer","seq"}``.  Chunks must arrive in order; a view is
  at most 64 MiB; a responder keeps at most one transfer per peer and two in
  total in each direction.
* ``{"type":"error","reason"}``.
* ``{"type":"witness","group_id","epoch","view"}`` (2026-10-29): ``view`` is
  standard base64 of a witness file (``group.py`` format 2, zero records, at
  most ``MAX_WITNESS_BYTES``) carrying the sender's vault generation and its
  witness of its peers.  After a view exchange in format 1 the initiator sends
  one; a responder of this version checks it (``witness.check``) and answers
  with its own, and a responder from before answers ``bad-message`` (ignored:
  nothing is reported, the next exchange tries again).  A device that sent or
  answered a witness is recorded in ``witness_peers``.

* ``{"type":"blob-get","blob","seq"}`` and ``{"type":"blob","blob","seq","total","size","data"}``
  (attachment sync, 2026-10-29, ``attachment_sync.py``): after the view exchange the initiator
  fetches, chunk by chunk, the file of each document in the responder's view that it lacks.  A
  responder serves only blobs of its own live documents and answers ``{"type":"error",
  "reason":"no-blob"}`` otherwise.  A responder that gets a ``blob-get`` records the initiator in
  ``attachment_peers``; an initiator that needed no file sends one probe ``blob-get`` (blob id of 64
  zeros) to a peer not yet listed, and records it when the answer is ``no-blob`` or a chunk (an
  older app answers ``bad-message``, which removes it).  Documents are only sent in views to peers in
  ``attachment_peers``.  A responder cannot fetch: a document it receives waits
  (``attachment-missing``) until it syncs as initiator, or gets the file through the folder.

* ``{"type":"features","features":[...]}`` (personal collections, sub-plan 07 Task 4): after a view
  exchange the initiator sends its features (``FEATURES``: ``collections``, ``removal-v2``, ``icons``) to a peer not yet
  in ``collection_peers``; a responder of this version records the initiator's answer the same way and
  replies with its own.  An older app answers ``bad-message`` (not capable).  Personal collection
  states are put into views (and merged) only with peers listed in ``collection_peers``; custom item icon
  states only with peers in ``icon_peers`` (their list named ``icons``; contract 2026-11-30 I4).
* ``{"type":"name","device_id","name"}`` (device names, 2026-11): after the view exchange the initiator
  sends its own device id and name (``check_device_name`` rules) on every exchange; a responder of this
  version stores the name on the initiator's ``lan_peers`` entry and answers with its own id and name,
  which the initiator stores on the responder's entry.  A name is stored only when ``device_id`` is the
  authenticated peer's id (any other id is ignored); a name that fails the rules is ``bad-message``.
  An older app answers ``bad-message`` (ignored: the stored name, or none, stays).  This also names a
  peer paired before names were exchanged, and carries a rename.  ``docs/formats/LAN_SYNC_V3.md`` 5.
* ``{"type":"heir-hello"}`` (emergency access, sub-plan 08): after the view exchange an initiator sends
  it once to a peer not in ``heir_peers``.  A responder of this version records the initiator in
  ``heir_peers`` and answers ``{"type":"heir-hello"}``, which records it on the initiator's side; an
  older app or a phone answers ``bad-message`` (nothing is reported).  The emergency access plan
  (``heir:plan``) is only sent in views to peers in ``heir_peers``.
* ``{"type":"removals","records"}``, ``{"type":"key-update","group_id","epoch","key","keyring","records"}``
  and ``{"type":"key-ok","epoch"}`` (removal v2, 2026-11-26, ``lan_sync_removal``): only with a peer whose
  ``features`` named ``removal-v2`` (``rekey_peers``).  After the features step the initiator sends its kept
  removal records and merges the responder's answer; a responder one epoch ahead answers a ``view`` with
  ``key-update``; an initiator one epoch ahead answers ``peer-epoch-behind`` with ``key-update`` (reply
  ``key-ok``).  A kept record naming this device stops Wi-Fi sync (``removed-by-device``, the responder
  answers ``revoked``); a record naming a peer revokes it.  ``docs/formats/LAN_SYNC_V3.md`` section 7.

Format gating (2026-10-29): the initiator sends its view as format 2 (the
generation and witness inline, no witness message) only to a peer listed in
``witness_peers``; the responder answers in the format the request used.  A
``bad-view`` refusal of a format-2 view (the peer went back to an older app)
counts; two in a row remove the peer from ``witness_peers`` so the next
exchange uses format 1 (an older app cannot say why it refused, and one bad
transfer must not switch a capable peer back).
Witness state (``witness_memory``): the highest generation checked from each
peer is kept in memory for the unlock session and is what every check and
every published witness uses, so no checked value is ever thrown away.  It is
saved when it matters (a new peer, a new capability, a new suspicion), when a
peer's generation rose and that peer was not saved in the last
``witness_memory.SAVE_INTERVAL_SECONDS`` (a LAN exchange otherwise saves
nothing, see C1), with every folder run's state, and by :func:`flush_witness`
at the end of the service.  ``LAN_GENERATION_SLACK`` is kept for the vectors'
constants table only; nothing uses it any more.

Every incoming view is decoded with ``expected_device_id`` = the authenticated
peer; the peer must be listed in this vault's ``lan_peers``, not revoked, and
with the same pinned key as the transport's record.  A LAN view carries the
current ``own_counter`` unchanged: nothing on LAN checks view counters (they
order folder files), so a LAN exchange reserves nothing and an exchange that
changes no item writes nothing to the vault.  LAN
does not touch ``last_seen``: replay protection on LAN is the transport's
per-peer hello counters, which this device reserves in blocks persisted in
``hello_counter`` (a block starts at ``max(persisted + 1, clock)`` and is saved
before any of it is used).

Installation binding is the folder rule: a stored ``install_id`` different from
the caller's gives ``rejoin-required`` and nothing is read or sent.
"""
from __future__ import annotations

import dataclasses
import time
from collections.abc import Callable, Mapping
from typing import Any

from . import witness_memory
from .group import SyncFormatError, View, decode_view
from .lan_sync_peers import (  # noqa: F401 (re-exported: callers and tests use lan_sync.<name>)
    _ENTRY_EXTRAS as _ENTRY_EXTRAS,
)
from .lan_sync_peers import (
    _clock_us as _clock_us,
)
from .lan_sync_peers import (
    _entry_sealed as _entry_sealed,
)
from .lan_sync_peers import (
    _joined_state as _joined_state,
)
from .lan_sync_peers import (
    _matches as _matches,
)
from .lan_sync_peers import (
    _with_peer as _with_peer,
)
from .lan_sync_peers import (
    begin_pairing as begin_pairing,
)
from .lan_sync_peers import (
    create_lan_group as create_lan_group,
)
from .lan_sync_peers import (
    drop_lan_peers as drop_lan_peers,
)
from .lan_sync_peers import (
    enroll_from_qr as enroll_from_qr,
)
from .lan_sync_peers import (
    peer_endpoint as peer_endpoint,
)
from .lan_sync_peers import (
    peer_entry as peer_entry,
)
from .lan_sync_peers import (
    peer_from_entry as peer_from_entry,
)
from .lan_sync_peers import (
    peer_to_entry as peer_to_entry,
)
from .lan_sync_peers import (
    refind_from_qr as refind_from_qr,
)
from .lan_sync_peers import (
    remove_lan_peer as remove_lan_peer,
)
from .lan_sync_peers import (
    save_peer_endpoint as save_peer_endpoint,
)
from .lan_sync_peers import (
    transport_state as transport_state,
)
from .lan_sync_protocol import (
    _FIELDS as _FIELDS,
)
from .lan_sync_protocol import (
    _HEX as _HEX,
)
from .lan_sync_protocol import (
    _MAX_INT as _MAX_INT,
)
from .lan_sync_protocol import (
    _REPLY_ISSUES as _REPLY_ISSUES,
)
from .lan_sync_protocol import (  # noqa: F401 (re-exported: callers and tests use lan_sync.<name>)
    ACCEPT_TIMEOUT_SECONDS as ACCEPT_TIMEOUT_SECONDS,
)
from .lan_sync_protocol import (
    ATTACHMENT_ERROR_REASONS as ATTACHMENT_ERROR_REASONS,
)
from .lan_sync_protocol import (
    CHUNK_BYTES as CHUNK_BYTES,
)
from .lan_sync_protocol import (
    CHUNK_LIMIT as CHUNK_LIMIT,
)
from .lan_sync_protocol import (
    CHUNK_RETRY_DELAY as CHUNK_RETRY_DELAY,
)
from .lan_sync_protocol import (
    DECLINED_MESSAGE as DECLINED_MESSAGE,
)
from .lan_sync_protocol import (
    ENROLL_REPLY_SECONDS as ENROLL_REPLY_SECONDS,
)
from .lan_sync_protocol import (
    ERROR_REASONS as ERROR_REASONS,
)
from .lan_sync_protocol import (
    FEATURES as FEATURES,
)
from .lan_sync_protocol import (
    HELLO_COUNTER_BLOCK as HELLO_COUNTER_BLOCK,
)
from .lan_sync_protocol import (
    ICONS_FEATURE as ICONS_FEATURE,
)
from .lan_sync_protocol import (
    LAN_GENERATION_SLACK as LAN_GENERATION_SLACK,
)
from .lan_sync_protocol import (
    MAX_CHUNKS as MAX_CHUNKS,
)
from .lan_sync_protocol import (
    MAX_FEATURES as MAX_FEATURES,
)
from .lan_sync_protocol import (
    MAX_KEPT_LICENSES as MAX_KEPT_LICENSES,
)
from .lan_sync_protocol import (
    MAX_TRANSFERS as MAX_TRANSFERS,
)
from .lan_sync_protocol import (
    MAX_VIEW_BYTES as MAX_VIEW_BYTES,
)
from .lan_sync_protocol import (
    MAX_WITNESS_BYTES as MAX_WITNESS_BYTES,
)
from .lan_sync_protocol import (
    PAIR_AGAIN_MESSAGE as PAIR_AGAIN_MESSAGE,
)
from .lan_sync_protocol import (
    PROBE_BLOB as PROBE_BLOB,
)
from .lan_sync_protocol import (
    TRANSFER_TTL_SECONDS as TRANSFER_TTL_SECONDS,
)
from .lan_sync_protocol import (
    USED_OR_EXPIRED_MESSAGE as USED_OR_EXPIRED_MESSAGE,
)
from .lan_sync_protocol import (
    LanSyncError as LanSyncError,
)
from .lan_sync_protocol import (
    _b64d as _b64d,
)
from .lan_sync_protocol import (
    _check_install as _check_install,
)
from .lan_sync_protocol import (
    _error as _error,
)
from .lan_sync_protocol import (
    _group_key as _group_key,
)
from .lan_sync_protocol import (
    _is_int as _is_int,
)
from .lan_sync_protocol import (
    _no_duplicate_keys as _no_duplicate_keys,
)
from .lan_sync_protocol import (
    _reject_constant as _reject_constant,
)
from .lan_sync_protocol import (
    _view_message as _view_message,
)
from .lan_sync_protocol import (
    encode_message as encode_message,
)
from .lan_sync_protocol import (
    parse_message as parse_message,
)
from .lan_sync_protocol import (
    split_view as split_view,
)
from .lan_sync_removal import (  # noqa: F401 (re-exported: callers and tests use lan_sync.<name>)
    accept_key_update as accept_key_update,
)
from .lan_sync_removal import (
    exchange_removals,
    features_due,
    initiator_handover,
    is_gone,
    removed_by,
)
from .lan_sync_removal import (
    key_update_message as key_update_message,
)
from .lan_sync_removal import (
    note_peer_epoch as note_peer_epoch,
)
from .lan_sync_removal import (
    set_rekey_peer as set_rekey_peer,
)
from .lan_sync_responder import (  # noqa: F401 (re-exported: callers and tests use lan_sync.<name>)
    BUSY_REASON as BUSY_REASON,
)
from .lan_sync_responder import (
    ENROLL_GRACE_SECONDS as ENROLL_GRACE_SECONDS,
)
from .lan_sync_responder import (
    EXCHANGES as EXCHANGES,
)
from .lan_sync_responder import (
    SERVE_QUIET_SECONDS as SERVE_QUIET_SECONDS,
)
from .lan_sync_responder import (
    LanResponder as LanResponder,
)
from .lan_sync_responder import (
    PeerExchanges as PeerExchanges,
)
from .lan_sync_responder import (
    PendingEnrollment as PendingEnrollment,
)
from .lan_sync_responder import (
    _outer_offer_id as _outer_offer_id,
)
from .lan_sync_responder import (
    _reply_issue as _reply_issue,
)
from .lan_sync_responder import (
    _same_keys as _same_keys,
)
from .lan_sync_serve import (  # noqa: F401 (re-exported: callers and tests use lan_sync.<name>)
    LanInbox as LanInbox,
)
from .lan_sync_serve import (
    _attachment_error as _attachment_error,
)
from .lan_sync_serve import (
    _exchange_features as _exchange_features,
)
from .lan_sync_serve import (
    _exchange_names as _exchange_names,
)
from .lan_sync_serve import (
    _fetch_blobs as _fetch_blobs,
)
from .lan_sync_serve import (
    _Incoming as _Incoming,
)
from .lan_sync_serve import (
    _known_generations as _known_generations,
)
from .lan_sync_serve import (
    _live_documents as _live_documents,
)
from .lan_sync_serve import (
    _next_chunk as _next_chunk,
)
from .lan_sync_serve import (
    _note_support as _note_support,
)
from .lan_sync_serve import (
    _open_witness as _open_witness,
)
from .lan_sync_serve import (
    _Outgoing as _Outgoing,
)
from .lan_sync_serve import (
    _prepare_view as _prepare_view,
)
from .lan_sync_serve import (
    _probe_heir as _probe_heir,
)
from .lan_sync_serve import (
    _receive_chunk as _receive_chunk,
)
from .lan_sync_serve import (
    _serve as _serve,
)
from .lan_sync_serve import (
    _serve_blob as _serve_blob,
)
from .lan_sync_serve import (
    _serve_witness as _serve_witness,
)
from .lan_sync_serve import (
    _witness_ids as _witness_ids,
)
from .lan_sync_serve import (
    _witness_message as _witness_message,
)
from .lan_sync_serve import (
    apply_witness as apply_witness,
)
from .lan_sync_serve import (
    flush_witness as flush_witness,
)
from .lan_sync_serve import (
    name_message as name_message,
)
from .lan_sync_serve import (
    note_peer_synced as note_peer_synced,
)
from .lan_sync_serve import (
    serve_request as serve_request,
)
from .lan_sync_serve import (
    set_attachment_peer as set_attachment_peer,
)
from .lan_sync_serve import (
    set_collection_peer as set_collection_peer,
)
from .lan_sync_serve import (
    set_heir_peer as set_heir_peer,
)
from .lan_sync_serve import (
    set_icon_peer as set_icon_peer,
)
from .lan_sync_serve import (
    set_peer_name as set_peer_name,
)
from .lan_sync_serve import (
    witness_file as witness_file,
)
from .pairing import (
    DEFAULT_ENROLL_NAME,
)
from .runner import RunReport, SyncIssue
from .runner import run_merge as run_merge
from .state import SyncState, SyncStateError
from .transport import (
    LANEndpoint,
    PeerNotAnswering,
    PeerVersionMismatch,
    SyncTransport,
    TransportError,
)
from .vault_bridge import (
    MAX_LAN_PEERS as MAX_LAN_PEERS,  # noqa: F401 (re-exported: moved code or tests use lan_sync.MAX_LAN_PEERS)
)
from .vault_bridge import (
    BridgeError,
    SyncGroupState,
    _check_lease,
    licenses_in_views,
    publishable,
)
from .vault_bridge import (
    document_refs as document_refs,  # noqa: F401 (re-exported: moved code or tests use lan_sync.document_refs)
)
from .vault_bridge import (
    load_sync_state as load_sync_state,
)
from .vault_bridge import (
    local_view as local_view,
)
from .vault_bridge import (
    save_sync_state as save_sync_state,  # noqa: F401 (re-exported: moved code or tests use lan_sync.save_sync_state)
)
from .witness import observation, session_generation


def sync_with(transport: SyncTransport, peer_id: str, session: Any, lease: Any, *,
              install_id: str, now: int, endpoint: LANEndpoint | None = None,
              timeout: float | None = None, licence_only: bool = False,
              own_name: str = DEFAULT_ENROLL_NAME) -> RunReport:
    """One LAN sync with *peer_id* (see :func:`_sync_with`), never at the same time as one of *peer_id*'s.

    Skipped (an empty report, nothing written) while this device is serving *peer_id* (``PeerExchanges``).
    """
    state = load_sync_state(session)
    own_id = state.device_id if state is not None else ""
    if not EXCHANGES.begin(own_id, peer_id):
        return RunReport()
    try:
        return _sync_with(transport, peer_id, session, lease, install_id=install_id, now=now, endpoint=endpoint,
                          timeout=timeout, licence_only=licence_only, own_name=own_name)
    finally:
        EXCHANGES.end(own_id, peer_id)


def _sync_with(transport: SyncTransport, peer_id: str, session: Any, lease: Any, *,
               install_id: str, now: int, endpoint: LANEndpoint | None = None,
               timeout: float | None = None, licence_only: bool = False,
               own_name: str = DEFAULT_ENROLL_NAME) -> RunReport:
    """One LAN sync with *peer_id*: exchange views both ways and merge.

    Before the view (removal v2, LAN_SYNC_V3.md section 7): ``features`` when due, then with a peer in
    ``rekey_peers`` the ``removals`` exchange, so records reach a device whose view fails (another key:
    ``key-mismatch``) and a peer's features are known before a key handover.  The first of these
    requests is treated as the view would be (``busy``, ``not-accepted``, unreachable at once).

    *own_name* is this device's name, sent to the peer after the view exchange (``name`` message).

    *endpoint* defaults to the peer's stored endpoint.  Network failures and
    refusals become issues; lock and lease errors propagate.

    *licence_only* (a free PC): send an empty view, keep only the licences of
    the reply (``RunReport.licenses``) and write nothing: no merge, no document
    files, no witness, no peer bookkeeping.
    """
    _check_install(install_id)
    _check_lease(session, lease)
    state = load_sync_state(session)
    if state is None:
        return RunReport(issues=(SyncIssue("not-joined"),))
    if state.install_id != install_id:
        return RunReport(issues=(SyncIssue("rejoin-required", "install-mismatch"),))
    remover = removed_by(state)
    if remover is not None:  # a kept removal record names this device: no Wi-Fi sync (never an erase)
        return RunReport(issues=(SyncIssue("removed-by-device", remover),))
    entry = peer_entry(state, peer_id)
    if entry is None:
        return RunReport(issues=(SyncIssue("unknown-peer", str(peer_id)),))
    if entry.get("revoked") is True or is_gone(state, peer_id):
        return RunReport(issues=(SyncIssue("peer-revoked", peer_id),))
    tstate = getattr(transport, "state", None)
    if not isinstance(tstate, SyncState) or tstate.identity.device_id != state.device_id:
        return RunReport(issues=(SyncIssue("identity-mismatch"),))
    pinned = tstate.trusted_peers.get(peer_id)
    if pinned is None or not _matches(entry, pinned):
        return RunReport(issues=(SyncIssue("peer-mismatch", peer_id),))
    target = endpoint if endpoint is not None else peer_endpoint(state, peer_id)
    if target is None:
        return RunReport(issues=(SyncIssue("no-endpoint", peer_id),))

    def call(message: Mapping[str, Any], *, retry: bool = True) -> dict[str, Any]:
        """One request; a chunk request (*retry*) is sent again once if the peer never answered.

        ``PeerNotAnswering`` means nothing was sent, so repeating is safe.  It
        covers the peer's listener still busy with the previous chunk's handler.
        The first request is repeated only when the connection was made and then
        dropped (a listener refusing a slot); a peer that cannot be reached at all
        is reported at once.
        """
        try:
            raw = transport.request(target, encode_message(message), peer_id=peer_id, timeout=timeout)
        except PeerNotAnswering as exc:
            if not retry and not exc.connected:
                raise
            time.sleep(CHUNK_RETRY_DELAY)
            raw = transport.request(target, encode_message(message), peer_id=peer_id, timeout=timeout)
        return parse_message(raw)

    try:
        pre_issues: tuple[SyncIssue, ...] = ()
        if not licence_only:
            try:
                early = _before_view(call, session, lease, state, peer_id, transport=transport)
            except PeerNotAnswering as exc:
                if not exc.closed_by_peer:
                    raise
                return RunReport(issues=(SyncIssue("not-accepted", f"{peer_id}: {exc}"),))
            if isinstance(early, RunReport):
                return early
            pre_issues = early
            reloaded = load_sync_state(session)
            if reloaded is None:
                return RunReport(issues=(*pre_issues, SyncIssue("not-joined")))
            state = reloaded
        if licence_only:
            own: tuple[Any, ...] = ()  # publishes nothing
            inline = False
        else:
            try:
                local = local_view(session, lease, device_id=state.device_id, now=now,
                                   collections=peer_id in state.collection_peers, icons=peer_id in state.icon_peers)
            except BridgeError as exc:
                return RunReport(issues=(SyncIssue("local-data", str(exc)),))
            own = publishable(tuple(local[k] for k in sorted(local)), documents=peer_id in state.attachment_peers,
                              heir=peer_id in state.heir_peers)
            inline = peer_id in state.witness_peers and session_generation(session) is not None
        first, out = _prepare_view(session, lease, own, now, inline=inline)
        try:
            reply = call(first, retry=False)  # an unreachable peer is reported at once
            if reply == {"type": "error", "reason": BUSY_REASON}:
                return RunReport()  # the peer's own exchange with this device is in flight: the next run goes ahead
            if not licence_only:  # removal v2: the peer's epoch, and the key handover (LAN_SYNC_V3.md section 7)
                handover = initiator_handover(call, session, lease, state, peer_id, reply, transport=transport)
                if handover is not None:
                    return dataclasses.replace(handover, issues=(*pre_issues, *handover.issues))
        except PeerNotAnswering as exc:
            if not exc.closed_by_peer:
                raise
            # Connected, hello sent, closed without a reply even on the retry: the host no
            # longer accepts this device (it removed it, or left or reset sync).
            return RunReport(issues=(SyncIssue("not-accepted", f"{peer_id}: {exc}"),))
        if out is not None:
            for seq in range(1, len(out.parts)):
                if reply != {"type": "ack", "transfer": out.transfer, "seq": seq - 1}:
                    return _refused(session, lease, reply, peer_id, inline)
                reply = call(_view_message(out.gk, out.transfer, seq, out.parts, out.size))
            if not licence_only and reply.get("type") == "view" and reply["group_id"] == state.group_id:
                note_peer_epoch(session, lease, peer_id, reply["epoch"])  # the peer's view came after the chunks
        view = _receive_reply_view(call, reply, state, peer_id, now)
        if isinstance(view, SyncIssue):
            if view.kind == "key-mismatch":
                return RunReport(issues=(*pre_issues, SyncIssue("key-mismatch", peer_id)))
            if inline and reply.get("type") == "error":
                return _refused(session, lease, reply, peer_id, inline)
            return RunReport(issues=(*pre_issues, view))
        if licence_only:
            _check_lease(session, lease)
            return RunReport(licenses=licenses_in_views([view]))
        file_issues = _fetch_blobs(call, session, lease, peer_id, view)
        _probe_heir(call, session, lease, peer_id)
    except LanSyncError as exc:
        return RunReport(issues=(SyncIssue("bad-reply" if exc.reason == "bad-message" else exc.reason,
                                           str(exc)),))
    except PeerVersionMismatch as exc:
        # Never a fallback to the older protocol: the user updates the older device.
        return RunReport(issues=(SyncIssue("peer-update-needed" if exc.peer_older else "lan-update-needed",
                                           f"{peer_id}: {exc}"),))
    except (TransportError, SyncStateError, OSError) as exc:
        return RunReport(issues=(SyncIssue("unreachable", f"{type(exc).__name__}: {exc}"),))

    report = run_merge(session, lease, device_id=state.device_id, views=[view], now=now,
                       collections=peer_id in state.collection_peers, icons=peer_id in state.icon_peers)
    note_peer_synced(session, lease, peer_id, report, now)
    report = dataclasses.replace(report, issues=(*pre_issues, *file_issues, *report.issues))
    extra: tuple[SyncIssue, ...] = ()
    _exchange_names(call, session, lease, state.device_id, peer_id, own_name)
    if inline:
        mem = witness_memory.memory(session, state.group_id, state.device_id)
        if mem is not None:
            mem.refusals.pop(peer_id, None)  # a format-2 exchange went through
    obs = observation(view)
    if obs is not None:
        extra = apply_witness(session, lease, [obs])
    elif not inline:
        extra = _exchange_witness(call, session, lease, peer_id, now)
    return dataclasses.replace(report, issues=(*report.issues, *extra), wrote=True)


def _before_view(call: Callable[..., dict[str, Any]], session: Any, lease: Any, state: SyncGroupState,
                 peer_id: str, *, transport: Any) -> RunReport | tuple[SyncIssue, ...]:
    """Removal v2, before the view: ``features`` when due (a change of ``collection_peers`` also changes
    the view this device builds next), then the ``removals`` exchange with a peer in ``rekey_peers``.

    The report that ends the run (``busy``; this device or the peer removed), else the merge reports.
    The first request is sent once; its ``PeerNotAnswering`` and other errors propagate.
    """
    first = True
    if features_due(state, peer_id):
        reply = _exchange_features(call, session, lease, peer_id, first=True)
        if reply == {"type": "error", "reason": BUSY_REASON}:
            return RunReport()
        first = False
    return exchange_removals(call, session, lease, peer_id, transport=transport, first=first)


#: Consecutive ``bad-view`` refusals of a format-2 view that drop a peer's format-2 support.
FORMAT_REFUSALS_TO_DROP = 2


def _refused(session: Any, lease: Any, reply: Mapping[str, Any], peer_id: str, inline: bool) -> RunReport:
    """A refused exchange; repeated ``bad-view`` refusals of a format-2 view drop the peer's support.

    The refusal carries no detail (an older app answers ``bad-view`` for any view it cannot
    read), so a single one may be a damaged transfer: only ``FORMAT_REFUSALS_TO_DROP`` in a
    row (no successful format-2 exchange in between) count as "the peer went back to an older app".
    """
    if inline and reply.get("type") == "error" and reply.get("reason") == "bad-view":
        state = load_sync_state(session)
        mem = witness_memory.memory(session, state.group_id, state.device_id) if state is not None else None
        count = FORMAT_REFUSALS_TO_DROP
        if mem is not None:
            count = mem.refusals[peer_id] = mem.refusals.get(peer_id, 0) + 1
        if count >= FORMAT_REFUSALS_TO_DROP:
            if mem is not None:
                mem.refusals.pop(peer_id, None)
            apply_witness(session, lease, [], drop_capable=peer_id)
    return RunReport(issues=(_reply_issue(reply),))


def _exchange_witness(call: Callable[..., dict[str, Any]], session: Any, lease: Any, peer_id: str,
                      now: int) -> tuple[SyncIssue, ...]:
    """Send this device's witness after a format-1 exchange; check the peer's answer.

    A peer from before 2026-10-29 answers ``bad-message``, a lost connection gives nothing: both
    are silent (the views were merged already; the next exchange tries again).
    """
    _check_lease(session, lease)
    state = load_sync_state(session)
    if state is None:
        return ()
    raw = witness_file(session, state, now)
    if raw is None:
        return ()
    try:
        reply = call(_witness_message(state, raw))
    except (LanSyncError, TransportError, SyncStateError, OSError):
        return ()
    if reply.get("type") != "witness":
        return ()
    obs = _open_witness(state, peer_id, reply)
    if isinstance(obs, SyncIssue):
        return (obs,)
    return apply_witness(session, lease, [obs])


def _receive_reply_view(call: Callable[[Mapping[str, Any]], dict[str, Any]], reply: dict[str, Any],
                        state: SyncGroupState, peer_id: str, now: int) -> View | SyncIssue:
    if reply.get("type") != "view":
        return _reply_issue(reply)
    if reply["group_id"] != state.group_id:
        return SyncIssue("group-mismatch", peer_id)
    if reply["epoch"] != state.epoch:
        return SyncIssue("epoch-behind" if reply["epoch"] > state.epoch else "peer-epoch-behind", peer_id)
    inbox = LanInbox()
    raw = _receive_chunk(inbox, peer_id, reply, now)
    transfer = reply["transfer"]
    while raw is None:
        seq = len(inbox.incoming[peer_id].parts)
        nxt = call({"type": "next", "transfer": transfer, "seq": seq})
        if nxt.get("type") != "view" or nxt["transfer"] != transfer or nxt["seq"] != seq:
            return _reply_issue(nxt) if nxt.get("type") != "view" else SyncIssue("bad-reply", "chunk order")
        if nxt["group_id"] != state.group_id or nxt["epoch"] != state.epoch:
            return SyncIssue("bad-reply", "chunk group")
        raw = _receive_chunk(inbox, peer_id, nxt, now)
    try:
        return decode_view(_group_key(state), raw, expected_device_id=peer_id)
    except SyncFormatError as exc:
        if exc.reason == "auth-failed" and peer_id in state.rekey_peers:
            return SyncIssue("key-mismatch", peer_id)  # removal v2: the same epoch under another key
        kind = "device-mismatch" if exc.reason == "device-mismatch" else "bad-peer-data"
        return SyncIssue(kind, f"{peer_id}: {exc.reason}")


__all__ = [
    "ACCEPT_TIMEOUT_SECONDS", "CHUNK_BYTES", "CHUNK_LIMIT", "ENROLL_REPLY_SECONDS", "ERROR_REASONS", "MAX_CHUNKS",
    "MAX_TRANSFERS", "MAX_VIEW_BYTES", "LanInbox", "LanResponder", "LanSyncError", "PendingEnrollment", "RunReport", "begin_pairing", "create_lan_group", "encode_message", "enroll_from_qr",
    "MAX_WITNESS_BYTES", "LAN_GENERATION_SLACK", "FORMAT_REFUSALS_TO_DROP", "apply_witness", "flush_witness",
    "witness_file",
    "parse_message", "peer_endpoint", "peer_entry", "peer_from_entry", "peer_to_entry", "remove_lan_peer", "save_peer_endpoint", "refind_from_qr",
    "serve_request", "split_view", "sync_with", "transport_state",
]
