"""Wi-Fi peers, endpoints, group state, pairing and enrolment (re-exported by lan_sync)."""
from __future__ import annotations

import base64
import contextlib
import dataclasses
import hmac
import ipaddress
import secrets
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any, cast

from localvault.module_lookup import ModuleLookup

from . import removal_records
from .engine import is_valid_id
from .lan_address import is_lan_address
from .lan_sync_protocol import (
    DECLINED_MESSAGE,
    ENROLL_REPLY_SECONDS,
    HELLO_COUNTER_BLOCK,
    PAIR_AGAIN_MESSAGE,
    USED_OR_EXPIRED_MESSAGE,
    LanSyncError,
    _check_install,
)
from .pairing import (
    DEFAULT_ENROLL_NAME,
    PAIRING_TTL_SECONDS,
    DeviceIdentity,
    EnrollmentRefused,
    PairedDevice,
    PairingError,
    PairingExpired,
    PairingOffer,
    build_enrollment_request,
    create_pairing_offer,
    enrollment_transcript,
    open_enrollment_reply,
    open_enrollment_reveal,
    parse_qr_payload,
    verification_code,
)
from .runner import RunReport
from .state import SyncState, SyncStateError
from .transport import (
    TRANSPORT_VERSION,
    LANEndpoint,
    SyncTransport,
    TransportError,
)
from .vault_bridge import (
    MAX_LAN_PEERS,
    SyncGroupState,
    _check_lease,
    drop_kept_identity,
    kept_identity_for,
    save_rejoined_state,
)

if TYPE_CHECKING:
    from . import lan_sync as _lan
else:  # looked up on lan_sync when used, so a monkeypatched lan_sync.<name> reaches this code
    _lan = ModuleLookup("localvault.sync.lan_sync")


# --- stored LAN peers ---------------------------------------------------------------------------


def peer_to_entry(peer: PairedDevice, *, endpoint: LANEndpoint | tuple[str, int] | None = None,
                  name: str | None = None, sealed: bool = False) -> dict[str, Any]:
    """The ``SyncGroupState.lan_peers`` entry for *peer* (``endpoint`` None: the peer always initiates).

    *name* is the name the device gave when it enrolled (display only, not authenticated by a key).
    *sealed* stores ``"hello": 3``: the peer speaks the sealed hello, so its clear-text hello is
    refused (the downgrade pin, ``SyncState.sealed_peers``).
    """
    if isinstance(endpoint, tuple):
        endpoint = LANEndpoint(*endpoint)
    where = None if endpoint is None else {"host": endpoint.host, "port": endpoint.port}
    entry = {**peer.to_dict(), "endpoint": where}
    if name is not None:
        entry["name"] = name
    if sealed:
        entry["hello"] = TRANSPORT_VERSION
    return entry


#: Fields of a ``lan_peers`` entry that are not part of the ``PairedDevice`` record (``seen_epoch``: the epoch
#: of the last view received from the peer, removal v2, ``lan_sync_removal``).
_ENTRY_EXTRAS = frozenset({"endpoint", "name", "hello", "seen_epoch"})


def _entry_sealed(entry: Mapping[str, Any]) -> bool:
    """The entry pins its peer to the sealed hello (``"hello"`` is an integer of at least 3)."""
    hello = entry.get("hello")
    return type(hello) is int and hello >= TRANSPORT_VERSION


def peer_from_entry(entry: Mapping[str, Any]) -> PairedDevice:
    if not isinstance(entry, Mapping):
        raise LanSyncError("bad-peer", "stored LAN peer is malformed")
    try:
        return PairedDevice.from_dict({k: v for k, v in entry.items() if k not in _ENTRY_EXTRAS})
    except PairingError as exc:
        raise LanSyncError("bad-peer", str(exc)) from exc


def peer_entry(state: SyncGroupState, device_id: str) -> dict[str, Any] | None:
    """The stored entry for *device_id*, or None when this vault does not list it."""
    for entry in state.lan_peers:
        if entry.get("device_id") == device_id:
            return dict(entry)
    return None


def peer_endpoint(state: SyncGroupState, device_id: str) -> LANEndpoint | None:
    """The stored listening endpoint of a peer, or None (unknown peer, or one that never listens)."""
    entry = peer_entry(state, device_id)
    where = entry.get("endpoint") if entry is not None else None
    if not isinstance(where, Mapping):
        return None
    try:
        return LANEndpoint(cast(str, where.get("host")), cast(int, where.get("port")))  # validated by LANEndpoint
    except TransportError:
        return None


def _matches(entry: Mapping[str, Any] | None, peer: PairedDevice) -> bool:
    """The stored entry pins the same key as the transport's record for *peer*."""
    return (entry is not None and entry.get("fingerprint") == peer.fingerprint
            and entry.get("signing_public") == base64.b64encode(peer.signing_public).decode("ascii")
            and entry.get("group_id") == peer.group_id)


def _with_peer(state: SyncGroupState, entry: Mapping[str, Any]) -> SyncGroupState:
    others = [p for p in state.lan_peers if p.get("device_id") != entry["device_id"]]
    if len(others) >= MAX_LAN_PEERS:
        raise LanSyncError("too-many-peers", f"at most {MAX_LAN_PEERS} LAN peers")
    return dataclasses.replace(state, lan_peers=(*others, dict(entry)))


def save_peer_endpoint(session: Any, lease: Any, device_id: str, endpoint: LANEndpoint, *,
                       install_id: str) -> bool:
    """Store *endpoint* as the listening address of the paired *device_id*; whether it changed.

    Call it only after an authenticated exchange with *device_id* at *endpoint* completed (the
    discovery client) or after a QR of that same device was checked (:func:`refind_from_qr`):
    the address is a hint, identity stays the pinned keys.  A LAN address only.
    """
    if not isinstance(endpoint, LANEndpoint):
        raise LanSyncError("bad-offer", "a validated LAN endpoint is required")
    try:
        lan_ok = is_lan_address(ipaddress.ip_address(endpoint.host))
    except ValueError:
        lan_ok = False
    if not lan_ok:
        raise LanSyncError("bad-offer", "only a local network address is stored")
    state = _joined_state(session, lease, _check_install(install_id))
    entry = peer_entry(state, device_id)
    if entry is None or entry.get("revoked") is True:
        return False
    where = {"host": endpoint.host, "port": endpoint.port}
    if entry.get("endpoint") == where:
        return False
    entry["endpoint"] = where
    _check_lease(session, lease)
    _lan.save_sync_state(session, _with_peer(state, entry))
    return True


def refind_from_qr(qr: str | Mapping[str, Any], session: Any, lease: Any, *, install_id: str,
                   now: float | None = None) -> str:
    """"Find again": take only the address from a QR of an ALREADY paired host; its device id.

    The offer must name this vault's group and the pinned device, with the same signing and
    exchange keys and certificate fingerprint as pinned; anything else is refused with
    ``LanSyncError("not-this-device")``.  Nothing is enrolled and no secret of the offer is used.
    """
    _check_install(install_id)
    _check_lease(session, lease)
    state = _lan.load_sync_state(session)
    if state is None:
        raise LanSyncError("not-joined", "this PC is not in a sync group")
    try:
        bundle = parse_qr_payload(qr) if isinstance(qr, str) else qr
        offer = PairingOffer.from_bundle_dict(bundle)
    except PairingError as exc:
        raise LanSyncError("bad-offer", str(exc)) from exc
    if offer.expires_at < int(time.time() if now is None else now):
        raise LanSyncError("offer-used-or-expired", USED_OR_EXPIRED_MESSAGE)
    entry = peer_entry(state, offer.inviter_device_id)

    def same(pinned: Any, offered: str) -> bool:
        return isinstance(pinned, str) and hmac.compare_digest(pinned.encode("utf-8"), offered.encode("utf-8"))

    if (entry is None or entry.get("revoked") is True or offer.group_id != state.group_id
            or entry.get("group_id") != state.group_id
            # Every pinned key must match, compared in constant time (``&`` so no early exit).
            or not (same(entry.get("signing_public"), base64.b64encode(offer.inviter_signing_public).decode("ascii"))
                    & same(entry.get("exchange_public"),
                           base64.b64encode(offer.inviter_exchange_public).decode("ascii"))
                    & same(entry.get("fingerprint"), offer.certificate_fingerprint))):
        raise LanSyncError("not-this-device", "This code is from a device this PC is not paired with.")
    save_peer_endpoint(session, lease, offer.inviter_device_id,
                       LANEndpoint(offer.endpoint_host, offer.endpoint_port), install_id=install_id)
    return offer.inviter_device_id


def remove_lan_peer(session: Any, lease: Any, device_id: str, *, install_id: str,
                    transport: SyncTransport | None = None, key_known: bool = True) -> bool:
    """Revoke a LAN peer (at once on a running *transport*); returns whether it was listed and not revoked yet.

    The entry stays listed with ``"revoked": true`` (keys, name and address kept, like the iPhone,
    Mac and Android ``LanPeers.revoking``), so its id stays reserved after a restart: a hello of
    it is refused and it can never pair again under that id (only under a new one).  It is not
    shown, dialled or counted as a device, but still counts against ``MAX_LAN_PEERS``.
    The peer keeps the key it already has; rotate the group (cloud folder) to cut it off.
    Removing a listed peer sets ``SyncGroupState.lan_removed`` (until the next key
    change), so a cloud folder added later gets a fresh key instead of this one
    (``folder_transport.add_folder_to_group``, audit M9).  *key_known* False (a plain removal
    with a removal record, :func:`drop_lan_peers`) leaves ``lan_removed`` as it is.
    """
    state = _joined_state(session, lease, _check_install(install_id))
    tstate = getattr(transport, "state", None)
    if (isinstance(tstate, SyncState) and isinstance(device_id, str) and device_id
            and not removal_records.plainly_removed(state, device_id)):
        tstate.revoke_peer(device_id)  # a plainly removed peer stays trusted to learn its removal (``_serve``)
    entry = peer_entry(state, device_id)
    if entry is None or entry.get("revoked") is True:
        return False  # not listed, or already revoked (lan_removed is not set again after a key change)
    entry["revoked"] = True
    peers = tuple(entry if p.get("device_id") == device_id else p for p in state.lan_peers)
    _check_lease(session, lease)
    _lan.save_sync_state(session, dataclasses.replace(state, lan_peers=peers,
                                                      lan_removed=True if key_known else state.lan_removed,
                                                      heir_peers=tuple(p for p in state.heir_peers if p != device_id),
                                                      icon_peers=tuple(p for p in state.icon_peers if p != device_id)))
    return True


def drop_lan_peers(session: Any, lease: Any, remove: Iterable[str], *, install_id: str,
                   transport: SyncTransport | None = None, now: int | None = None,
                   key_known: bool = False) -> RunReport:
    """Plain removal of Wi-Fi peers (no key change): a signed ``drop`` removal record for each, then revoke.

    A record (``removal_records.make_record``, kind ``drop``, this epoch, signed by this device) is made
    only for an id that has none yet (the first record per device wins, e.g. one ``drop_folder_members``
    wrote); the records are applied (``apply_records``) and each id is revoked with
    ``remove_lan_peer(..., key_known=False)`` (also on a running *transport*), so ``lan_removed`` is not
    set.  The records reach the other devices in the ``removals`` exchange.  Refuses
    ``cannot-remove-self`` and ``not-member`` (an id neither listed in ``lan_peers`` nor named by a
    record), and ``removal-records-full`` (a record this device would not keep itself:
    ``removal_records.MAX_PER_SIGNER`` or ``MAX_RECORDS`` reached), before anything is written.
    *key_known* (a lost device that keeps the group key): ``lan_removed`` is set in the same save when an
    id was a listed, unrevoked peer, so a cloud folder added later gets a fresh key (audit M9).
    """
    state = _joined_state(session, lease, _check_install(install_id))
    ids = list(dict.fromkeys(remove))
    have = removal_records.removed_device_ids(state)
    listed = {p.get("device_id") for p in state.lan_peers}
    for dev in ids:
        if dev == state.device_id:
            raise LanSyncError("cannot-remove-self", "this device cannot remove itself")
        if not isinstance(dev, str) or not is_valid_id(dev) or (dev not in listed and dev not in have):
            raise LanSyncError("not-member", str(dev))
    identity = state.identity()
    issued = int(time.time()) if now is None else now
    records = [removal_records.make_record(identity.signing_key, kind="drop", group_id=state.group_id,
                                           device_id=dev, epoch=state.epoch, signer=state.device_id, now=issued)
               for dev in ids if dev not in have]
    new_state, accepted = removal_records.apply_records(state, records, self_id=state.device_id)
    if not {dev for dev in ids if dev not in have} <= removal_records.removed_device_ids(new_state):
        raise LanSyncError("removal-records-full", "this device cannot remove more devices")  # review M1
    live = {p.get("device_id") for p in state.lan_peers if p.get("revoked") is not True}
    if key_known and live & set(ids):
        new_state = dataclasses.replace(new_state, lan_removed=True)
    wrote = False
    if accepted or new_state.lan_removed != state.lan_removed:
        _check_lease(session, lease)
        wrote = _lan.save_sync_state(session, new_state) is not False
    for dev in ids:
        wrote = remove_lan_peer(session, lease, dev, install_id=install_id, transport=transport,
                                key_known=False) or wrote
    return RunReport(wrote=wrote)


def _clock_us() -> int:
    return time.time_ns() // 1000


def transport_state(state: SyncGroupState, session: Any, lease: Any, *,
                    clock: Callable[[], int] | None = None,
                    gate: Callable[[], contextlib.AbstractContextManager[Any]] | None = None) -> SyncState:
    """An enabled transport state for this vault's identity and stored, unrevoked LAN peers.

    Session-hello counters come from ``SyncGroupState.hello_counter`` in blocks of
    ``HELLO_COUNTER_BLOCK``: a new block starts at ``max(persisted + 1, clock in
    microseconds)``, its last value is saved before any of it is used, and the
    rest is handed out from memory.  Counters therefore strictly increase across
    restarts and clock changes, with one vault save per block.

    *gate* (the sync service's ``SyncGate.hold``) is entered only for a block
    refill, the one step that reads and writes the vault; counters handed out
    from memory do not wait for it.  Order: gate, then this source's own lock.

    Peers whose entry carries ``"hello": 3`` start pinned to the sealed hello
    (``SyncState.sealed_peers``); a peer pinned later is saved the same way,
    inside *gate* (``SyncState.on_sealed``).
    """
    result = SyncState(identity=state.identity(), group_id=state.group_id,
                       sealed_peers={e["device_id"] for e in state.lan_peers
                                     if _entry_sealed(e) and isinstance(e.get("device_id"), str)})
    result.enable()
    for entry in state.lan_peers:
        peer = peer_from_entry(entry)
        if peer.group_id == state.group_id and removal_records.plainly_removed(state, peer.device_id):
            # Removed with a ``drop`` record: its hello is still accepted, and the responder answers only
            # ``features`` and ``removals``, so it learns that it was removed (``lan_sync_serve._serve``).
            result.trust_peer(dataclasses.replace(peer, revoked=False))
        elif peer.revoked:
            result.revoke_peer(peer.device_id)  # removed (``remove_lan_peer``): refused after a restart too
        elif peer.group_id == state.group_id:
            result.trust_peer(peer)
    now_us = clock or _clock_us
    device_id = state.device_id
    block = {"next": 1, "last": 0}
    lock = threading.Lock()

    def take() -> int | None:
        if block["next"] > block["last"]:
            return None
        counter = block["next"]
        block["next"] += 1
        return counter

    def next_hello() -> int:
        with lock:
            counter = take()
        if counter is not None:
            return counter
        with gate() if gate is not None else contextlib.nullcontext(), lock:
            counter = take()  # another thread may have refilled meanwhile
            if counter is not None:
                return counter
            _check_lease(session, lease)
            current = _lan.load_sync_state(session)
            if current is None or current.device_id != device_id:
                raise SyncStateError("The sync group of this vault changed")
            start = max(current.hello_counter + 1, int(now_us()), block["last"] + 1)
            last = start + HELLO_COUNTER_BLOCK - 1
            _lan.save_sync_state(session, dataclasses.replace(current, hello_counter=last))
            block["next"], block["last"] = start, last
            return cast(int, take())  # just refilled

    def save_sealed(peer_id: str) -> None:
        with gate() if gate is not None else contextlib.nullcontext():
            _check_lease(session, lease)
            current = _lan.load_sync_state(session)
            if current is None or current.device_id != device_id:
                raise SyncStateError("The sync group of this vault changed")
            entry = peer_entry(current, peer_id)
            if entry is None or _entry_sealed(entry):
                return
            entry["hello"] = TRANSPORT_VERSION
            _lan.save_sync_state(session, _with_peer(current, entry))

    result.counter_source = next_hello
    result.on_sealed = save_sealed
    return result


# --- group and enrollment steps ------------------------------------------------------------------


def _joined_state(session: Any, lease: Any, install_id: str) -> SyncGroupState:
    _check_lease(session, lease)
    state = _lan.load_sync_state(session)
    if state is None:
        raise LanSyncError("not-joined", "this vault is not in a sync group")
    if state.install_id != install_id:
        raise LanSyncError("rejoin-required", "this vault was joined on another installation")
    return state


def create_lan_group(session: Any, lease: Any, *, install_id: str) -> SyncGroupState:
    """Start a new group for LAN sync with this vault as its only device."""
    _check_install(install_id)
    _check_lease(session, lease)
    if _lan.load_sync_state(session) is not None:
        raise LanSyncError("already-joined", "leave the current sync group first")
    identity = DeviceIdentity.generate()
    state = SyncGroupState(str(uuid.uuid4()), 1, secrets.token_bytes(32), identity.protected_dict(),
                           install_id=install_id)
    _lan.save_sync_state(session, state)
    return state


def begin_pairing(session: Any, lease: Any, host: str, port: int, *, install_id: str,
                  now: float | None = None, ttl_seconds: int = PAIRING_TTL_SECONDS) -> PairingOffer:
    """Create the offer this device shows as a QR code; *host*/*port* is its LAN listener."""
    state = _joined_state(session, lease, _check_install(install_id))
    return create_pairing_offer(state.identity(), state.group_id, host, port,
                                now=time.time() if now is None else now, ttl_seconds=ttl_seconds)


def enroll_from_qr(qr: str | Mapping[str, Any], session: Any, lease: Any, *, install_id: str,
                   endpoint: LANEndpoint | None = None, now: float | None = None,
                   timeout: float | None = None, transport: SyncTransport | None = None,
                   name: str = DEFAULT_ENROLL_NAME,
                   on_code: Callable[[str], None] | None = None) -> SyncGroupState:
    """New-device side: enroll with a scanned offer and store the delivered group.

    *endpoint* is this device's own listening endpoint, if it has one (a phone
    passes None and always initiates).  *name* is shown on the inviting device's
    Accept prompt; *on_code* receives the 6-digit verification code (show it: the
    inviting device shows the same code next to Accept).  For a version-2 offer
    the code is known only once the inviting device has sent the reveal that
    matches the QR's commitment (after this request verified there); a reply
    without that reveal is refused.  For a version-1 offer (an older inviting
    device) it is called before the request is sent.  *timeout* defaults to ``ENROLL_REPLY_SECONDS``.  Raises
    ``LanSyncError`` with reason ``already-joined``, ``bad-offer``,
    ``unreachable``, ``offer-used-or-expired`` (message
    ``USED_OR_EXPIRED_MESSAGE``), ``too-many-peers``, ``declined``,
    ``update-needed``, ``refused`` or ``pair-again``.

    A vault that left the offer's group on this installation pairs with its kept identity
    (``vault_bridge.KeptIdentity``) and continues its counters; the kept identity is dropped once
    the pairing succeeds, or when the inviting device answers with the plain refusal (a released
    build refuses every id it knows): ``pair-again`` (``PAIR_AGAIN_MESSAGE``), and the next pairing
    uses a new identity.
    """
    _check_install(install_id)
    _check_lease(session, lease)
    if _lan.load_sync_state(session) is not None:
        raise LanSyncError("already-joined", "leave the current sync group first")
    try:
        bundle = parse_qr_payload(qr) if isinstance(qr, str) else qr
        offer = PairingOffer.from_bundle_dict(bundle)
    except PairingError as exc:
        raise LanSyncError("bad-offer", str(exc)) from exc
    when = time.time() if now is None else now
    # Pairing again into the group this vault left reuses its kept identity (rule 3), so the other
    # device keeps one entry for it; any other group gets a new identity and leaves the kept one alone.
    kept = kept_identity_for(session, offer.group_id, install_id)
    if kept is not None and kept.device_id == offer.inviter_device_id:
        kept = None  # never pair with ourselves under one id
    identity = kept.identity() if kept is not None else DeviceIdentity.generate()
    own = None if endpoint is None else (endpoint.host, endpoint.port)
    try:
        request = build_enrollment_request(offer, identity, endpoint=own, name=name, now=when)
    except PairingExpired as exc:
        raise LanSyncError("offer-used-or-expired", USED_OR_EXPIRED_MESSAGE) from exc
    except PairingError as exc:
        raise LanSyncError("bad-offer", str(exc)) from exc
    pinned = enrollment_transcript(offer, identity.device_id, identity.signing_public_key,
                                   identity.exchange_public_key, own, name)
    revealed: list[bytes] = []

    def on_reveal(frame: bytes) -> None:
        if revealed:
            raise PairingError("A second reveal frame")
        reveal = open_enrollment_reveal(offer, frame)  # must match the QR's commitment
        revealed.append(reveal)
        if on_code is not None:
            on_code(verification_code(pinned, reveal))

    if offer.commit is None and on_code is not None:
        on_code(verification_code(pinned))
    sender = transport if transport is not None else SyncTransport()
    try:
        reply = sender.enroll(LANEndpoint(offer.endpoint_host, offer.endpoint_port), request,
                              timeout=ENROLL_REPLY_SECONDS if timeout is None else timeout,
                              **({} if offer.commit is None else {"on_interim": on_reveal}))
    except (TransportError, OSError) as exc:
        raise LanSyncError("unreachable", f"{type(exc).__name__}: {exc}") from exc
    except PairingError as exc:
        raise LanSyncError("refused", str(exc)) from exc
    try:
        group_id, epoch, key = open_enrollment_reply(offer, identity, reply, endpoint=own, name=name,
                                                     reveal=revealed[0] if revealed else None)
    except EnrollmentRefused as exc:
        if exc.reason == "used-or-expired":
            raise LanSyncError("offer-used-or-expired", USED_OR_EXPIRED_MESSAGE) from exc
        if exc.reason == "full":
            raise LanSyncError("too-many-peers", "The other device already has the most paired devices.") from exc
        if exc.reason == "declined":
            raise LanSyncError("declined", DECLINED_MESSAGE) from exc
        if exc.reason == "update-needed":
            raise LanSyncError("update-needed", "Update LocalGateKeys on this device to pair with the other one.") from exc
        if kept is not None:
            # A host on a released build refuses every id it already knows with the plain refusal
            # (rule 5): forget the kept identity, so the next pairing uses a new one as before.
            _check_lease(session, lease)
            drop_kept_identity(session)
            raise LanSyncError("pair-again", PAIR_AGAIN_MESSAGE) from exc
        raise LanSyncError("refused", str(exc)) from exc
    except PairingError as exc:
        raise LanSyncError("refused", str(exc)) from exc
    inviter = PairedDevice(offer.inviter_device_id, offer.group_id, offer.inviter_signing_public,
                           offer.inviter_exchange_public, offer.certificate_fingerprint, when,
                           identity.sign(pinned))
    # A version-2 offer comes from a build that speaks the sealed hello: pin it at once.
    state = SyncGroupState(group_id, epoch, key, identity.protected_dict(), install_id=install_id,
                           lan_peers=(peer_to_entry(inviter, endpoint=offer.endpoint,
                                                    sealed=offer.commit is not None),))
    if kept is not None:
        # The other devices refuse a hello (or folder file) of this id whose counter is not above
        # the last one they accepted: continue the kept counters, never restart them lower.
        state = kept.continue_counters(state)
    _check_lease(session, lease)
    if _lan.load_sync_state(session) is not None:
        raise LanSyncError("already-joined", "the vault joined a group meanwhile")
    # A pairing into the kept group drops the kept identity: it is the live identity again.
    save_rejoined_state(session, state, drop_kept=kept is not None)
    return state
