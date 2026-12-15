"""The Wi-Fi responder, pending enrolments and peer exchanges (re-exported by lan_sync)."""
from __future__ import annotations

import contextlib
import dataclasses
import hmac
import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from localvault.module_lookup import ModuleLookup

from . import removal_records
from .lan_sync_peers import _joined_state, _with_peer, peer_from_entry, peer_to_entry
from .lan_sync_protocol import (
    _REPLY_ISSUES,
    ACCEPT_TIMEOUT_SECONDS,
    MAX_KEPT_LICENSES,
    LanSyncError,
    _check_install,
    _no_duplicate_keys,
    _reject_constant,
)
from .lan_sync_serve import LanInbox, encode_reply
from .pairing import (
    DEFAULT_ENROLL_NAME,
    ENROLL_REQUEST_MAGIC,
    MAX_ENROLL_BYTES,
    EnrollmentFull,
    EnrollmentOutdated,
    EnrollmentRequest,
    PairedDevice,
    PairingError,
    PairingExpired,
    PairingOffer,
    PairingReplayError,
    PairingSession,
    enrollment_refusal,
    enrollment_reveal,
    seal_enrollment_reply,
)
from .runner import RunReport, SyncIssue
from .state import SyncState
from .transport import (
    LANEndpoint,
    SyncTransport,
)
from .vault_bridge import (
    MAX_LAN_PEERS,
    SyncGroupState,
    _check_lease,
)

if TYPE_CHECKING:
    from . import lan_sync as _lan
else:  # looked up on lan_sync when used, so a monkeypatched lan_sync.<name> reaches this code
    _lan = ModuleLookup("localvault.sync.lan_sync")


#: How long after an offer expires a late enrollment still gets a clear refusal.
ENROLL_GRACE_SECONDS = 600


def _outer_offer_id(raw: object) -> str | None:
    """The plain ``offer_id`` of an enrollment request (``pairing.build_enrollment_request``), or None."""
    if (not isinstance(raw, bytes) or len(raw) > MAX_ENROLL_BYTES
            or not raw.startswith(ENROLL_REQUEST_MAGIC)):
        return None
    try:
        outer = json.loads(raw[len(ENROLL_REQUEST_MAGIC):].decode("utf-8"),
                           object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(outer, dict) or set(outer) != {"offer_id", "eph", "nonce", "ct"}:
        return None
    offer_id = outer["offer_id"]
    return offer_id if isinstance(offer_id, str) else None


@dataclass
class PendingEnrollment:
    """A verified enrollment request waiting for the user's Accept or Decline on the inviting device.

    ``name`` and ``code`` are what the screen shows (the new device shows the same
    code); ``deadline`` is the ``time.monotonic()`` at which it declines on its own.
    """

    offer: PairingOffer
    peer: PairedDevice
    request: EnrollmentRequest
    deadline: float
    accepted: bool | None = None
    _event: threading.Event = field(default_factory=threading.Event, repr=False)

    @property
    def offer_id(self) -> str:
        return self.offer.offer_id

    @property
    def name(self) -> str:
        return self.request.name

    @property
    def code(self) -> str:
        return self.request.code

    @property
    def fingerprint(self) -> str:
        return self.peer.fingerprint

    def seconds_left(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def decide(self, accept: bool) -> bool:
        """Record the user's answer once; False when it was already decided (or timed out)."""
        if self._event.is_set():
            return False
        self.accepted = bool(accept)
        self._event.set()
        return True


class LanResponder:
    """Peer-aware transport handler: ``SyncTransport.set_peer_request_handler(responder)``.

    ``last_report`` is the report of the last request that merged or refused a
    view (issues such as ``epoch-behind`` or ``rejoin-required`` on this side).
    :meth:`start_enrollment` arms the transport for one QR enrollment; a verified
    request waits in ``pending`` for :meth:`decide` (Accept or Decline).

    An offer's lifetime is also measured on *monotonic* (seconds), so setting
    the wall clock back cannot extend it; :meth:`expire_enrollment` (called by
    the sync service's timers) drops an expired or used-up offer without waiting
    for another request and removes the handler after the grace period.
    """

    def __init__(self, session: Any, lease: Any, *, install_id: str,
                 clock: Callable[[], int] | None = None,
                 monotonic: Callable[[], float] | None = None,
                 accept_timeout: float = ACCEPT_TIMEOUT_SECONDS,
                 on_pending: Callable[[PendingEnrollment], None] | None = None) -> None:
        self.session = session
        self.lease = lease
        self.install_id = _check_install(install_id)
        self.clock = clock or (lambda: int(time.time()))
        self.monotonic = monotonic or time.monotonic
        self.inbox = LanInbox()
        self.last_report: RunReport | None = None
        self.pairing: PairingSession | None = None
        self.enrolled: PairedDevice | None = None
        #: Offer id of the last enrollment accepted (``enrolled``) and of the last one declined.
        self.enrolled_offer: str | None = None
        self.declined_offer: str | None = None
        self.pending: PendingEnrollment | None = None
        self.accept_timeout = float(accept_timeout)
        #: Called (on the transport thread) when a request starts waiting for Accept, e.g. to refresh the screen.
        self.on_pending = on_pending
        #: Called (on the transport thread) after a peer's request reached the merge step: a phone
        #: connects to this PC, so this is the only sign on this side that a sync with it happened.
        self.on_served: Callable[[RunReport], None] | None = None
        #: A free PC: serve views licence-only (``_serve``); set by ``service.LanAdapter``.
        self.licence_only = False
        #: This device's name, answered to a ``name`` message (the desktop's generic name by default); a
        #: callable is read on each reply (``service.LanAdapter`` passes the Settings name).
        self.own_name: str | Callable[[], str] = DEFAULT_ENROLL_NAME
        self._transport: SyncTransport | None = None
        self._deadline = 0.0  # monotonic expiry of the armed offer
        self._refuse_until = 0.0  # monotonic end of the "used up or expired" grace period

    def _own_name(self) -> str:
        """``own_name`` as text: a callable (the Settings name, read per reply) is called."""
        name = getattr(self, "own_name", DEFAULT_ENROLL_NAME)
        try:
            name = name() if callable(name) else name
        except Exception:  # noqa: BLE001 - a settings read never stops a sync reply
            name = DEFAULT_ENROLL_NAME
        return name if isinstance(name, str) and name else DEFAULT_ENROLL_NAME

    def __call__(self, peer: PairedDevice, request: bytes) -> bytes:
        reply, report = _lan._serve(self.session, self.lease, peer, request,
                               install_id=self.install_id, now=self.clock(), inbox=self.inbox,
                               licence_only=self.licence_only,
                               own_name=self._own_name())
        if report is not None:
            earlier = self.last_report
            if earlier is not None and earlier.licenses:
                # A licence-only PC stores nothing: keep licences already received until the next
                # run collects them, so a later refused request does not drop them.
                kept = (earlier.licenses + report.licenses)[-MAX_KEPT_LICENSES:]
                report = dataclasses.replace(report, licenses=kept)
            self.last_report = report
            on_served = self.on_served
            if report.own_states is not None and on_served is not None:
                with contextlib.suppress(Exception):  # the status update must not cost the peer its reply
                    on_served(report)
        return encode_reply(reply)

    # enrollment ------------------------------------------------------------------------------

    def start_enrollment(self, offer: PairingOffer, transport: SyncTransport) -> PairingSession:
        """Accept one enrollment for *offer* on *transport* (until success, 5 failures or expiry).

        The handler stays installed until ``ENROLL_GRACE_SECONDS`` after the offer
        expires so a late device gets a clear "used up or expired" refusal.
        """
        state = _joined_state(self.session, self.lease, self.install_id)
        if offer.group_id != state.group_id or offer.inviter_device_id != state.device_id:
            raise LanSyncError("not-our-offer", "the offer belongs to another group or device")
        self._decline_pending()
        self.pairing = PairingSession(offer, clock=self.clock)
        self.enrolled = None
        self.enrolled_offer = self.declined_offer = None
        self._transport = transport
        mono = self.monotonic()
        self._deadline = mono + max(0.0, float(offer.expires_at) - float(self.clock()))
        self._refuse_until = self._deadline + ENROLL_GRACE_SECONDS
        transport.set_enrollment_handler(self.enroll)
        return self.pairing

    def stop_enrollment(self) -> None:
        """Disarm the offer; a request waiting for Accept is declined."""
        self._decline_pending()
        if self._transport is not None:
            self._transport.set_enrollment_handler(None)
        self.pairing = None
        self._transport = None
        self._deadline = self._refuse_until = 0.0

    def _decline_pending(self) -> None:
        pending = self.pending
        if pending is not None:
            pending.decide(False)

    def decide(self, offer_id: str, accept: bool) -> bool:
        """The user's Accept (True) or Decline (False) for the request waiting on *offer_id*.

        Returns False when no request waits for that offer (already answered or timed out).
        Needs no gate: it only wakes the waiting transport thread.
        """
        pending = self.pending
        if pending is None or pending.offer_id != offer_id:
            return False
        return pending.decide(accept)

    def _offer_expired(self, pairing: PairingSession, now: int) -> bool:
        return now >= pairing.offer.expires_at or self.monotonic() >= self._deadline

    def expire_enrollment(self) -> None:
        """Disarm an offer that expired or was used up; remove the handler after the grace period.

        Between disarming and the end of the grace period a late device still
        gets a clear "used up or expired" refusal.
        """
        if self._transport is None:
            return
        mono = self.monotonic()
        if mono >= self._refuse_until:
            self.stop_enrollment()
            return
        pairing = self.pairing
        if pairing is not None and (pairing.exhausted or self._offer_expired(pairing, self.clock())):
            self.pairing = None

    def enroll_prefilter(self, raw: bytes) -> tuple[bool, bytes | None]:
        """Cheap checks that need no vault and no sync gate; ``(True, reply)`` answers at once.

        Reads only this responder's armed offer and the request's plain outer
        fields, so a stray or hostile enrollment frame is refused without taking
        the gate (it no longer waits behind, or delays, a sync run).  The answers
        are the ones :meth:`enroll` would give: no offer armed (``None``: close, or
        "used up or expired" during the grace period), an expired or exhausted
        offer ("used up or expired"), and a malformed request or one for another
        offer id (the generic refusal, counted as no attempt, as in
        ``PairingSession.accept_enrollment``).  ``(False, None)``: go on to
        :meth:`enroll` inside the gate, which checks everything again.
        """
        pairing = self.pairing
        if pairing is None:
            if self._transport is not None and self.monotonic() < self._refuse_until:
                return True, enrollment_refusal("used-or-expired")
            return True, None
        now = self.clock()
        if now >= pairing.offer.expires_at + ENROLL_GRACE_SECONDS or self.monotonic() >= self._refuse_until:
            return False, None  # enroll() disarms the offer (needs no vault either)
        if pairing.exhausted or self._offer_expired(pairing, now):
            return True, enrollment_refusal("used-or-expired")
        offer_id = _outer_offer_id(raw)
        if offer_id is None or offer_id != pairing.offer.offer_id:
            return True, enrollment_refusal()
        return False, None

    def enroll(self, raw: bytes, send: Callable[[bytes], None] | None = None) -> bytes | None:
        """Transport enrollment handler: verify, reveal, ask Accept/Decline, then pin and reply (or decline).

        The steps are :meth:`enroll_verify`, :meth:`enroll_reveal`,
        :meth:`await_decision` and :meth:`enroll_finish`; the sync service runs the
        first and the last inside its gate and the others outside it
        (``service._GatedEnrollment``).  *send* sends the interim reveal frame.
        """
        first = self.enroll_verify(raw)
        if not isinstance(first, PendingEnrollment):
            return first
        if not self.enroll_reveal(first, send):
            return None
        return self.enroll_finish(first, self.await_decision(first))

    def enroll_reveal(self, pending: PendingEnrollment, send: Callable[[bytes], None] | None) -> bool:
        """Send the offer's reveal to the device whose request verified (a version-2 offer).

        Only this one request (it consumed the offer) ever gets the reveal, and only after its
        transcript is fixed, so its code cannot be chosen.  False when the device is gone (the
        prompt is withdrawn).
        """
        frame = enrollment_reveal(pending.offer)
        if frame is None or send is None:
            return True
        try:
            send(frame)
        except Exception:  # noqa: BLE001 - the connection dropped: nobody to answer
            pending.decide(False)
            if self.pending is pending:
                self.pending = None
            return False
        return True

    def enroll_verify(self, raw: bytes) -> bytes | PendingEnrollment | None:
        """Verify one request; returns the reply for a refusal, or the ``PendingEnrollment`` to ask about.

        A request that verifies consumes the offer (``PairingSession``) but pins
        nothing yet: the device is admitted only by :meth:`enroll_finish` after Accept.
        """
        pairing = self.pairing
        if pairing is None:
            if self._transport is not None and self.monotonic() < self._refuse_until:
                return enrollment_refusal("used-or-expired")  # disarmed, still in the grace period
            return None
        now = self.clock()
        offer = pairing.offer
        if now >= offer.expires_at + ENROLL_GRACE_SECONDS or self.monotonic() >= self._refuse_until:
            self.stop_enrollment()
            return None
        if pairing.exhausted or self._offer_expired(pairing, now):
            return enrollment_refusal("used-or-expired")
        state = _joined_state(self.session, self.lease, self.install_id)
        if offer.group_id != state.group_id or offer.inviter_device_id != state.device_id:
            self.stop_enrollment()
            return enrollment_refusal()
        known = self._known_keys(state)
        full = len(state.lan_peers) >= MAX_LAN_PEERS
        if full and not known:
            return enrollment_refusal("full")  # checked before anything is consumed
        try:
            # A full list still lets a paired device pair again (same id and keys: it replaces its
            # own entry); any other request gets "full" without counting or consuming the offer.
            peer, request = pairing.accept_enrollment(state.identity(), raw, now=now,
                                                      reserved_ids=self._reserved_ids(state),
                                                      known_keys=known, full=full)
        except EnrollmentFull:
            return enrollment_refusal("full")
        except EnrollmentOutdated:
            return enrollment_refusal("update-needed")
        except (PairingReplayError, PairingExpired):
            return enrollment_refusal("used-or-expired")
        except PairingError:
            return enrollment_refusal()
        pending = PendingEnrollment(offer, peer, request, time.monotonic() + self.accept_timeout)
        self._decline_pending()
        self.pending = pending
        if self.on_pending is not None:
            with contextlib.suppress(Exception):
                self.on_pending(pending)
        return pending

    def await_decision(self, pending: PendingEnrollment) -> bool:
        """Wait (no gate held) for Accept or Decline; False on Decline, timeout or a disarmed offer."""
        pending._event.wait(max(0.0, pending.deadline - time.monotonic()))
        pending.decide(False)  # a timeout declines (no effect once answered)
        return pending.accepted is True

    def enroll_finish(self, pending: PendingEnrollment, accepted: bool) -> bytes:
        """After the decision: pin the device and seal the group key to it, or answer ``declined``."""
        if self.pending is pending:
            self.pending = None
        if not accepted:
            self.declined_offer = pending.offer_id
            return enrollment_refusal("declined")
        offer, peer, request = pending.offer, pending.peer, pending.request
        try:
            state = _joined_state(self.session, self.lease, self.install_id)
        except LanSyncError:
            return enrollment_refusal()
        if offer.group_id != state.group_id or offer.inviter_device_id != state.device_id:
            return enrollment_refusal()
        # A paired device that left and pairs again with the same keys replaces its own entry
        # (name, address, pairing time, hello pin); it does not count against the limit (rule 4).
        same = _same_keys(self._known_keys(state).get(peer.device_id), peer)
        if not same and len(state.lan_peers) >= MAX_LAN_PEERS:
            return enrollment_refusal("full")
        if not same and peer.device_id in self._reserved_ids(state):
            return enrollment_refusal()  # the id was taken while the prompt was open
        endpoint = None if request.endpoint is None else LANEndpoint(*request.endpoint)
        # A request for a version-2 offer comes from a build that speaks the sealed hello: pin it.
        sealed = request.reveal is not None
        new_state = _with_peer(state, peer_to_entry(peer, endpoint=endpoint, name=request.name, sealed=sealed))
        _check_lease(self.session, self.lease)
        _lan.save_sync_state(self.session, new_state)
        tstate = getattr(self._transport, "state", None)
        if isinstance(tstate, SyncState):
            tstate.trust_peer(peer)  # the new device can open sessions right away
            if sealed:
                tstate.sealed_peers.add(peer.device_id)  # already saved with the entry above
        self.enrolled = peer
        self.enrolled_offer = pending.offer_id
        return seal_enrollment_reply(state.identity(), offer, request, state.group_id, state.epoch, state.key)

    def _known_keys(self, state: SyncGroupState) -> dict[str, tuple[bytes, bytes]]:
        """Paired Wi-Fi peers that may pair again under their id: id -> pinned (signing, exchange) keys.

        Only a listed, unrevoked peer of this group, never this device and never a revoked id.  An id
        known only from the folder member list is not here (this device cannot compare its keys), so it
        stays refused like every other reserved id.  Its counters, rollback memory and capability marks
        are kept when it pairs again (only the ``lan_peers`` entry is replaced), so an old recorded
        session of it still cannot be replayed.
        """
        revoked: set[str] = set()
        tstate = getattr(self._transport, "state", None)
        if isinstance(tstate, SyncState):
            revoked = set(tstate.revoked_devices)
        removed = removal_records.removed_device_ids(state)
        out: dict[str, tuple[bytes, bytes]] = {}
        for entry in state.lan_peers:
            try:
                peer = peer_from_entry(entry)
            except LanSyncError:
                continue
            if (peer.revoked or peer.group_id != state.group_id or peer.device_id == state.device_id
                    or peer.device_id in revoked or peer.device_id in removed):
                continue
            out[peer.device_id] = (peer.signing_public, peer.exchange_public)
        return out

    def _reserved_ids(self, state: SyncGroupState) -> set[str]:
        """Device ids a new device may not take: listed peers (revoked ones too, so a removed peer stays
        out after a restart), keyring members, this device, ids the running transport revoked, and ids a
        kept removal record names (removal v2: a removed id never comes back)."""
        reserved = ({p.get("device_id") for p in state.lan_peers} | set(state.members)
                    | {state.device_id} | removal_records.removed_device_ids(state)) - {None}
        tstate = getattr(self._transport, "state", None)
        if isinstance(tstate, SyncState):
            reserved |= set(tstate.revoked_devices)  # a removed peer cannot come back under its old id
        return cast("set[str]", reserved)


# --- initiator ------------------------------------------------------------------------------------


def _same_keys(pinned: tuple[bytes, bytes] | None, peer: PairedDevice) -> bool:
    """*peer* carries exactly the *pinned* (signing, exchange) keys (compared in constant time)."""
    if pinned is None:
        return False
    return bool(hmac.compare_digest(pinned[0], peer.signing_public)
                & hmac.compare_digest(pinned[1], peer.exchange_public))


def _reply_issue(reply: Mapping[str, Any]) -> SyncIssue:
    if reply.get("type") == "error":
        reason = reply["reason"]
        kind = _REPLY_ISSUES.get(reason)
        return SyncIssue(kind) if kind else SyncIssue("peer-refused", reason)
    return SyncIssue("bad-reply", str(reply.get("type")))


#: The answer to a request from a peer while this device's own exchange with it is in flight.
BUSY_REASON = "busy"
#: After serving a peer's request, this device starts no exchange of its own with it for this long (its
#: exchange is likely still going: views, files, witness and name come as separate requests).
SERVE_QUIET_SECONDS = 10.0


class PeerExchanges:
    """At most one exchange at a time per pair of devices (the rollback witness race, 2026-11-21).

    Two exchanges in opposite directions at once let a view built before a save arrive after a newer
    generation of the same device was seen, which reads as a rollback. So, per (own id, peer id): while
    this device's own exchange with a peer is in flight it answers that peer's requests with
    ``{"type":"error","reason":"busy"}``, and while it serves a peer (a request within
    ``SERVE_QUIET_SECONDS``) it starts none to it (the run is skipped; the next scheduled one goes ahead).
    A new initiator ends its run quietly on ``busy``; an older build reports ``peer-refused`` once.
    """

    def __init__(self, monotonic: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.Lock()
        self._flight: set[tuple[str, str]] = set()
        self._served: dict[tuple[str, str], float] = {}
        self.monotonic = monotonic

    def begin(self, own: str, peer: str) -> bool:
        key = (own, peer)
        with self._lock:
            last = self._served.get(key)
            if key in self._flight or (last is not None and self.monotonic() - last < _lan.SERVE_QUIET_SECONDS):
                return False
            self._flight.add(key)
            return True

    def end(self, own: str, peer: str) -> None:
        with self._lock:
            self._flight.discard((own, peer))

    def serve(self, own: str, peer: str) -> bool:
        """Note a request from *peer*; False when this device's own exchange with it is in flight."""
        key = (own, peer)
        with self._lock:
            if key in self._flight:
                return False
            self._served[key] = self.monotonic()
            if len(self._served) > 4 * MAX_LAN_PEERS:
                del self._served[min(self._served, key=self._served.__getitem__)]
            return True


#: The process-wide record (every vault's service shares it; keys include the own device id).
EXCHANGES = PeerExchanges()
