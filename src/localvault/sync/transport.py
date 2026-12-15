"""Bounded authenticated private-LAN transport primitives.

Importing this module, constructing :class:`SyncTransport`, and constructing
the UI controller never create a socket or perform network activity.  A
caller must explicitly call ``start(LANEndpoint(...))`` to arm a listener.
The optional ``request_handler`` receives an authenticated opaque request and
returns an opaque response.  A caller can use ``request(endpoint, payload)``
or its ``connect`` alias to perform one authenticated request/response on a
single TCP connection.  There is no discovery, DNS lookup, relay, Internet
fallback, or connection pool.

Connection slots: outbound (``request``/``enroll``) and inbound connections
have separate slots, so a peer connecting in never blocks this device's own
sync or pairing and vice versa.  At most one outbound connection runs at a
time.  The listener serves up to ``MAX_INBOUND_CONNECTIONS`` connections at
once and at most ``MAX_INBOUND_PER_ADDRESS`` from one source address.  Of the
connections not yet authenticated (no verified session hello), at most
``MAX_PRE_AUTH_PER_ADDRESS`` come from one address and ``MAX_PRE_AUTH_PER_PREFIX``
from one /24 (IPv4) or /64 (IPv6) network, and ``RESERVED_FOR_VERIFIED`` of the
slots are kept for addresses that completed a verified hello in the last
``VERIFIED_ADDRESS_SECONDS``: one host on the home network holding idle
connections cannot lock out a paired peer on the same network (audit R-1).  A
connection whose first frame (session hello or enrollment request, at most
``MAX_FIRST_FRAME_BYTES``) has not arrived within ``FIRST_FRAME_SECONDS`` is
dropped, so an idle unauthenticated connection holds a slot for about two
seconds.

Session keys (protocol version 2): each hello carries a fresh X25519
``ephemeral_public``.  The key is HKDF over the ephemeral-ephemeral X25519
output followed by the static-static one, so recorded traffic stays sealed
after a device's long-term exchange key leaks (forward secrecy); the signed
hellos and the pinned static keys still authenticate both ends.  An ephemeral
private key is used for exactly one derivation and dropped.  A hello of
another version is never used to derive a key: the responder answers with a
plain ``{"refused":"version","version":3}`` frame (and remembers a paired
device whose signed version-1 hello verified, ``outdated_peers``), and an
initiator that receives that frame raises :class:`PeerVersionMismatch`.

Sealed hello (protocol version 3, ``docs/formats/LAN_SYNC_V3.md``): the version-2
hello went out in clear text, so any host at a saved address learned the group
id, the device id and the public keys of a dialling device (tracking across
networks, scan finding F-02).  A version-3 initiator encrypts its hello to the
pinned exchange key of the peer it expects, under a fresh X25519 key, padded
to a fixed size; the responder answers with its own hello sealed under the
same exchange.  A host that is not that peer can open neither, so it learns
nothing stable, and two sessions share no bytes.  The inner hellos, the
session key and the encrypted frames work as in version 2 (with ``v3``
labels).  This device never sends a clear-text hello; it still answers one
from a peer that has never used the sealed hello (a released build), and
refuses one with the version refusal once that peer has (``SyncState.sealed_peers``,
persisted), so the clear-text form cannot be forced back.

Every socket operation is bounded by a timeout and checks the transport's
cancellation token.  ``stop()`` and ``cancel()`` close the listener and any
active connection, which unblocks a pending read or connect.  Endpoints are
literal loopback/private/link-local IP addresses and, when supplied, must be
in the explicit endpoint allowlist.  Before any encrypted application bytes
are exchanged, both peers send signed :class:`SessionHello` values and pin
the peer to a :class:`~localvault.sync.pairing.PairedDevice` in
:class:`~localvault.sync.state.SyncState`.
"""
from __future__ import annotations

import contextlib
import errno
import ipaddress
import secrets
import select
import socket
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, cast

from .. import net_ledger
from .pairing import (
    ENROLL_REQUEST_MAGIC,
    ENROLL_REVEAL_MAGIC,
    MAX_ENROLL_BYTES,
    PairedDevice,
)
from .state import SyncDisabled, SyncState
from .transport_frames import (
    _FRAME_FIELDS as _FRAME_FIELDS,
)
from .transport_frames import (
    _HELLO_FIELDS as _HELLO_FIELDS,
)
from .transport_frames import (
    _LABELS as _LABELS,
)
from .transport_frames import (
    _LEGACY_HELLO_FIELDS as _LEGACY_HELLO_FIELDS,
)
from .transport_frames import (
    _LEGACY_HELLO_LABEL as _LEGACY_HELLO_LABEL,
)
from .transport_frames import (
    _SEALED_FIELDS as _SEALED_FIELDS,
)
from .transport_frames import (
    _SEALED_LABEL as _SEALED_LABEL,
)
from .transport_frames import (
    _SEALED_NONCE as _SEALED_NONCE,
)
from .transport_frames import (
    _SEALED_REPLY_FIELDS as _SEALED_REPLY_FIELDS,
)
from .transport_frames import (
    _VERSION_REFUSAL_FIELDS as _VERSION_REFUSAL_FIELDS,
)
from .transport_frames import (
    CONNECT_SECONDS as CONNECT_SECONDS,
)
from .transport_frames import (
    DEFAULT_SOCKET_TIMEOUT as DEFAULT_SOCKET_TIMEOUT,
)
from .transport_frames import (
    FIRST_FRAME_SECONDS as FIRST_FRAME_SECONDS,
)
from .transport_frames import (
    FRAME_HEADER as FRAME_HEADER,
)
from .transport_frames import (
    FRAME_VERSION as FRAME_VERSION,
)
from .transport_frames import (
    LISTEN_BACKLOG as LISTEN_BACKLOG,
)
from .transport_frames import (
    MAX_FIRST_FRAME_BYTES as MAX_FIRST_FRAME_BYTES,
)
from .transport_frames import (
    MAX_FRAME_BYTES as MAX_FRAME_BYTES,
)
from .transport_frames import (
    MAX_FRAME_PAYLOAD as MAX_FRAME_PAYLOAD,
)
from .transport_frames import (
    MAX_INBOUND_CONNECTIONS as MAX_INBOUND_CONNECTIONS,
)
from .transport_frames import (
    MAX_INBOUND_PER_ADDRESS as MAX_INBOUND_PER_ADDRESS,
)
from .transport_frames import (
    MAX_MESSAGE_BYTES as MAX_MESSAGE_BYTES,
)
from .transport_frames import (
    MAX_PRE_AUTH_PER_ADDRESS as MAX_PRE_AUTH_PER_ADDRESS,
)
from .transport_frames import (
    MAX_PRE_AUTH_PER_PREFIX as MAX_PRE_AUTH_PER_PREFIX,
)
from .transport_frames import (
    MAX_SOCKET_TIMEOUT as MAX_SOCKET_TIMEOUT,
)
from .transport_frames import (
    MAX_VERIFIED_ADDRESSES as MAX_VERIFIED_ADDRESSES,
)
from .transport_frames import (
    NONCE_BYTES as NONCE_BYTES,
)
from .transport_frames import (
    PLAIN_HELLO_VERSION as PLAIN_HELLO_VERSION,
)
from .transport_frames import (
    REPLY_LINGER_SECONDS as REPLY_LINGER_SECONDS,
)
from .transport_frames import (
    RESERVED_FOR_VERIFIED as RESERVED_FOR_VERIFIED,
)
from .transport_frames import (
    SEALED_HELLO_PLAINTEXT_BYTES as SEALED_HELLO_PLAINTEXT_BYTES,
)
from .transport_frames import (
    SESSION_ID_BYTES as SESSION_ID_BYTES,
)
from .transport_frames import (
    SLOT_WAIT_SECONDS as SLOT_WAIT_SECONDS,
)
from .transport_frames import (
    SOCKET_POLL_SECONDS as SOCKET_POLL_SECONDS,
)
from .transport_frames import (
    TRANSPORT_VERSION as TRANSPORT_VERSION,
)
from .transport_frames import (
    VERIFIED_ADDRESS_SECONDS as VERIFIED_ADDRESS_SECONDS,
)
from .transport_frames import (  # noqa: F401 (re-exported: callers and tests use transport.<name>)
    AuthenticationError as AuthenticationError,
)
from .transport_frames import (
    CloseAtOnce as CloseAtOnce,
)
from .transport_frames import (
    FrameError as FrameError,
)
from .transport_frames import (
    FrameTooLarge as FrameTooLarge,
)
from .transport_frames import (
    LANEndpoint as LANEndpoint,
)
from .transport_frames import (
    PeerNotAnswering as PeerNotAnswering,
)
from .transport_frames import (
    PeerVersionMismatch as PeerVersionMismatch,
)
from .transport_frames import (
    ReplayError as ReplayError,
)
from .transport_frames import (
    TransportCancelled as TransportCancelled,
)
from .transport_frames import (
    TransportError as TransportError,
)
from .transport_frames import (
    TransportTimeout as TransportTimeout,
)
from .transport_frames import (
    _b64d as _b64d,
)
from .transport_frames import (
    _b64e as _b64e,
)
from .transport_frames import (
    _canonical as _canonical,
)
from .transport_frames import (
    _is_version as _is_version,
)
from .transport_frames import (
    _labels as _labels,
)
from .transport_frames import (
    _reject_constant as _reject_constant,
)
from .transport_frames import (
    _reject_duplicate_keys as _reject_duplicate_keys,
)
from .transport_frames import (
    _source_prefix as _source_prefix,
)
from .transport_frames import (
    _strict_json as _strict_json,
)
from .transport_frames import (
    decode_frame as decode_frame,
)
from .transport_frames import (
    encode_frame as encode_frame,
)
from .transport_hello import (  # noqa: F401 (re-exported: callers and tests use transport.<name>)
    CancellationToken as CancellationToken,
)
from .transport_hello import (
    EphemeralSecret as EphemeralSecret,
)
from .transport_hello import (
    HelloVersionError as HelloVersionError,
)
from .transport_hello import (
    RetryBackoff as RetryBackoff,
)
from .transport_hello import (
    SealContext as SealContext,
)
from .transport_hello import (
    SecureChannel as SecureChannel,
)
from .transport_hello import (
    SessionHello as SessionHello,
)
from .transport_hello import (
    _derive_key as _derive_key,
)
from .transport_hello import (
    _exchange as _exchange,
)
from .transport_hello import (
    _pad_hello as _pad_hello,
)
from .transport_hello import (
    _unpad_hello as _unpad_hello,
)
from .transport_hello import (
    create_session_hello as create_session_hello,
)
from .transport_hello import (
    establish_channel as establish_channel,
)
from .transport_hello import (
    open_initiator_hello as open_initiator_hello,
)
from .transport_hello import (
    open_responder_hello as open_responder_hello,
)
from .transport_hello import (
    parse_version_refusal as parse_version_refusal,
)
from .transport_hello import (
    seal_initiator_hello as seal_initiator_hello,
)
from .transport_hello import (
    seal_responder_hello as seal_responder_hello,
)
from .transport_hello import (
    verify_legacy_hello as verify_legacy_hello,
)
from .transport_hello import (
    verify_session_hello as verify_session_hello,
)
from .transport_hello import (
    version_refusal as version_refusal,
)


class SyncTransport:
    """Explicit, authenticated one-connection private-LAN transport.

    ``request_handler`` is deliberately a small bytes-in/bytes-out seam.  It
    lets the sync adapter own the application protocol while this class owns
    endpoint validation, framing, session authentication, cancellation, and
    socket lifetime.  A handler is optional so existing lifecycle callers can
    arm a transport before pairing; a transport without a handler rejects
    inbound requests.
    """

    def __init__(self, state: SyncState | None = None,
                 *, endpoint_allowlist: tuple[LANEndpoint, ...] = (),
                 request_handler: Callable[[bytes], bytes] | None = None,
                 handler: Callable[[bytes], bytes] | None = None,
                 socket_timeout: float = DEFAULT_SOCKET_TIMEOUT) -> None:
        if state is not None and not isinstance(state, SyncState):
            raise TransportError("A protected sync state is required")
        if request_handler is not None and not callable(request_handler):
            raise TransportError("Transport request handler is malformed")
        if handler is not None and not callable(handler):
            raise TransportError("Transport request handler is malformed")
        if request_handler is not None and handler is not None and request_handler is not handler:
            raise TransportError("Specify only one transport request handler")
        if type(socket_timeout) not in (int, float) or not (
                0 < float(socket_timeout) <= MAX_SOCKET_TIMEOUT):
            raise TransportError("Transport socket timeout is malformed")
        allowed = tuple(endpoint_allowlist)
        if any(not isinstance(endpoint, LANEndpoint) for endpoint in allowed):
            raise TransportError("Transport endpoint allowlist is malformed")
        self.state = state
        self.endpoint_allowlist = allowed
        self.endpoint: LANEndpoint | None = None
        self.running = False
        self.socket_timeout = float(socket_timeout)
        self._request_handler = request_handler if request_handler is not None else handler
        self._peer_request_handler: Callable[[PairedDevice, bytes], bytes] | None = None
        self._enrollment_handler: Callable[..., bytes | None] | None = None
        self._cancel = CancellationToken()
        self._listener: socket.socket | None = None
        self._listener_thread: threading.Thread | None = None
        self._active_socket: socket.socket | None = None  # the one outbound connection
        self._inbound: dict[socket.socket, str] = {}  # inbound connection -> source address
        self._pre_auth: dict[socket.socket, str] = {}  # not yet authenticated -> source network
        self._verified: dict[str, float] = {}  # source address -> monotonic time of its last verified hello
        #: Paired device id -> monotonic time its signed hello of an older protocol version was refused.
        self.outdated_peers: dict[str, float] = {}
        self._socket_lock = threading.RLock()
        self._slot_free = threading.Condition(self._socket_lock)
        self._connection_lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.state and self.state.enabled) if self.state is not None else self.running

    @property
    def request_handler(self) -> Callable[[bytes], bytes] | None:
        return self._request_handler

    def set_request_handler(self, handler: Callable[[bytes], bytes] | None) -> None:
        """Set the handler used for future authenticated inbound requests."""

        if handler is not None and not callable(handler):
            raise TransportError("Transport request handler is malformed")
        self._request_handler = handler

    set_handler = set_request_handler

    def set_peer_request_handler(self, handler: Callable[[PairedDevice, bytes], bytes] | None) -> None:
        """Set a handler that also receives the authenticated peer's pinned record.

        When set it takes precedence over the bytes-only request handler; the
        group-model LAN sync uses it to bind each message to the peer device id.
        """

        if handler is not None and not callable(handler):
            raise TransportError("Transport request handler is malformed")
        self._peer_request_handler = handler

    def set_enrollment_handler(self, handler: Callable[..., bytes | None] | None) -> None:
        """Accept one-frame enrollment requests from unpinned devices while *handler* is set.

        Install it only while a pairing offer is active and remove it afterwards.
        The handler is called as ``handler(raw, send)`` with the raw request
        (``ENROLL_REQUEST_MAGIC`` prefix, at most ``MAX_ENROLL_BYTES``) and a
        ``send(frame_payload)`` for one interim frame (the commit-reveal frame,
        ``pairing.ENROLL_REVEAL_MAGIC``), and returns the final reply bytes, or None
        to close without a reply.
        """

        if handler is not None and not callable(handler):
            raise TransportError("Transport enrollment handler is malformed")
        self._enrollment_handler = handler

    def enroll(self, endpoint: LANEndpoint, payload: bytes, *, timeout: float | None = None,
               on_interim: Callable[[bytes], None] | None = None) -> bytes:
        """Send one enrollment request to *endpoint* and return the final one-frame reply.

        Needs no started listener or pinned peer: the payload is protected by the
        pairing offer (see :func:`localvault.sync.pairing.build_enrollment_request`).
        A reveal frame (``ENROLL_REVEAL_MAGIC``) that arrives first is passed to
        *on_interim* (which may raise to abort) and the final reply is read after it.
        """

        self._check_endpoint(endpoint)
        self._cancel.check()
        if (not isinstance(payload, bytes) or not payload.startswith(ENROLL_REQUEST_MAGIC)
                or len(payload) > MAX_ENROLL_BYTES):
            raise FrameError("Enrollment request is malformed")
        deadline = self._deadline(timeout)
        sock = socket.socket(self._socket_family(endpoint), socket.SOCK_STREAM)
        if not self._reserve_socket(sock):
            self._close_socket(sock)
            raise TransportError("Sync transport already has an active connection")
        try:
            self._connect(sock, endpoint, deadline)
            self._send_all(sock, encode_frame(payload), deadline)
            reply = self._read_socket_frame(sock, deadline)[FRAME_HEADER.size:]
            if len(reply) > MAX_ENROLL_BYTES:
                raise FrameTooLarge("Enrollment reply exceeds the bound")
            if reply.startswith(ENROLL_REVEAL_MAGIC):
                if on_interim is not None:
                    on_interim(reply)
                reply = self._read_socket_frame(sock, deadline)[FRAME_HEADER.size:]
                if len(reply) > MAX_ENROLL_BYTES or reply.startswith(ENROLL_REVEAL_MAGIC):
                    raise FrameError("Enrollment reply is malformed")
            return reply
        finally:
            self._release_socket(sock)
            self._close_socket(sock)

    _CONNECT_PENDING = frozenset({0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY,
                                  getattr(errno, "WSAEWOULDBLOCK", errno.EWOULDBLOCK)})

    def _connect(self, sock: socket.socket, endpoint: LANEndpoint, deadline: float) -> None:
        """Connect *sock*, waiting up to ``CONNECT_SECONDS`` (and *deadline*) in cancellable steps.

        A single short ``connect`` timeout made a busy or power-saving peer (and a
        loaded test machine) look unreachable.
        """
        # Network ledger: recorded as "LAN sync, local network" once the outcome is known; never the address.
        outcome = "failed"
        try:
            self._connect_steps(sock, endpoint, deadline)
            outcome = "ok"
        except TransportTimeout:
            outcome = "timeout"
            raise
        finally:
            net_ledger.record(net_ledger.LAN_SYNC, None, outcome)

    def _connect_steps(self, sock: socket.socket, endpoint: LANEndpoint, deadline: float) -> None:
        limit = min(deadline, time.monotonic() + CONNECT_SECONDS)
        try:
            sock.setblocking(False)
            code = net_ledger.connect_ex(sock, self._socket_address(endpoint))
        except OSError as exc:
            raise TransportError("Transport connect failed") from exc
        if code not in self._CONNECT_PENDING:
            raise TransportError(f"Transport connect failed ({code})")
        while code != 0:
            if self._cancel.cancelled:
                raise TransportCancelled("Sync operation was cancelled")
            remaining = limit - time.monotonic()
            if remaining <= 0:
                raise TransportTimeout("Transport connect timed out")
            try:
                _r, writable, failed = select.select([], [sock], [sock], min(SOCKET_POLL_SECONDS, remaining))
            except (OSError, ValueError) as exc:
                if self._cancel.cancelled:
                    raise TransportCancelled("Sync operation was cancelled") from exc
                raise TransportError("Transport connect failed") from exc
            if writable or failed:
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if code != 0 or failed:
                    raise TransportError(f"Transport connect failed ({code})")
        sock.setblocking(True)

    def _check_endpoint(self, endpoint: LANEndpoint) -> None:
        if not isinstance(endpoint, LANEndpoint):
            raise TransportError("A validated LAN endpoint is required")
        if self.endpoint_allowlist and endpoint not in self.endpoint_allowlist:
            raise TransportError("LAN endpoint is not explicitly allowlisted")

    @staticmethod
    def _socket_address(endpoint: LANEndpoint) -> tuple[Any, ...]:
        address = ipaddress.ip_address(endpoint.host)
        return ((endpoint.host, endpoint.port, 0, 0)
                if address.version == 6 else (endpoint.host, endpoint.port))

    @staticmethod
    def _socket_family(endpoint: LANEndpoint) -> int:
        return socket.AF_INET6 if ipaddress.ip_address(endpoint.host).version == 6 else socket.AF_INET

    @staticmethod
    def _close_socket(sock: socket.socket | None) -> None:
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # Best-effort file/OS step: failure is harmless here, so it is ignored.
            pass
        try:
            sock.close()
        except OSError:
            # Best-effort file/OS step: failure is harmless here, so it is ignored.
            pass

    def _recently_verified(self, address: str, now: float) -> bool:
        """*address* completed a verified hello within ``VERIFIED_ADDRESS_SECONDS`` (call under the lock)."""
        for stale in [a for a, t in self._verified.items() if now - t > VERIFIED_ADDRESS_SECONDS]:
            del self._verified[stale]
        return address in self._verified

    def _reserve_inbound(self, sock: socket.socket, address: str) -> bool:
        """Take an inbound slot for *sock* from *address*; False when a cap is reached.

        Every address: at most ``MAX_INBOUND_CONNECTIONS`` in total and
        ``MAX_INBOUND_PER_ADDRESS`` from it.  An address without a recent
        verified hello also leaves ``RESERVED_FOR_VERIFIED`` slots free and holds
        at most ``MAX_PRE_AUTH_PER_ADDRESS`` unauthenticated connections itself and
        ``MAX_PRE_AUTH_PER_PREFIX`` together with its /24 or /64 network.
        """
        prefix = _source_prefix(address)
        with self._socket_lock:
            if len(self._inbound) >= MAX_INBOUND_CONNECTIONS:
                return False
            if sum(1 for a in self._inbound.values() if a == address) >= MAX_INBOUND_PER_ADDRESS:
                return False
            if not self._recently_verified(address, time.monotonic()):
                if len(self._inbound) >= MAX_INBOUND_CONNECTIONS - RESERVED_FOR_VERIFIED:
                    return False
                pending = [s for s in self._pre_auth if self._inbound.get(s) == address]
                if len(pending) >= MAX_PRE_AUTH_PER_ADDRESS:
                    return False
                if sum(1 for p in self._pre_auth.values() if p == prefix) >= MAX_PRE_AUTH_PER_PREFIX:
                    return False
            self._inbound[sock] = address
            self._pre_auth[sock] = prefix
            return True

    def _inbound_authenticated(self, sock: socket.socket) -> None:
        """*sock*'s peer sent a verified hello and a first encrypted frame that opened: it no longer counts against the pre-authentication
        caps, and its address may use the reserved slots for ``VERIFIED_ADDRESS_SECONDS``."""
        with self._socket_lock:
            self._pre_auth.pop(sock, None)
            address = self._inbound.get(sock)
            if address is not None:
                self._verified.pop(address, None)
                self._verified[address] = time.monotonic()
                while len(self._verified) > MAX_VERIFIED_ADDRESSES:
                    del self._verified[next(iter(self._verified))]

    def _release_inbound(self, sock: socket.socket) -> None:
        with self._socket_lock:
            self._inbound.pop(sock, None)
            self._pre_auth.pop(sock, None)

    def _take_all_sockets(self) -> list[socket.socket]:
        """Detach the outbound and every inbound socket (stop/cancel closes them)."""
        with self._socket_lock:
            taken = [s for s in (self._active_socket, *self._inbound) if s is not None]
            self._active_socket = None
            self._inbound.clear()
            self._pre_auth.clear()
            self._slot_free.notify_all()
        return taken

    def _reserve_socket(self, sock: socket.socket, wait: float = 0.0) -> bool:
        """Take the one outbound connection slot; wait up to *wait* seconds for it (stops on cancel)."""
        deadline = time.monotonic() + max(0.0, wait)
        with self._slot_free:
            while self._active_socket is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._cancel.cancelled:
                    return False
                self._slot_free.wait(min(SOCKET_POLL_SECONDS, remaining))
            self._active_socket = sock
            return True

    def _release_socket(self, sock: socket.socket) -> None:
        with self._slot_free:
            if self._active_socket is sock:
                self._active_socket = None
                self._slot_free.notify_all()

    @staticmethod
    def _validate_timeout(timeout: float | None, default: float) -> float:
        value = default if timeout is None else timeout
        if type(value) not in (int, float) or not (0 < float(value) <= MAX_SOCKET_TIMEOUT):
            raise TransportError("Transport timeout is malformed")
        return float(value)

    def _new_listener(self, endpoint: LANEndpoint, *, any_port: bool = False) -> socket.socket:
        listener = socket.socket(self._socket_family(endpoint), socket.SOCK_STREAM)
        try:
            if sys.platform == "win32":
                # Windows SO_REUSEADDR lets another socket bind the same port and
                # steal connections; exclusive use refuses that instead.
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if listener.family == socket.AF_INET6:
                try:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    # Best-effort file/OS step: failure is harmless here, so it is ignored.
                    pass
            address = self._socket_address(endpoint)
            listener.bind((address[0], 0, *address[2:]) if any_port else address)
            listener.listen(LISTEN_BACKLOG)
            listener.settimeout(SOCKET_POLL_SECONDS)
            return listener
        except OSError as exc:
            self._close_socket(listener)
            raise TransportError("LAN listener could not be started") from exc

    def start(self, endpoint: LANEndpoint,
              request_handler: Callable[[bytes], bytes] | None = None, *,
              handler: Callable[[bytes], bytes] | None = None, any_port: bool = False) -> LANEndpoint:
        """Bind an explicitly selected private endpoint and start its listener; return the bound endpoint.

        *any_port*: bind the endpoint's host on a port the system picks (the endpoint's own port is
        ignored); not allowed together with an endpoint allowlist.
        """

        if not isinstance(endpoint, LANEndpoint):
            raise TransportError("A validated LAN endpoint is required")
        if self.running:
            raise TransportError("Sync transport is already running")
        self._check_endpoint(endpoint)
        if any_port and self.endpoint_allowlist:
            raise TransportError("LAN endpoint is not explicitly allowlisted")
        if request_handler is not None and handler is not None and request_handler is not handler:
            raise TransportError("Specify only one transport request handler")
        selected_handler = request_handler if request_handler is not None else handler
        if selected_handler is not None:
            self.set_request_handler(selected_handler)
        listener = self._new_listener(endpoint, any_port=any_port)
        if any_port:
            try:
                endpoint = LANEndpoint(endpoint.host, int(listener.getsockname()[1]))
            except (OSError, TransportError):
                self._close_socket(listener)
                raise
        if self.state is not None:
            self.state.enable()
        self.endpoint = endpoint
        self.running = True
        self._cancel = CancellationToken()
        with self._socket_lock:
            self._listener = listener
        self._listener_thread = threading.Thread(
            target=self._listen_loop, name="localvault-sync-listener", daemon=True)
        self._listener_thread.start()
        return endpoint

    def _listen_loop(self) -> None:
        listener: socket.socket | None = None
        while self.running and not self._cancel.cancelled:
            with self._socket_lock:
                listener = self._listener
            if listener is None:
                break
            try:
                client, address = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            source = str(address[0]) if isinstance(address, tuple) and address else ""
            if not self._reserve_inbound(client, source):
                self._close_socket(client)  # cheap: nothing was read
                continue
            threading.Thread(target=self._handle_inbound, args=(client,),
                             name="localvault-sync-peer", daemon=True).start()
        with self._socket_lock:
            if listener is not None and self._listener is listener:
                self._listener = None

    def _deadline(self, timeout: float | None = None) -> float:
        return time.monotonic() + self._validate_timeout(timeout, self.socket_timeout)

    def _recv_exact(self, sock: socket.socket, length: int, deadline: float) -> bytes:
        result = bytearray()
        while len(result) < length:
            self._cancel.check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportTimeout("Transport read timed out")
            try:
                sock.settimeout(min(SOCKET_POLL_SECONDS, remaining))
                chunk = sock.recv(length - len(result))
            except TimeoutError:
                continue
            except OSError as exc:
                if self._cancel.cancelled:
                    raise TransportCancelled("Sync operation was cancelled") from exc
                raise TransportError("Transport read failed") from exc
            if not chunk:
                raise FrameError("Peer closed the transport before the frame completed")
            result.extend(chunk)
        return bytes(result)

    def _read_socket_frame(self, sock: socket.socket, deadline: float,
                           limit: int = MAX_FRAME_PAYLOAD) -> bytes:
        header = self._recv_exact(sock, FRAME_HEADER.size, deadline)
        (length,) = FRAME_HEADER.unpack(header)
        if not 1 <= length <= min(limit, MAX_FRAME_PAYLOAD):
            raise FrameTooLarge("Frame length is outside the bound")
        return header + self._recv_exact(sock, length, deadline)

    def _send_all(self, sock: socket.socket, data: bytes, deadline: float) -> None:
        if not isinstance(data, bytes) or len(data) > MAX_FRAME_BYTES:
            raise FrameTooLarge("Transport frame exceeds the bound")
        offset = 0
        while offset < len(data):
            self._cancel.check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportTimeout("Transport write timed out")
            try:
                sock.settimeout(min(SOCKET_POLL_SECONDS, remaining))
                sent = sock.send(data[offset:])
            except TimeoutError:
                continue
            except OSError as exc:
                if self._cancel.cancelled:
                    raise TransportCancelled("Sync operation was cancelled") from exc
                raise TransportError("Transport write failed") from exc
            if sent <= 0:
                raise TransportError("Transport write failed")
            offset += sent

    def _local_hello(self, session_id: bytes, version: int = PLAIN_HELLO_VERSION) -> SessionHello:
        if self.state is None:
            raise AuthenticationError("A protected paired-device state is required")
        return create_session_hello(self.state.identity, self.state.group_id, session_id,
                                    counter=self.state.next_counter(), version=version)

    def _pin_sealed(self, device_id: str) -> None:
        """Remember (and persist, via ``SyncState.on_sealed``) that *device_id* speaks the sealed hello."""
        if self.state is not None:
            with contextlib.suppress(Exception):  # a failed save must not cost the finished exchange
                self.state.mark_sealed(device_id)

    def _peer_for_hello(self, hello: SessionHello, expected_peer: str | None = None) -> PairedDevice:
        if self.state is None:
            raise AuthenticationError("A protected paired-device state is required")
        if expected_peer is not None and hello.device_id != expected_peer:
            raise AuthenticationError("Session peer is not the expected paired device")
        peer = self.state.require_trusted(hello.device_id)
        verify_session_hello(hello, self.state.group_id, peer)
        self.state.accept_inbound_counter(peer.device_id, hello.counter)
        return peer

    def _refuse_version(self, client: socket.socket, exc: HelloVersionError, deadline: float) -> None:
        """Answer a hello of another version with the plain version refusal; never derive a key.

        A version-1 hello whose signature verifies under a pinned peer's key marks
        that peer in ``outdated_peers`` (the sync status asks the user to update it).
        """
        if exc.version == 1 and self.state is not None:
            device_id = exc.raw.get("device_id")
            peer = self.state.trusted_peers.get(device_id) if isinstance(device_id, str) else None
            if peer is not None and not peer.revoked:
                try:
                    verify_legacy_hello(exc.raw, self.state.group_id, peer)
                except TransportError:
                    pass
                else:
                    with self._socket_lock:
                        self.outdated_peers[peer.device_id] = time.monotonic()
        self._send_all(client, encode_frame(version_refusal()), deadline)

    def take_outdated_peers(self) -> list[str]:
        """The paired device ids refused for an older protocol version since the last call (sorted)."""
        with self._socket_lock:
            taken = sorted(self.outdated_peers)
            self.outdated_peers.clear()
        return taken

    def _handle_inbound(self, client: socket.socket) -> None:
        deadline = self._deadline()
        try:
            first_deadline = min(deadline, time.monotonic() + FIRST_FRAME_SECONDS)
            first = self._read_socket_frame(client, first_deadline, MAX_FIRST_FRAME_BYTES)[FRAME_HEADER.size:]
            if first.startswith(ENROLL_REQUEST_MAGIC):
                # The only message accepted from an unpinned device, and only while an
                # enrollment handler (an active pairing offer) is installed.
                enroll = self._enrollment_handler
                if enroll is None or len(first) > MAX_ENROLL_BYTES:
                    return

                def send_interim(frame: bytes) -> None:
                    if not isinstance(frame, bytes) or not 1 <= len(frame) <= MAX_ENROLL_BYTES:
                        raise FrameError("Enrollment interim frame is malformed")
                    self._send_all(client, encode_frame(frame), self._deadline())

                reply = enroll(first, send_interim)  # may wait for the user's Accept (lan_sync.ACCEPT_TIMEOUT_SECONDS)
                if isinstance(reply, bytes) and 1 <= len(reply) <= MAX_ENROLL_BYTES:
                    self._send_all(client, encode_frame(reply), self._deadline())
                return
            if self.state is None:
                raise AuthenticationError("A protected paired-device state is required")
            seal: SealContext | None = None
            try:
                remote_hello = SessionHello.from_bytes(first)
            except HelloVersionError as exc:
                if exc.version != TRANSPORT_VERSION:
                    self._refuse_version(client, exc, deadline)
                    return
                # A sealed hello: anything that does not open, verify and carry a fresh counter
                # is closed without a word (a non-member learns nothing).
                remote_hello, seal = open_initiator_hello(exc.raw, self.state.identity)
            try:
                peer = self._peer_for_hello(remote_hello)
                if seal is None and self.state.is_sealed(peer.device_id):
                    # Downgrade: this peer has used the sealed hello, so a clear-text hello from it
                    # is refused (only after it verified, so the answer reveals nothing to others).
                    self._send_all(client, encode_frame(version_refusal()), deadline)
                    return
                # A signed hello can be replayed from a capture: the address counts as verified only
                # once the first encrypted frame opens (the peer holds the session keys).
                local_hello = self._local_hello(remote_hello.session_id, remote_hello.version)
                try:
                    answer = (local_hello.to_bytes() if seal is None
                              else seal_responder_hello(local_hello, seal))
                    self._send_all(client, encode_frame(answer), deadline)
                    channel = establish_channel(
                        self.state.identity, peer, group_id=self.state.group_id,
                        session_id=remote_hello.session_id, role="responder",
                        local_hello=local_hello, remote_hello=remote_hello, state=self.state,
                    )
                finally:
                    cast("EphemeralSecret", local_hello.ephemeral_secret).wipe()  # set on every local hello
            finally:
                if seal is not None:
                    seal.wipe()
            request = channel.open(self._read_socket_frame(client, deadline))
            self._inbound_authenticated(client)
            if seal is not None:
                self._pin_sealed(peer.device_id)
            self._cancel.check()
            peer_handler = self._peer_request_handler
            handler = self._request_handler
            if peer_handler is not None:
                response = peer_handler(peer, request)
            elif handler is not None:
                response = handler(request)
            else:
                raise TransportError("No transport request handler is configured")
            if not isinstance(response, bytes):
                raise FrameError("Transport request handler must return bytes")
            self._send_all(client, channel.seal(response), deadline)
            if not isinstance(response, CloseAtOnce):  # a removed peer's small reply closes at once
                self._await_peer_close(client, min(deadline, time.monotonic() + REPLY_LINGER_SECONDS))
        except (TransportCancelled, TransportError, SyncDisabled, OSError):
            # Expected failure for this optional step: fall back to the default behaviour.
            pass
        except Exception:  # noqa: BLE001 - isolate malformed peer/handler failures
            # A malformed or unauthorised peer gets no unauthenticated error
            # response.  The connection is closed after the bounded attempt.
            return
        finally:
            self._release_inbound(client)
            self._close_socket(client)

    def _await_peer_close(self, sock: socket.socket, deadline: float) -> None:
        """Leave the close to the initiator: wait until it closes, or until *deadline*.

        The initiator closes as soon as it has read the whole reply.  A responder that closed
        first lost the tail of a large reply behind the Android emulator's NAT, which drops data
        it still holds once the host's side closes.  Anything the initiator sends now is dropped.
        """
        while not self._cancel.cancelled:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            try:
                sock.settimeout(min(SOCKET_POLL_SECONDS, remaining))
                if not sock.recv(4096):
                    return
            except TimeoutError:
                continue
            except OSError:
                return

    def request(self, endpoint: LANEndpoint, payload: bytes, *,
                peer_id: str | None = None, timeout: float | None = None) -> bytes:
        """Connect to one pinned peer, exchange one request, and close.

        ``start()`` must have been called first.  The target is validated
        against the same private literal endpoint and allowlist rules as the
        listener.  The first frame is a sealed hello to the pinned exchange key of
        *peer_id* (required): a clear-text hello is never sent, also not to a peer
        that answers with an older version's refusal (:class:`PeerVersionMismatch`).
        The remote sealed hello supplies the pinned device identity before any
        request payload is sent.
        """

        self.require_running()
        self._check_endpoint(endpoint)
        self._cancel.check()
        if self.state is None:
            raise AuthenticationError("A protected paired-device state is required")
        if not isinstance(peer_id, str) or not peer_id:
            raise AuthenticationError("The expected paired device is required for a sealed hello")
        expected = self.state.require_trusted(peer_id)
        deadline = self._deadline(timeout)
        sock = socket.socket(self._socket_family(endpoint), socket.SOCK_STREAM)
        if not self._reserve_socket(sock):
            self._close_socket(sock)
            raise TransportError("Sync transport already has an active connection")
        local_hello: SessionHello | None = None
        seal: SealContext | None = None
        try:
            connected = False
            hello_sent = False
            try:
                self._connect(sock, endpoint, deadline)
                connected = True
                session_id = secrets.token_bytes(SESSION_ID_BYTES)
                local_hello = self._local_hello(session_id, TRANSPORT_VERSION)
                first, seal = seal_initiator_hello(local_hello, expected.exchange_public)
                self._send_all(sock, encode_frame(first), deadline)
                hello_sent = True
                hello_frame = self._read_socket_frame(sock, deadline)
            except (TransportCancelled, AuthenticationError, SyncDisabled):
                raise
            except (TransportError, OSError) as exc:
                # Nothing of the request was sent: the peer dropped or never took the connection.
                # A clean close (EOF) or a reset after our hello, not a timeout or connect failure.
                closed = hello_sent and (type(exc) is FrameError or isinstance(exc, ConnectionError)
                                         or isinstance(exc.__cause__, ConnectionError))
                raise PeerNotAnswering(f"Peer did not answer: {exc}", connected=connected,
                                       closed_by_peer=closed) from exc
            refused = parse_version_refusal(hello_frame[FRAME_HEADER.size:])
            if refused is not None:
                raise PeerVersionMismatch(refused)
            remote_hello = open_responder_hello(hello_frame[FRAME_HEADER.size:], seal)
            peer = self._peer_for_hello(remote_hello, peer_id)
            if remote_hello.session_id != session_id:
                raise AuthenticationError("Session hello is bound to another session")
            channel = establish_channel(
                self.state.identity, peer, group_id=self.state.group_id,
                session_id=session_id, role="initiator",
                local_hello=local_hello, remote_hello=remote_hello, state=self.state,
            )
            if not isinstance(payload, bytes):
                raise FrameError("Transport request must be bytes")
            self._send_all(sock, channel.seal(payload), deadline)
            response = channel.open(self._read_socket_frame(sock, deadline))
            self._pin_sealed(peer.device_id)
            return response
        finally:
            if seal is not None:
                seal.wipe()
            if local_hello is not None and local_hello.ephemeral_secret is not None:
                local_hello.ephemeral_secret.wipe()
            self._release_socket(sock)
            self._close_socket(sock)

    connect = request
    request_response = request

    def stop(self) -> None:
        self._cancel.cancel()
        self.running = False
        with self._socket_lock:
            listener = self._listener
            listener_thread = self._listener_thread
            self._listener = None
        for sock in self._take_all_sockets():
            self._close_socket(sock)
        self._close_socket(listener)
        if listener_thread is not None and listener_thread is not threading.current_thread():
            listener_thread.join(timeout=1.0)
        self.endpoint = None

    def disable(self) -> None:
        self.stop()
        if self.state is not None:
            self.state.disable()

    def require_running(self) -> None:
        if not self.running:
            raise SyncDisabled("Sync transport is not explicitly started")

    def authorize_peer(self, device_id: str) -> PairedDevice | None:
        self.require_running()
        if self.state is None:
            raise AuthenticationError("A protected paired-device state is required")
        return self.state.require_trusted(device_id)

    def cancel(self) -> None:
        self._cancel.cancel()
        self.running = False
        self.endpoint = None
        with self._socket_lock:
            listener = self._listener
            listener_thread = self._listener_thread
            self._listener = None
        for sock in self._take_all_sockets():
            self._close_socket(sock)
        self._close_socket(listener)
        if listener_thread is not None and listener_thread is not threading.current_thread():
            listener_thread.join(timeout=1.0)

    def cancellation(self) -> CancellationToken:
        return self._cancel


# Friendly spelling aliases for callers and tests.
LANTransport = SyncTransport
LanTransport = SyncTransport


__all__ = [
    "MAX_FRAME_BYTES", "MAX_FRAME_PAYLOAD", "MAX_MESSAGE_BYTES",
    "AuthenticationError", "CancellationToken", "EphemeralSecret", "FrameError", "FrameTooLarge",
    "HelloVersionError", "LANEndpoint", "LANTransport", "LanTransport", "PeerNotAnswering", "PeerVersionMismatch",
    "ReplayError", "RetryBackoff", "SealContext", "SecureChannel", "SessionHello", "SyncTransport",
    "FRAME_VERSION", "PLAIN_HELLO_VERSION", "SEALED_HELLO_PLAINTEXT_BYTES", "TRANSPORT_VERSION",
    "TransportCancelled", "TransportError", "TransportTimeout", "create_session_hello", "decode_frame",
    "encode_frame", "establish_channel", "open_initiator_hello", "open_responder_hello", "parse_version_refusal",
    "seal_initiator_hello", "seal_responder_hello", "verify_legacy_hello", "verify_session_hello",
    "version_refusal",
]
