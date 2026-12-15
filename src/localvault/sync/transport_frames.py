"""Wi-Fi transport limits, errors, frames and endpoints (re-exported by transport)."""
from __future__ import annotations

import base64
import ipaddress
import json
import struct
from dataclasses import dataclass
from typing import Any

from .lan_address import is_lan_address

#: Version 2 added the per-session ephemeral key (forward secrecy); a version-1 peer gets "update needed".
#: Version 3 seals the hellos (no identifier in clear text); see the module docstring.
TRANSPORT_VERSION = 3
#: The clear-text hello of released builds: answered (until the peer is pinned), never sent.
PLAIN_HELLO_VERSION = 2
#: Encrypted frames keep the version-2 layout (``"version":2``) in version-3 sessions too.
FRAME_VERSION = 2
#: Size of a sealed hello's padded plaintext (2-byte length, the inner hello, zero bytes).
SEALED_HELLO_PLAINTEXT_BYTES = 1024
MAX_FRAME_PAYLOAD = 1024 * 1024
MAX_FRAME_BYTES = MAX_FRAME_PAYLOAD + 4
MAX_MESSAGE_BYTES = MAX_FRAME_PAYLOAD - 256
FRAME_HEADER = struct.Struct(">I")
SESSION_ID_BYTES = 16
NONCE_BYTES = 12


class TransportError(ValueError):
    pass


class FrameTooLarge(TransportError):
    pass


class FrameError(TransportError):
    pass


class AuthenticationError(TransportError):
    pass


class ReplayError(TransportError):
    pass


class TransportCancelled(TransportError):
    pass


class TransportTimeout(TransportError):
    """A bounded socket operation exceeded its deadline."""


class PeerNotAnswering(TransportError):
    """``request`` failed before the peer's session hello arrived: the request was never sent.

    The peer processed nothing, so the caller may safely retry.  The original
    error is the ``__cause__``.  ``connected`` is True when the TCP connection
    was made and the peer then closed or stayed silent (a busy listener refusing
    a slot), False when the connection itself failed.  ``closed_by_peer`` is True
    only when our hello was sent and the peer then closed or reset the
    connection without a reply (a host that removed this device, or left or
    reset sync, does exactly that); never for a timeout or a failed connect.
    """

    def __init__(self, message: str, *, connected: bool = False, closed_by_peer: bool = False) -> None:
        super().__init__(message)
        self.connected = connected
        self.closed_by_peer = closed_by_peer


class PeerVersionMismatch(TransportError):
    """The peer speaks another LAN protocol version; nothing was derived or sent.

    ``peer_version`` is the version it announced; ``peer_older`` is True when the
    other device needs the update, False when this one does.
    """

    def __init__(self, peer_version: int) -> None:
        self.peer_version = peer_version
        self.peer_older = peer_version < TRANSPORT_VERSION
        who = "the other device" if self.peer_older else "this device"
        super().__init__(f"update needed: {who} runs an older LocalGateKeys (Wi-Fi sync version "
                         f"{min(peer_version, TRANSPORT_VERSION)} instead of {max(peer_version, TRANSPORT_VERSION)})")


DEFAULT_SOCKET_TIMEOUT = 5.0
MAX_SOCKET_TIMEOUT = 300.0
SOCKET_POLL_SECONDS = 0.10
#: Kept for callers of the earlier single-slot listener; inbound connections no
#: longer wait for the outbound slot (see the module docstring).
SLOT_WAIT_SECONDS = 2.0
#: Inbound connections served at the same time (pre-authentication included).
MAX_INBOUND_CONNECTIONS = 4
#: Inbound connections served at the same time from one source address.  Two cover
#: a peer whose next LAN chunk arrives while the previous handler is finishing.
MAX_INBOUND_PER_ADDRESS = 2
#: Inbound connections not yet authenticated (no verified session hello) held at the same
#: time from one source address.
MAX_PRE_AUTH_PER_ADDRESS = 1
#: Inbound connections not yet authenticated held at the same time from one /24 (IPv4) or
#: /64 (IPv6) network: a host with several addresses cannot take every slot before
#: authenticating, and one address leaves room for the other devices of its network.
MAX_PRE_AUTH_PER_PREFIX = 3
#: Slots only an address that completed a verified session hello in the last
#: ``VERIFIED_ADDRESS_SECONDS`` may take (such an address is not held to the
#: pre-authentication caps either), so unauthenticated connections never fill the listener.
RESERVED_FOR_VERIFIED = 1
VERIFIED_ADDRESS_SECONDS = 15 * 60.0
#: Recently verified addresses remembered (the oldest is forgotten first).
MAX_VERIFIED_ADDRESSES = 64
#: Longest wait for the TCP connection to a peer (Wi-Fi power saving can delay the first packets).
CONNECT_SECONDS = 3.0
#: Deadline for the first frame of an inbound connection (a hello or enrollment request
#: is sent right after connecting; the iPhone app does the same).
FIRST_FRAME_SECONDS = 2.0
#: Longest wait, after an inbound reply is sent, for the initiator to close the connection first.
#: The initiator closes once it has read the whole reply; closing first ourselves lost the tail
#: of a large reply behind the Android emulator's NAT (live check 2026-11-26, F1).
REPLY_LINGER_SECONDS = 2.0


class CloseAtOnce(bytes):
    """A reply after which the responder closes at once, without ``REPLY_LINGER_SECONDS``.

    What a revoked or removed peer is answered (small replies only), so it cannot hold the single
    inbound slot with the linger (security re-review LIVE-M3).
    """


#: Largest first frame accepted: an enrollment request (``MAX_ENROLL_BYTES``) or a
#: session hello (well under 1 KiB).
MAX_FIRST_FRAME_BYTES = 64 * 1024
#: Listen backlog (connections the OS queues before ``accept``).
LISTEN_BACKLOG = 8


def _source_prefix(address: str) -> str:
    """The /24 (IPv4) or /64 (IPv6) network of *address*; the address itself when it does not parse."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return address
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))


def _canonical(value: Any, limit: int = MAX_FRAME_PAYLOAD) -> bytes:
    try:
        data = json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
    except (TypeError, ValueError) as exc:
        raise FrameError("Transport message is not serializable") from exc
    if len(data) > limit:
        raise FrameTooLarge("Transport message exceeds the frame bound")
    return data


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError("non-finite number")


def _strict_json(value: bytes) -> Any:
    try:
        return json.loads(value, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except RecursionError:
        # Deeply nested input from an unauthenticated peer is a malformed frame, not a crash.
        raise ValueError("nesting too deep") from None


def _b64d(value: Any, length: int | None, field: str, *, max_length: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise FrameError(f"{field} is malformed")
    try:
        result = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise FrameError(f"{field} is malformed") from exc
    if base64.b64encode(result).decode("ascii") != value:
        raise FrameError(f"{field} is not canonical base64")
    if length is not None and len(result) != length:
        raise FrameError(f"{field} has an invalid length")
    if max_length is not None and len(result) > max_length:
        raise FrameTooLarge(f"{field} exceeds the size bound")
    return result


def encode_frame(payload: bytes) -> bytes:
    """Encode exactly one bounded length-prefixed frame."""

    if not isinstance(payload, bytes):
        raise FrameError("Frame payload must be bytes")
    if not 1 <= len(payload) <= MAX_FRAME_PAYLOAD:
        raise FrameTooLarge("Frame payload is empty or exceeds the bound")
    return FRAME_HEADER.pack(len(payload)) + payload


def decode_frame(frame: bytes) -> bytes:
    if not isinstance(frame, bytes) or len(frame) < FRAME_HEADER.size:
        raise FrameError("Frame is truncated")
    (length,) = FRAME_HEADER.unpack(frame[:FRAME_HEADER.size])
    if not 1 <= length <= MAX_FRAME_PAYLOAD:
        raise FrameTooLarge("Frame length is outside the bound")
    if len(frame) != FRAME_HEADER.size + length:
        raise FrameError("Frame contains trailing or missing bytes")
    return frame[FRAME_HEADER.size:]


@dataclass(frozen=True)
class LANEndpoint:
    host: str
    port: int

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or len(self.host) > 255:
            raise TransportError("LAN endpoint host is malformed")
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError:
            raise TransportError("LAN endpoint must be a literal IP address") from None
        if not is_lan_address(address):
            raise TransportError("LAN endpoint must be a specific private address")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise TransportError("LAN endpoint port is malformed")


#: The exact field sets of a session hello and of a sealed frame; anything else is malformed.
_HELLO_FIELDS = frozenset({"counter", "device_id", "ephemeral_public", "exchange_public", "group_id", "nonce",
                           "session_id", "signature", "signing_public", "version"})
_FRAME_FIELDS = frozenset({"ciphertext", "counter", "nonce", "session_id", "version"})
#: A version-1 hello (no ephemeral key): recognised only to report "update needed".
_LEGACY_HELLO_FIELDS = _HELLO_FIELDS - {"ephemeral_public"}
#: The plain answer of a responder to a hello of another version.
_VERSION_REFUSAL_FIELDS = frozenset({"refused", "version"})
_LEGACY_HELLO_LABEL = b"localgatekeys|sync|session-hello|v1|"
#: Per hello version: (signature label, session salt label, session key label).
_LABELS = {
    2: (b"localgatekeys|sync|session-hello|v2|", b"localgatekeys|sync|session-salt|v2|",
        b"localgatekeys|sync|session-key|v2|"),
    3: (b"localgatekeys|sync|session-hello|v3|", b"localgatekeys|sync|session-salt|v3|",
        b"localgatekeys|sync|session-key|v3|"),
}
#: A sealed initiator hello and a sealed responder hello (version 3).
_SEALED_FIELDS = frozenset({"box", "eph", "signature", "version"})
_SEALED_REPLY_FIELDS = frozenset({"box", "version"})
_SEALED_LABEL = b"localgatekeys|sync|sealed-hello|v3|"
_SEALED_NONCE = bytes(12)


def _labels(version: Any) -> tuple[bytes, bytes, bytes]:
    if type(version) is not int or version not in _LABELS:
        raise AuthenticationError("Session hello version is not supported")
    return _LABELS[version]


def _is_version(value: Any, version: int = FRAME_VERSION) -> bool:
    """True only for the JSON integer *version* (not ``true`` or ``1.0``)."""
    return type(value) is int and value == version
