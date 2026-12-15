"""Session hellos, sealing, the secure channel and retry helpers (re-exported by transport)."""
from __future__ import annotations

import dataclasses
import hashlib
import secrets
import struct
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .pairing import (
    DeviceIdentity,
    PairedDevice,
)
from .state import SyncState
from .transport_frames import (
    _FRAME_FIELDS,
    _HELLO_FIELDS,
    _LABELS,
    _LEGACY_HELLO_FIELDS,
    _LEGACY_HELLO_LABEL,
    _SEALED_FIELDS,
    _SEALED_LABEL,
    _SEALED_NONCE,
    _SEALED_REPLY_FIELDS,
    _VERSION_REFUSAL_FIELDS,
    FRAME_VERSION,
    MAX_FIRST_FRAME_BYTES,
    MAX_MESSAGE_BYTES,
    NONCE_BYTES,
    PLAIN_HELLO_VERSION,
    SEALED_HELLO_PLAINTEXT_BYTES,
    SESSION_ID_BYTES,
    TRANSPORT_VERSION,
    AuthenticationError,
    FrameError,
    FrameTooLarge,
    ReplayError,
    TransportCancelled,
    TransportError,
    _b64d,
    _b64e,
    _canonical,
    _is_version,
    _labels,
    _strict_json,
    decode_frame,
    encode_frame,
)


class EphemeralSecret:
    """The X25519 ephemeral private key of one session hello, usable for exactly one derivation.

    :meth:`take` hands it out once and forgets it; :meth:`wipe` forgets it unused
    (a failed handshake).  Python cannot overwrite the key's memory, but no
    reference to it survives the derivation.
    """

    __slots__ = ("_key",)

    def __init__(self, key: x25519.X25519PrivateKey) -> None:
        self._key: x25519.X25519PrivateKey | None = key

    def take(self) -> x25519.X25519PrivateKey:
        key, self._key = self._key, None
        if key is None:
            raise AuthenticationError("Session ephemeral key was already used or wiped")
        return key

    def wipe(self) -> None:
        self._key = None

    @property
    def used(self) -> bool:
        return self._key is None

    def __repr__(self) -> str:
        return "EphemeralSecret(<redacted>)"


@dataclass(frozen=True)
class SessionHello:
    session_id: bytes
    group_id: str
    device_id: str
    signing_public: bytes
    exchange_public: bytes
    ephemeral_public: bytes
    nonce: bytes
    counter: int
    signature: bytes
    #: 2: the clear-text hello; 3: the hello inside a sealed frame (another signature label).
    version: int = PLAIN_HELLO_VERSION
    #: Set only on a hello this device created (never parsed or serialised).
    ephemeral_secret: EphemeralSecret | None = field(default=None, repr=False, compare=False)

    def unsigned_dict(self) -> dict[str, Any]:
        return {"version": self.version, "session_id": _b64e(self.session_id),
                "group_id": self.group_id, "device_id": self.device_id,
                "signing_public": _b64e(self.signing_public),
                "exchange_public": _b64e(self.exchange_public),
                "ephemeral_public": _b64e(self.ephemeral_public),
                "nonce": _b64e(self.nonce), "counter": self.counter}

    def signing_bytes(self) -> bytes:
        return _labels(self.version)[0] + _canonical(self.unsigned_dict())

    def to_bytes(self) -> bytes:
        result = dict(self.unsigned_dict())
        result["signature"] = _b64e(self.signature)
        return _canonical(result)

    @classmethod
    def from_bytes(cls, value: bytes, *, version: int = PLAIN_HELLO_VERSION) -> SessionHello:
        """Parse a hello of *version* (2: a clear-text first frame; 3: the inside of a sealed one).

        A first frame of another version (a signed hello, or a sealed frame) raises
        :class:`HelloVersionError` carrying the parsed object.
        """
        if not isinstance(value, bytes) or len(value) > MAX_MESSAGE_BYTES:
            raise FrameTooLarge("Session hello exceeds the bound")
        try:
            raw = _strict_json(value)
        except (ValueError, TypeError):
            raise FrameError("Session hello is malformed") from None
        if (isinstance(raw, Mapping) and type(raw.get("version")) is int and raw["version"] != version
                and "signature" in raw):
            raise HelloVersionError(raw["version"], raw)
        if not isinstance(raw, Mapping) or set(raw) != _HELLO_FIELDS:
            raise FrameError("Session hello is malformed")
        if version not in _LABELS or not _is_version(raw["version"], version):
            raise FrameError("Unsupported session hello")
        counter = raw.get("counter")
        if type(counter) is not int or not 0 <= counter <= 2**63 - 1:
            raise FrameError("Session hello counter is malformed")
        return cls(
            session_id=_b64d(raw.get("session_id"), SESSION_ID_BYTES, "session id"),
            group_id=_hello_id(raw.get("group_id"), "group id"), device_id=_hello_id(raw.get("device_id"), "device id"),
            signing_public=_b64d(raw.get("signing_public"), 32, "signing public key"),
            exchange_public=_b64d(raw.get("exchange_public"), 32, "exchange public key"),
            ephemeral_public=_b64d(raw.get("ephemeral_public"), 32, "ephemeral public key"),
            nonce=_b64d(raw.get("nonce"), 32, "session nonce"), counter=counter,
            signature=_b64d(raw.get("signature"), 64, "session signature"), version=version,
        )


class HelloVersionError(FrameError):
    """A first frame that is a signed hello of another protocol ``version``; never used for a key."""

    def __init__(self, version: int, raw: Mapping[str, Any]) -> None:
        super().__init__(f"Session hello version {version} is not supported")
        self.version = version
        self.raw = raw


def version_refusal() -> bytes:
    """The plain frame payload a responder sends for a hello of another version."""
    return _canonical({"refused": "version", "version": TRANSPORT_VERSION})


def parse_version_refusal(value: bytes) -> int | None:
    """The version a peer announced in a version refusal, or None when *value* is not one."""
    if not isinstance(value, bytes) or len(value) > 256:
        return None
    try:
        raw = _strict_json(value)
    except (ValueError, TypeError):
        return None
    if (isinstance(raw, Mapping) and set(raw) == _VERSION_REFUSAL_FIELDS and raw["refused"] == "version"
            and type(raw["version"]) is int and 1 <= raw["version"] <= 2**31 - 1
            and raw["version"] != TRANSPORT_VERSION):
        return raw["version"]
    return None


def verify_legacy_hello(raw: Mapping[str, Any], expected_group_id: str, trusted_peer: PairedDevice) -> str:
    """The device id of a version-1 hello whose signature verifies under *trusted_peer*'s pinned key.

    Used ONLY to tell the user that a paired device needs an update: nothing is
    derived from a version-1 hello and it never gets a session.
    """
    if not isinstance(raw, Mapping) or set(raw) != _LEGACY_HELLO_FIELDS or raw.get("version") != 1:
        raise FrameError("Session hello is malformed")
    if (raw.get("group_id") != expected_group_id or raw.get("device_id") != trusted_peer.device_id
            or raw.get("signing_public") != _b64e(trusted_peer.signing_public)):
        raise AuthenticationError("Session device key is not pinned")
    unsigned = {k: v for k, v in raw.items() if k != "signature"}
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(trusted_peer.signing_public).verify(
            _b64d(raw.get("signature"), 64, "session signature"), _LEGACY_HELLO_LABEL + _canonical(unsigned))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise AuthenticationError("Session hello signature is invalid") from exc
    return trusted_peer.device_id


def create_session_hello(identity: DeviceIdentity, group_id: str, session_id: bytes,
                         *, counter: int = 1, version: int = PLAIN_HELLO_VERSION, _nonce: bytes | None = None,
                         _ephemeral: bytes | None = None) -> SessionHello:
    """A signed hello with a fresh ephemeral key (``ephemeral_secret``, good for one derivation).

    *version* 3 is the hello sent inside a sealed frame (:func:`seal_initiator_hello`).
    ``_nonce`` and ``_ephemeral`` (a 32-byte X25519 private key) exist only for the test vectors.
    """
    _labels(version)
    if not isinstance(identity, DeviceIdentity) or not isinstance(group_id, str) or not group_id:
        raise AuthenticationError("Session identity or group is malformed")
    if not isinstance(session_id, bytes) or len(session_id) != SESSION_ID_BYTES:
        raise AuthenticationError("Session ID is malformed")
    if type(counter) is not int or not 0 <= counter <= 2**63 - 1:
        raise AuthenticationError("Session counter is malformed")
    if _ephemeral is None:
        eph = x25519.X25519PrivateKey.generate()
    elif isinstance(_ephemeral, bytes) and len(_ephemeral) == 32:
        eph = x25519.X25519PrivateKey.from_private_bytes(_ephemeral)
    else:
        raise AuthenticationError("Session ephemeral key is malformed")
    eph_public = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    hello = SessionHello(session_id, group_id, identity.device_id, identity.signing_public_key,
                         identity.exchange_public_key, eph_public, _nonce or secrets.token_bytes(32), counter, b"",
                         version)
    return dataclasses.replace(hello, signature=identity.sign(hello.signing_bytes()),
                               ephemeral_secret=EphemeralSecret(eph))


def verify_session_hello(hello: SessionHello, expected_group_id: str,
                         trusted_peer: PairedDevice) -> None:
    if not isinstance(hello, SessionHello) or not isinstance(trusted_peer, PairedDevice):
        raise AuthenticationError("Session hello or trust record is malformed")
    if hello.group_id != expected_group_id or hello.group_id != trusted_peer.group_id:
        raise AuthenticationError("Session group mismatch")
    if hello.device_id != trusted_peer.device_id or hello.signing_public != trusted_peer.signing_public:
        raise AuthenticationError("Session device key is not pinned")
    if hashlib.sha256(hello.signing_public).hexdigest() != trusted_peer.fingerprint:
        raise AuthenticationError("Session device fingerprint is not pinned")
    if hello.exchange_public != trusted_peer.exchange_public:
        raise AuthenticationError("Session exchange key is not pinned")
    if hello.ephemeral_public in (hello.exchange_public, bytes(32)):
        raise AuthenticationError("Session ephemeral key is malformed")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(hello.signing_public).verify(
            hello.signature, hello.signing_bytes())
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise AuthenticationError("Session hello signature is invalid") from exc


def _hello_id(value: Any, what: str) -> str:
    """A hello identifier: a non-empty str of bounded length (a cast is not a check, F-06)."""
    if not isinstance(value, str) or not value or len(value) > 512:
        raise FrameError(f"Session hello {what} is malformed")
    return value


def _exchange(private: x25519.X25519PrivateKey, public: bytes, what: str) -> bytes:
    """X25519; an all-zero result (a low-order peer key) is refused like a malformed key."""
    try:
        shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(public))
    except (ValueError, TypeError) as exc:
        raise AuthenticationError(f"Peer {what} key is malformed") from exc
    if shared == bytes(32):
        raise AuthenticationError(f"Peer {what} key is malformed")
    return shared


def _derive_key(local: DeviceIdentity, remote: PairedDevice, session_id: bytes, transcript: bytes,
                local_hello: SessionHello, remote_hello: SessionHello) -> bytes:
    """Session key: HKDF-SHA256 over ``X25519(own eph, peer eph) || X25519(own static, peer static)``.

    Consumes *local_hello*'s ephemeral secret: a second derivation from the same
    hello fails, and nothing keeps the ephemeral private key afterwards.
    """
    if len(session_id) != SESSION_ID_BYTES or len(transcript) > MAX_MESSAGE_BYTES:
        raise AuthenticationError("Session transcript is malformed")
    if local_hello.version != remote_hello.version:
        raise AuthenticationError("Session hellos have different versions")
    _sig_label, salt_label, key_label = _labels(local_hello.version)
    secret = local_hello.ephemeral_secret
    if not isinstance(secret, EphemeralSecret):
        raise AuthenticationError("Local session hello has no ephemeral key")
    eph = secret.take()
    try:
        own_public = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if own_public != local_hello.ephemeral_public:
            raise AuthenticationError("Local session hello does not carry its ephemeral key")
        ephemeral = _exchange(eph, remote_hello.ephemeral_public, "ephemeral")
    finally:
        del eph
    static = _exchange(local.exchange_key, remote.exchange_public, "exchange")
    salt = hashlib.sha256(salt_label + transcript).digest()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=key_label + session_id).derive(ephemeral + static)


# --- sealed hello (version 3) ------------------------------------------------------------------


class SealContext:
    """The sealing secret of one sealed-hello exchange: ``es = X25519(x_i, S_R)``, ``X_i`` and ``S_R``.

    Kept only for the length of one handshake; :meth:`wipe` drops the secret.
    """

    __slots__ = ("_shared", "initiator_ephemeral", "responder_static")

    def __init__(self, shared: bytes, initiator_ephemeral: bytes, responder_static: bytes) -> None:
        self._shared: bytes | None = shared
        self.initiator_ephemeral = initiator_ephemeral
        self.responder_static = responder_static

    def key(self, role: str) -> bytes:
        if self._shared is None:
            raise AuthenticationError("Sealed hello secret was already wiped")
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=self.initiator_ephemeral + self.responder_static,
                    info=_SEALED_LABEL + role.encode("ascii")).derive(self._shared)

    def aad(self) -> bytes:
        return _SEALED_LABEL + self.initiator_ephemeral

    def wipe(self) -> None:
        self._shared = None

    def __repr__(self) -> str:
        return "SealContext(<redacted>)"


def _pad_hello(hello: SessionHello) -> bytes:
    inner = hello.to_bytes()
    room = SEALED_HELLO_PLAINTEXT_BYTES - 2
    if len(inner) > room:
        raise FrameTooLarge("Session hello does not fit a sealed hello")
    return struct.pack(">H", len(inner)) + inner + bytes(room - len(inner))


def _unpad_hello(plain: bytes) -> SessionHello:
    if len(plain) != SEALED_HELLO_PLAINTEXT_BYTES:
        raise FrameError("Sealed hello is malformed")
    (length,) = struct.unpack(">H", plain[:2])
    if not 1 <= length <= SEALED_HELLO_PLAINTEXT_BYTES - 2 or any(plain[2 + length:]):
        raise FrameError("Sealed hello padding is malformed")
    return SessionHello.from_bytes(plain[2:2 + length], version=TRANSPORT_VERSION)


def seal_initiator_hello(hello: SessionHello, responder_exchange_public: bytes, *,
                         _ephemeral: bytes | None = None) -> tuple[bytes, SealContext]:
    """The first frame payload of a version-3 connection and its :class:`SealContext`.

    ``{"box","eph","signature":"","version":3}``: ``box`` = AES-256-GCM over the padded
    version-3 hello, under a key only the holder of *responder_exchange_public* can derive.
    ``signature`` is always empty; it is there so a released (version-2) build answers with
    its version refusal instead of closing.  ``_ephemeral`` exists only for the test vectors.
    """
    if not isinstance(hello, SessionHello) or hello.version != TRANSPORT_VERSION:
        raise AuthenticationError("A version-3 session hello is required")
    if not isinstance(responder_exchange_public, bytes) or len(responder_exchange_public) != 32:
        raise AuthenticationError("Peer exchange key is malformed")
    if _ephemeral is None:
        eph = x25519.X25519PrivateKey.generate()
    elif isinstance(_ephemeral, bytes) and len(_ephemeral) == 32:
        eph = x25519.X25519PrivateKey.from_private_bytes(_ephemeral)
    else:
        raise AuthenticationError("Sealed hello ephemeral key is malformed")
    eph_public = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    try:
        shared = _exchange(eph, responder_exchange_public, "exchange")
    finally:
        del eph
    context = SealContext(shared, eph_public, responder_exchange_public)
    box = AESGCM(context.key("initiator")).encrypt(_SEALED_NONCE, _pad_hello(hello), context.aad())
    payload = _canonical({"box": _b64e(box), "eph": _b64e(eph_public), "signature": "",
                          "version": TRANSPORT_VERSION})
    return payload, context


def open_initiator_hello(raw: Mapping[str, Any], identity: DeviceIdentity) -> tuple[SessionHello, SealContext]:
    """Responder side: the hello inside a parsed sealed first frame (``HelloVersionError.raw``).

    Raises :class:`TransportError` for anything that is not a sealed hello to *identity*;
    the caller closes the connection without an answer.
    """
    if (not isinstance(raw, Mapping) or set(raw) != _SEALED_FIELDS
            or not _is_version(raw["version"], TRANSPORT_VERSION) or raw["signature"] != ""):
        raise FrameError("Sealed hello is malformed")
    eph_public = _b64d(raw["eph"], 32, "sealed hello key")
    box = _b64d(raw["box"], SEALED_HELLO_PLAINTEXT_BYTES + 16, "sealed hello")
    own_static = identity.exchange_public_key
    context = SealContext(_exchange(identity.exchange_key, eph_public, "sealed hello"), eph_public, own_static)
    try:
        plain = AESGCM(context.key("initiator")).decrypt(_SEALED_NONCE, box, context.aad())
    except (InvalidTag, ValueError):
        context.wipe()
        raise AuthenticationError("Sealed hello is not for this device") from None
    return _unpad_hello(plain), context


def seal_responder_hello(hello: SessionHello, context: SealContext) -> bytes:
    """The responder's answer: ``{"box","version":3}``, its padded version-3 hello sealed under *context*."""
    if not isinstance(hello, SessionHello) or hello.version != TRANSPORT_VERSION:
        raise AuthenticationError("A version-3 session hello is required")
    box = AESGCM(context.key("responder")).encrypt(_SEALED_NONCE, _pad_hello(hello), context.aad())
    return _canonical({"box": _b64e(box), "version": TRANSPORT_VERSION})


def open_responder_hello(value: bytes, context: SealContext) -> SessionHello:
    """Initiator side: the responder's version-3 hello from its sealed answer."""
    if not isinstance(value, bytes) or len(value) > MAX_FIRST_FRAME_BYTES:
        raise FrameTooLarge("Sealed hello exceeds the bound")
    try:
        raw = _strict_json(value)
    except (ValueError, TypeError):
        raise FrameError("Sealed hello is malformed") from None
    if not isinstance(raw, Mapping) or set(raw) != _SEALED_REPLY_FIELDS or not _is_version(
            raw["version"], TRANSPORT_VERSION):
        raise FrameError("Sealed hello is malformed")
    box = _b64d(raw["box"], SEALED_HELLO_PLAINTEXT_BYTES + 16, "sealed hello")
    try:
        plain = AESGCM(context.key("responder")).decrypt(_SEALED_NONCE, box, context.aad())
    except (InvalidTag, ValueError):
        raise AuthenticationError("Sealed hello answer is not from the expected peer") from None
    return _unpad_hello(plain)


class SecureChannel:
    """AEAD channel with strict counters and an optional lifecycle guard."""

    def __init__(self, key: bytes, *, session_id: bytes, role: str,
                 max_payload: int = MAX_MESSAGE_BYTES,
                 authorization: Callable[[], None] | None = None) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise AuthenticationError("Session key must be 32 bytes")
        if not isinstance(session_id, bytes) or len(session_id) != SESSION_ID_BYTES:
            raise AuthenticationError("Session ID is malformed")
        if role not in {"initiator", "responder"}:
            raise AuthenticationError("Session role is malformed")
        if type(max_payload) is not int or not 1 <= max_payload <= MAX_MESSAGE_BYTES:
            raise AuthenticationError("Session payload bound is malformed")
        if authorization is not None and not callable(authorization):
            raise AuthenticationError("Session authorization guard is malformed")
        self._key = key
        self.session_id = session_id
        self.role = role
        self.max_payload = max_payload
        self._send_counter = 0
        self._last_received = 0
        self._authorization = authorization
        self._send_prefix = hashlib.sha256(key + b"send|" + role.encode()).digest()[:4]
        peer_role = "responder" if role == "initiator" else "initiator"
        self._receive_prefix = hashlib.sha256(key + b"send|" + peer_role.encode()).digest()[:4]

    @classmethod
    def from_paired_identities(cls, local: DeviceIdentity, remote: PairedDevice,
                               *, group_id: str, session_id: bytes, role: str,
                               local_hello: SessionHello, remote_hello: SessionHello,
                               state: SyncState | None = None) -> SecureChannel:
        verify_session_hello(remote_hello, group_id, remote)
        if (local_hello.group_id != group_id or local_hello.device_id != local.device_id
                or local_hello.session_id != session_id or remote_hello.session_id != session_id):
            raise AuthenticationError("Session hello binding is invalid")
        if state is not None and not isinstance(state, SyncState):
            raise AuthenticationError("Sync state is malformed")
        if local_hello.signing_public != local.signing_public_key:
            raise AuthenticationError("Local session hello belongs to another identity")
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(local.signing_public_key).verify(
                local_hello.signature, local_hello.signing_bytes())
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AuthenticationError("Local session hello signature is invalid") from exc
        # Both directions derive the same transcript while retaining the
        # explicit device binding.  Sorting by encoded hello avoids a role-
        # dependent key while the signed hellos still prevent substitution.
        transcript = b"".join(sorted((local_hello.to_bytes(), remote_hello.to_bytes())))
        authorization = state.channel_authorizer(remote.device_id) if state is not None else None
        return cls(_derive_key(local, remote, session_id, transcript, local_hello, remote_hello),
                   session_id=session_id, role=role, authorization=authorization)

    def _check_authorized(self) -> None:
        if self._authorization is not None:
            self._authorization()

    def seal(self, payload: bytes) -> bytes:
        self._check_authorized()
        if not isinstance(payload, bytes) or not 1 <= len(payload) <= self.max_payload:
            raise FrameTooLarge("Encrypted message exceeds the bound")
        if self._send_counter >= 2**63 - 1:
            raise ReplayError("Session counter exhausted")
        self._send_counter += 1
        counter = self._send_counter
        nonce = self._send_prefix + counter.to_bytes(8, "big")
        metadata = {"version": FRAME_VERSION, "session_id": _b64e(self.session_id),
                    "counter": counter, "nonce": _b64e(nonce)}
        aad = _canonical(metadata)
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, aad)
        return encode_frame(_canonical({**metadata, "ciphertext": _b64e(ciphertext)}))

    def open(self, frame: bytes) -> bytes:
        self._check_authorized()
        payload = decode_frame(frame)
        if len(payload) > self.max_payload + 4096:
            raise FrameTooLarge("Encrypted frame exceeds the bound")
        try:
            raw = _strict_json(payload)
        except (ValueError, TypeError):
            raise FrameError("Encrypted frame is malformed") from None
        if not isinstance(raw, Mapping) or set(raw) != _FRAME_FIELDS:
            raise FrameError("Encrypted frame is malformed")
        if not _is_version(raw["version"]):
            raise FrameError("Unsupported encrypted frame")
        if raw.get("session_id") != _b64e(self.session_id):
            raise AuthenticationError("Encrypted frame belongs to another session")
        counter = raw.get("counter")
        if type(counter) is not int or not 1 <= counter <= 2**63 - 1:
            raise FrameError("Encrypted frame counter is malformed")
        if counter <= self._last_received:
            raise ReplayError("Duplicate or out-of-order encrypted frame")
        nonce = _b64d(raw.get("nonce"), NONCE_BYTES, "encrypted nonce")
        if nonce[:4] != self._receive_prefix or int.from_bytes(nonce[4:], "big") != counter:
            raise AuthenticationError("Encrypted nonce is not bound to the session direction")
        ciphertext = _b64d(raw.get("ciphertext"), None, "encrypted payload",
                            max_length=self.max_payload + 16)
        metadata = {"version": FRAME_VERSION, "session_id": _b64e(self.session_id),
                    "counter": counter, "nonce": _b64e(nonce)}
        try:
            result = AESGCM(self._key).decrypt(nonce, ciphertext, _canonical(metadata))
        except (InvalidTag, ValueError):
            raise AuthenticationError("Encrypted frame authentication failed") from None
        if len(result) > self.max_payload:
            raise FrameTooLarge("Decrypted message exceeds the bound")
        self._last_received = counter
        return result


def establish_channel(local: DeviceIdentity, remote: PairedDevice, *, group_id: str,
                      session_id: bytes, role: str,
                      local_hello: SessionHello, remote_hello: SessionHello,
                      state: SyncState | None = None) -> SecureChannel:
    return SecureChannel.from_paired_identities(local, remote, group_id=group_id,
                                                session_id=session_id, role=role,
                                                local_hello=local_hello, remote_hello=remote_hello,
                                                state=state)


class CancellationToken:
    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def check(self) -> None:
        if self.cancelled:
            raise TransportCancelled("Sync operation was cancelled")


@dataclass
class RetryBackoff:
    base_seconds: float = 1.0
    max_seconds: float = 300.0
    attempts: int = 0

    def next_delay(self) -> float:
        if not 0 < self.base_seconds <= self.max_seconds <= 3600:
            raise TransportError("Retry bounds are malformed")
        result = min(self.max_seconds, self.base_seconds * (2 ** min(self.attempts, 10)))
        self.attempts = min(self.attempts + 1, 31)
        return cast(float, result)  # int ** int is typed Any

    def reset(self) -> None:
        self.attempts = 0
