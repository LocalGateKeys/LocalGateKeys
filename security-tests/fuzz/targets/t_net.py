"""LAN sync: first frame (pre-auth), sync messages, pairing QR text and the enrollment request/reply."""
from __future__ import annotations

import base64
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from engine import Target
from localvault.sync import lan_sync_protocol as lsp
from localvault.sync import pairing
from localvault.sync import transport_hello as th
from localvault.sync.lan_sync_responder import _outer_offer_id
from localvault.sync.transport_frames import TransportError

NOW = int(time.time())
GROUP = "0f8b8c1e-4c1e-4a57-9d43-5b0b2d1f0a11"
RESP = pairing.DeviceIdentity.generate("responder-dev-1")
INIT = pairing.DeviceIdentity.generate("initiator-dev-1")


def _paired(identity):
    return pairing.PairedDevice(identity.device_id, GROUP, identity.signing_public_key, identity.exchange_public_key,
                                identity.fingerprint, 1000.0, identity.sign(b"enrollment"))


PEER = _paired(INIT)


# ------------------------------------------------------------- first frame (pre-auth)
def _hello_seeds() -> list[bytes]:
    out = []
    sid = os.urandom(th.SESSION_ID_BYTES)
    for v in (th.PLAIN_HELLO_VERSION, th.TRANSPORT_VERSION):
        try:
            h = th.create_session_hello(INIT, GROUP, sid, counter=5, version=v)
        except TypeError:
            h = th.create_session_hello(INIT, GROUP, sid, 5)
        out.append(h.to_bytes())
        if h.version == th.TRANSPORT_VERSION:
            payload, _ctx = th.seal_initiator_hello(h, RESP.exchange_public_key)
            out.append(payload)
    out.append(th.version_refusal())
    legacy = {"version": 1, "group_id": GROUP, "device_id": INIT.device_id, "session_id": "AAAA",
              "signing_public": base64.b64encode(INIT.signing_public_key).decode(), "signature": "x" * 88}
    out.append(json.dumps(legacy).encode())
    return out


def first_frame(data: bytes):
    if data.startswith(pairing.ENROLL_REQUEST_MAGIC):
        _outer_offer_id(data)
        return None
    th.parse_version_refusal(data)
    try:
        hello = th.SessionHello.from_bytes(data)
    except th.HelloVersionError as exc:
        if exc.version == 1:
            device_id = exc.raw.get("device_id")
            if isinstance(device_id, str):
                th.verify_legacy_hello(exc.raw, GROUP, PEER)
            return None
        if exc.version != th.TRANSPORT_VERSION:
            return None
        hello, seal = th.open_initiator_hello(exc.raw, RESP)
    # what _peer_for_hello does before any trust lookup
    {}.get(hello.device_id)
    th.verify_session_hello(hello, GROUP, PEER)
    return hello


# ------------------------------------------------------------- post-channel sync message
def _msg_seeds() -> list[bytes]:
    t = "0" * 32
    msgs = [
        {"type": "view", "group_id": GROUP, "epoch": 1, "transfer": t, "seq": 0, "total": 1, "size": 3, "view": "AAAA"},
        {"type": "next", "transfer": t, "seq": 1}, {"type": "ack", "transfer": t, "seq": 0},
        {"type": "error", "reason": "bad-view"}, {"type": "witness", "group_id": GROUP, "epoch": 2, "view": "AAAA"},
        {"type": "blob-get", "blob": "a" * 64, "seq": 0},
        {"type": "blob", "blob": "a" * 64, "seq": 0, "total": 1, "size": 4, "data": "AAAAAA=="},
        {"type": "features", "features": ["collections"]}, {"type": "heir-hello"},
        {"type": "name", "device_id": "dev-1", "name": "Pixel 8"},
    ]
    return [lsp.encode_message(m) for m in msgs]


def lan_message(data: bytes):
    return lsp.parse_message(data)


# ------------------------------------------------------------- pairing QR
OFFER = pairing.create_pairing_offer(RESP, GROUP, "192.168.100.200", 65000, now=NOW)


def _qr_seeds() -> list[bytes]:
    return [pairing._canonical(OFFER.bundle_dict())]


def pair_qr(data: bytes):
    """Input: the bundle JSON; the harness wraps it as the QR text the camera would read."""
    text = pairing.QR_PREFIX + base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
    try:
        value = json.loads(data)
        canon = pairing._canonical(value)
    except Exception:
        canon = None
    try:
        parsed = pairing.parse_qr_payload(text)
        pairing.PairingOffer.from_bundle_dict(parsed)
    except pairing.PairingError:
        pass
    if canon is not None:
        text2 = pairing.QR_PREFIX + base64.urlsafe_b64encode(canon).rstrip(b"=").decode("ascii")
        parsed = pairing.parse_qr_payload(text2)
        offer = pairing.PairingOffer.from_bundle_dict(parsed)
        pairing.enroll_version(offer)
        offer.public_dict()
        pairing.offer_qr_payload(offer)
        return offer
    return None


# ------------------------------------------------------------- enrollment request body (needs the QR)
INVITEE = pairing.DeviceIdentity.generate("invitee-dev-1")


def _enroll_seed() -> list[bytes]:
    raw = pairing.build_enrollment_request(OFFER, INVITEE, endpoint=("192.168.100.7", 4000), name="My phone", now=NOW)
    plain = pairing._decrypt_enrollment_request(OFFER, RESP, raw)
    raw2 = pairing.build_enrollment_request(OFFER, INVITEE, now=NOW)
    return [plain, pairing._decrypt_enrollment_request(OFFER, RESP, raw2)]


def _seal_request(body: bytes) -> bytes:
    eph = x25519.X25519PrivateKey.generate()
    shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(OFFER.inviter_exchange_public))
    key = pairing._hkdf(shared, OFFER.transcript_nonce, pairing._REQUEST_INFO + OFFER.offer_id.encode("ascii"))
    from cryptography.hazmat.primitives import serialization
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    header = {"offer_id": OFFER.offer_id, "eph": base64.b64encode(eph_pub).decode()}
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, body, pairing._canonical(header))
    return pairing.ENROLL_REQUEST_MAGIC + pairing._canonical({**header, "nonce": base64.b64encode(nonce).decode(),
                                                               "ct": base64.b64encode(ct).decode()})


def enroll_body(data: bytes):
    raw = _seal_request(data)
    known = {INVITEE.device_id: (INVITEE.signing_public_key, INVITEE.exchange_public_key)}
    for full in (False, True):
        s = pairing.PairingSession(OFFER)
        try:
            s.accept_enrollment(RESP, raw, now=NOW, reserved_ids=frozenset({"reserved-1"}), known_keys=known, full=full)
        except pairing.PairingError:
            if full:
                raise
            continue
    return True


_SEED_OUTER: dict = {}


def enroll_outer(data: bytes):
    """Raw request bytes from the network (no key): must never get past AES-GCM with changed crypto fields."""
    raw = pairing.ENROLL_REQUEST_MAGIC + data
    _outer_offer_id(raw)
    s = pairing.PairingSession(OFFER)
    s.accept_enrollment(RESP, raw, now=NOW)
    outer = json.loads(data)
    fields = {k: outer[k] for k in ("eph", "nonce", "ct", "offer_id")}
    return "ACCEPTED" if fields != _SEED_OUTER else None


def _outer_seeds() -> list[bytes]:
    raw = pairing.build_enrollment_request(OFFER, INVITEE, now=NOW)
    outer = json.loads(raw[len(pairing.ENROLL_REQUEST_MAGIC):])
    _SEED_OUTER.update({k: outer[k] for k in ("eph", "nonce", "ct", "offer_id")})
    return [raw[len(pairing.ENROLL_REQUEST_MAGIC):]]


TARGETS = {
    "lan_first_frame": Target("lan_first_frame", first_frame, _hello_seeds, (TransportError,), kind="json"),
    "lan_message": Target("lan_message", lan_message, _msg_seeds, (lsp.LanSyncError,), kind="json"),
    "pair_qr": Target("pair_qr", pair_qr, _qr_seeds, (pairing.PairingError,), kind="json"),
    "enroll_body": Target("enroll_body", enroll_body, _enroll_seed, (pairing.PairingError,), kind="json"),
    "enroll_outer": Target("enroll_outer", enroll_outer, _outer_seeds, (pairing.PairingError,), kind="json",
                           oracle=lambda d, r: "enrollment accepted without the key" if r == "ACCEPTED" else None),
}
