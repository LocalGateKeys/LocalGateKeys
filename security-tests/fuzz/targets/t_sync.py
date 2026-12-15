"""Folder sync files an outsider (the cloud provider) or a group member can write: view files, view signatures,
the keyring, removal notices, attachment blobs and LAN attachment messages."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from engine import Target
from localvault.sync import attachment_sync as att
from localvault.sync import engine as eng
from localvault.sync import group as grp
from localvault.sync import keyring as kr
from localvault.sync import removal
from localvault.sync.pairing import DeviceIdentity
from localvault.sync.vault_bridge_unwrap import check_remote_state
from localvault.updates import canonical_json

CHEAP = (1024, 1, 1)
PW = "correct horse battery staple 42"
A = DeviceIdentity.generate("dev-a")
B = DeviceIdentity.generate("dev-b")
RING, GK = kr.create_group(PW, A, "Laptop", _kdf_override=CHEAP)
RING_BYTES = canonical_json(RING)
NOW = int(time.time())

WEB = {"ns": "entry", "record": {"kind": "web", "id": "entry:e1", "origin": "https://example.com", "username": "a",
                                 "password": "p", "title": "Ex", "updated_at": 5}}
STATES = [eng.ItemState("entry:e1", {"dev-a": 3, "dev-b": 1}, False, None, WEB),
          eng.ItemState("item:gone", {"dev-a": 2}, True, 1700000000, None)]


def _view(states, **kw) -> bytes:
    return grp.encode_view(GK, "dev-a", 9, states, NOW, **kw)


SEED_VIEWS = [_view(STATES), _view(STATES, vault_generation=4, witness={"dev-b": 2})]
_SEED_DECODED = [grp.decode_view(GK, v).states for v in SEED_VIEWS]


def view_raw(data: bytes):
    v = grp.decode_view(GK, data, expected_device_id="dev-a")
    return v


def _view_oracle(data, v) -> str | None:
    if v.states not in _SEED_DECODED:
        return "view accepted with item states no seed carried (AEAD bypass?)"
    return None


# ---------- post-auth records (a member holding G)
def _record_seeds() -> list[bytes]:
    recs = []
    for s in STATES:
        recs.append({"id": s.item_id, "vv": dict(s.vv), "deleted": s.deleted, "deleted_at": s.deleted_at,
                     "plain": s.item})
    return [json.dumps(recs).encode()]


def _seal_records(recs) -> bytes:
    sealed = []
    for r in recs:
        if not isinstance(r, dict):
            sealed.append(r)
            continue
        r = dict(r)
        plain = r.pop("plain", None)
        try:
            body = b"" if plain is None else (plain.encode() if isinstance(plain, str) else canonical_json(plain))
            aad = grp._item_aad(r.get("id"), r.get("vv"), r.get("deleted"), r.get("deleted_at"), GK.epoch)
            nonce = os.urandom(12)
            r["ct"] = base64.b64encode(nonce + AESGCM(GK.record_key()).encrypt(nonce, body, aad)).decode()
        except (TypeError, ValueError):
            r["ct"] = base64.b64encode(os.urandom(40)).decode()
        sealed.append(r)
    header = canonical_json({"format": grp.FORMAT, "group_id": GK.group_id, "device_id": "dev-a", "epoch": GK.epoch,
                             "counter": 9, "written_at": NOW})
    nonce = os.urandom(12)
    try:
        payload = canonical_json(sealed)
    except (TypeError, ValueError):
        payload = json.dumps(sealed).encode()
    return grp.MAGIC + header + b"\n" + nonce + AESGCM(GK.file_key()).encrypt(nonce, payload, header)


def view_records(data: bytes):
    try:
        recs = json.loads(data)
    except ValueError:
        return None
    if not isinstance(recs, list):
        recs = [recs]
    v = grp.decode_view(GK, _seal_records(recs))
    for s in v.states:
        check_remote_state(s)
    local = {s.item_id: s for s in STATES}
    eng.merge(local, v.states)
    return v


# ---------- view signature file (pre-auth)
def _sig_seeds() -> list[bytes]:
    return [grp.sign_view(SEED_VIEWS[0], A.signing_key)] if hasattr(A, "signing_key") else []


def view_sig(data: bytes):
    header, _hb, _end = grp._read_header(SEED_VIEWS[0])
    key = grp.verify_view_signature(data, SEED_VIEWS[0], header)
    return key


def _sig_oracle(data, key) -> str | None:
    return None if key == A.signing_public_key else "view signature accepted for another key"


# ---------- keyring (pre-auth: anyone who can write the folder)
# A rotated keyring (epoch + 1, new password) is a second seed, so the rotation path is fuzzed too.
_ROTATED, _GK2 = kr.rotate(RING, GK, A, PW + " rotated", _kdf_override=CHEAP)
ROTATED_BYTES = canonical_json(_ROTATED)


def keyring_file(data: bytes):
    ring = kr.parse_keyring(data)
    kr.verify_keyring_structure(ring, _kdf_override=CHEAP)
    kr.member_signing_keys(ring)
    kr.share_version(ring)
    kr.keyring_metadata(ring)
    kr.approved_members(ring)
    kr.listed_with_key(ring, A)
    got = kr.accept_keyring(ring, GK, A, _kdf_override=CHEAP)
    kr.member_names(ring, got)
    return got


def _ring_oracle(data, got) -> str | None:
    if (got.key, got.epoch) not in ((GK.key, GK.epoch), (_GK2.key, _GK2.epoch)):
        return f"tampered keyring accepted with a new key (epoch {got.epoch})"
    return None


def keyring_join(data: bytes):
    """The joining side: a keyring read from the folder plus the sync password (KDF bounds come from the file)."""
    ring = kr.parse_keyring(data)
    out, gk = kr.join_with_password(ring, PW, B, "Phone", _kdf_override=CHEAP)
    return gk


def _join_oracle(data, gk) -> str | None:
    return None if gk.key == GK.key else "join produced a different group key from a tampered keyring"


# ---------- removal notice
WATCH = removal.Watch(GK.group_id, "dev-b", GK.epoch, "install-b", "C:/sync", {"dev-a": base64.b64encode(A.signing_public_key).decode()})
_RING_WITHOUT_B = canonical_json(dict(RING, epoch=GK.epoch + 1))


# A signature change must stop the run rather than leave the target fuzzing an empty seed.
NOTICE_SEED = removal.make_notice(A.signing_key, group_id=GK.group_id, device_id="dev-b", epoch=GK.epoch + 1,
                                  signer="dev-a", now=NOW)


def _notice_seeds() -> list[bytes]:
    return [NOTICE_SEED]


def notice(data: bytes):
    removal.parse_notice(data)
    return removal.verify_notice(data, WATCH, _RING_WITHOUT_B)


SEED_NOTICE = notice(NOTICE_SEED)


def _notice_oracle(data, got) -> str | None:
    """An accepted notice removes a device: only the signed seed's content may be accepted."""
    return None if got == SEED_NOTICE else "modified removal notice accepted: " + repr(got)[:300]


# ---------- attachment blob + LAN attachment messages
KEY = b"K" * 32
AID = str(uuid.UUID(int=9))
DATA = b"attachment body"
BLOB = att.seal_blob(KEY, AID, DATA)
REF = att.AttachmentRef(AID, att.blob_id(BLOB), len(BLOB), "f.txt", "text/plain", len(DATA),
                        hashlib.sha256(DATA).hexdigest(), KEY)


def blob(data: bytes):
    att.check_blob_shape(data)
    ref = att.AttachmentRef(AID, att.blob_id(data), len(data), "f.txt", "text/plain", len(DATA),
                            hashlib.sha256(DATA).hexdigest(), KEY) if len(data) == len(BLOB) else REF
    out = att.open_blob(data, ref)
    return out


def _blob_oracle(data, out) -> str | None:
    return None if out == DATA and data == BLOB else "blob opened from modified bytes"


def att_msg(data: bytes):
    try:
        msg = json.loads(data)
    except ValueError:
        return None
    if not isinstance(msg, dict):
        return None
    m = att.parse_message(msg)
    if "ref" in msg or "attachment" in msg:
        att.AttachmentRef.from_value(msg.get("ref") or msg.get("attachment"))
    return m


def _att_seeds() -> list[bytes]:
    return [json.dumps(att.blob_get(REF.blob, 0)).encode(), json.dumps(att.blob_chunk(BLOB, 0)).encode(),
            json.dumps({"ref": REF.to_dict()}).encode()]


TARGETS = {
    "view_raw": Target("view_raw", view_raw, lambda: list(SEED_VIEWS), (grp.SyncFormatError,), oracle=_view_oracle),
    "view_records": Target("view_records", view_records, _record_seeds, (grp.SyncFormatError, eng.EngineError),
                           kind="json"),
    "view_sig": Target("view_sig", view_sig, _sig_seeds, (grp.SyncFormatError,), kind="json", oracle=_sig_oracle),
    "keyring_file": Target("keyring_file", keyring_file, lambda: [RING_BYTES, ROTATED_BYTES], (kr.KeyringError,),
                           kind="json", oracle=_ring_oracle),
    "keyring_join": Target("keyring_join", keyring_join, lambda: [RING_BYTES], (kr.KeyringError,), kind="json",
                           oracle=_join_oracle),
    "removal_notice": Target("removal_notice", notice, _notice_seeds, (removal.RemovalError,), kind="json",
                             oracle=_notice_oracle),
    "blob": Target("blob", blob, lambda: [BLOB], (att.AttachmentSyncError,), oracle=_blob_oracle),
    "att_msg": Target("att_msg", att_msg, _att_seeds, (att.AttachmentSyncError,), kind="json"),
}
