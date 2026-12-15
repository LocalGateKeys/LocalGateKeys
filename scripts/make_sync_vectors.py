"""Generate the deterministic desktop <-> iOS sync test vectors in ``tests/vectors/sync``.

Everything here is test-only.  Every key, salt, nonce and id is derived from fixed labels,
and the production formats run unmodified: the only difference from a real run is that the
random bytes come from the keyword-only ``_rand`` / ``nonce_source`` / ``_eph_seed`` hooks
(the keyring uses the PRODUCTION Argon2id parameters, 128 MiB x 4 passes x 4 lanes).

Usage::

    python scripts/make_sync_vectors.py [OUT_DIR]      # default: tests/vectors/sync

``tests/test_sync_vectors.py`` regenerates into a temporary directory and compares every
file byte for byte with the committed copies.
"""

# ruff: noqa: S101, S105  (generator self-checks use assert; the passwords are published test vectors)

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import sys
import unicodedata
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from localvault import licensing, passkeys
from localvault.item_schema import ItemSchemaError, validate_passkey_fields
from localvault.origin import OriginError
from localvault.sync import discovery, lan_sync
from localvault.sync import engine as sync_engine
from localvault.sync import keyring as kr
from localvault.sync import removal_records as rr
from localvault.sync import rotation_note as rn
from localvault.sync.engine import EngineError, ItemState, conflict_copy_id, implausible_vv, merge
from localvault.sync.folder_transport import MAX_COUNTER_JUMP, MAX_FILE_COUNTER, counter_verdict
from localvault.sync.group import (
    MAGIC,
    SIG_LABEL,
    GroupKey,
    SyncFormatError,
    decode_view,
    encode_view,
    sign_view,
    verify_view_signature,
)
from localvault.sync.lan_address import LAN_NETWORKS, is_lan_address
from localvault.sync.lan_sync import (
    CHUNK_BYTES,
    ERROR_REASONS,
    _view_message,
    encode_message,
    parse_message,
    split_view,
)
from localvault.sync.pairing import (
    DeviceIdentity,
    PairedDevice,
    PairingOffer,
    PairingSession,
    build_enrollment_request,
    enrollment_commit,
    enrollment_reveal,
    offer_qr_payload,
    open_enrollment_reply,
    open_enrollment_reveal,
    parse_qr_payload,
    seal_enrollment_reply,
)
from localvault.sync.transport import (
    SEALED_HELLO_PLAINTEXT_BYTES,
    SecureChannel,
    create_session_hello,
    open_initiator_hello,
    open_responder_hello,
    seal_initiator_hello,
    seal_responder_hello,
    version_refusal,
)
from localvault.sync.vault_bridge import (
    CATALOG_ID_PREFIX,
    CONFLICT_SUFFIX,
    _catalog_record,
    _check_collection_record,
    _collection_wrapper,
    _license_wrapper,
    _wrapper,
    normal_form,
    wrapper_digest,
    wrapper_schema,
)
from localvault.totp import TotpError
from localvault.updates import canonical_json
from localvault.vault import VaultError

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "tests" / "vectors" / "sync"

# --- fixed scenario constants ------------------------------------------------------------------

T0 = 1790000000  # 2026-09-21T13:33:20Z; every timestamp below is T0 + an offset
PASSWORD_1 = "correct horse battery staple 42"
PASSWORD_2 = "violet tram sundial 1987 pebble"
GROUP_ID = "5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64"

DEVICE_IDS = {
    "A": "a1111111-0000-4000-8000-00000000000a",
    "B": "b2222222-0000-4000-8000-00000000000b",
    "C": "c3333333-0000-4000-8000-00000000000c",
}
EXISTING_GROUP_ID = "e6a1c2d4-7b30-4c58-9f12-0a8d5b3c6e71"  # the group of the existing-group keyrings
PASSWORD_UNICODE = "caf\u00e9 sync password 42"  # NFC; its NFD form is derived
DEVICE_NAMES = {"A": "Desk PC (Windows)", "B": "Laptop (Windows)", "C": "Old Tablet"}

# item ids
LOGIN_EDITED = "11111111-aaaa-4000-8000-000000000001"  # edited concurrently by A and B
NOTE = "22222222-aaaa-4000-8000-000000000002"  # typed note
DESKTOP = "33333333-aaaa-4000-8000-000000000003"  # desktop entry
LOGIN_DELETED = "44444444-aaaa-4000-8000-000000000004"  # deleted by C
BOOKMARK = "55555555-aaaa-4000-8000-000000000005"  # edited by B while C deleted it
NOTE_UNICODE = "66666666-aaaa-4000-8000-000000000006"  # B only; non-ASCII canonical JSON
LOGIN_TIE = "77777777-aaaa-4000-8000-000000000007"  # A and B edit with EQUAL updated_at (hash tie-break)

# Written by the three devices in this order; (counter, written_at offset).
VIEW_HEADERS = {"A": (7, 900), "B": (4, 880), "C": (3, 860)}

GENERATED_FILES = tuple(sorted((
    "README.md",
    "attachments/capability_v2.json",
    "canonical_json.json",
    "devices/A.lgksync",
    "devices/B.lgksync",
    "devices/C.lgksync",
    "discovery.json",
    "expected.json",
    "expected_merge.json",
    "hardening_cases.json",
    "identities.json",
    "keyring_attach.json",
    "keyring_drop.json",
    "keyring_epoch1.json",
    "keyring_epoch1_ab.json",
    "keyring_epoch2.json",
    "keyring_existing_epoch1.json",
    "keyring_existing_epoch3.json",
    "keyring_v1_epoch1.json",
    "lan/enroll_reply.bin",
    "lan/enroll_reply_no_endpoint.bin",
    "lan/enroll_request.bin",
    "lan/enroll_request_no_endpoint.bin",
    "lan/expected_lan.json",
    "lan/frame_initiator.bin",
    "lan/frame_responder.bin",
    "lan/hello_initiator.bin",
    "lan/hello_responder.bin",
    "lan/lan_ranges.json",
    "lan/messages.json",
    "lan/messages/01_request_view_0.bin",
    "lan/messages/01_response_ack_0.bin",
    "lan/messages/02_request_view_1.bin",
    "lan/messages/02_response_view_0.bin",
    "lan/messages/03_request_next_1.bin",
    "lan/messages/03_response_view_1.bin",
    "lan/messages/04_request_removals.bin",
    "lan/messages/04_response_removals.bin",
    "lan/messages/05_request_key-update.bin",
    "lan/messages/05_response_key-ok.bin",
    "lan/qr_payload.txt",
    "lan/session.json",
    "lan/v3/enroll.json",
    "lan/v3/enroll_reply.bin",
    "lan/v3/enroll_request.bin",
    "lan/v3/enroll_reveal.bin",
    "lan/v3/frame_initiator.bin",
    "lan/v3/frame_responder.bin",
    "lan/v3/names.json",
    "lan/v3/qr_payload.txt",
    "lan/v3/sealed_hello_initiator.bin",
    "lan/v3/sealed_hello_responder.bin",
    "lan/v3/session.json",
    "normalise/entries.json",
    "license_state.json",
    "normalise/items.json",
    "passkeys/assertion.json",
    "passkeys/records.json",
    "passkeys/registration.json",
    "removal/records.json",
    "removal/rotation_notes.json",
    "schema_cases.json",
    "signatures/A.lgksig",
    "witness/cases.json",
    "witness/devices_v2/A.lgksync",
    "witness/devices_v2/B.lgksync",
    "witness/devices_v2/C.lgksync",
    "witness/lan_witness_A.bin",
    "witness/sidecar/A.lgksig",
    "witness/sidecar/A.lgksync",
    "wrapper_schema.json",
)))


class DetRand:
    """Deterministic byte stream: sha256(label | counter) blocks.  Used as ``os.urandom``."""

    def __init__(self, label: str) -> None:
        self._label = b"lgk-sync-vectors|rand|" + label.encode("ascii")
        self._counter = 0

    def __call__(self, size: int) -> bytes:
        out = b""
        while len(out) < size:
            out += hashlib.sha256(self._label + b"|" + self._counter.to_bytes(4, "big")).digest()
            self._counter += 1
        return out[:size]


def seed(label: str) -> bytes:
    return hashlib.sha256(b"lgk-sync-vectors|seed|" + label.encode("ascii")).digest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def dumps(value: Any) -> bytes:
    """Readable, stable JSON for the descriptive files (keys sorted, 2 spaces, LF, final newline)."""
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# --- identities --------------------------------------------------------------------------------


def make_identity(name: str) -> DeviceIdentity:
    return DeviceIdentity(
        DEVICE_IDS[name],
        ed25519.Ed25519PrivateKey.from_private_bytes(seed(f"identity|{name}|signing")),
        x25519.X25519PrivateKey.from_private_bytes(seed(f"identity|{name}|exchange")),
    )


def identities_json(identities: dict[str, DeviceIdentity]) -> bytes:
    devices = {}
    for name, ident in identities.items():
        devices[name] = {
            "device_id": ident.device_id,
            "name": DEVICE_NAMES[name],
            "private": ident.protected_dict(),
            "signing_public_b64": b64(ident.signing_public_key),
            "exchange_public_b64": b64(ident.exchange_public_key),
            "fingerprint_sha256_of_signing_public": ident.fingerprint,
        }
    return dumps(
        {
            "WARNING": "TEST ONLY. These private keys are published in the repository on purpose. "
            "Never use them for a real device or vault.",
            "devices": devices,
        }
    )


# --- keyrings ----------------------------------------------------------------------------------


def build_keyrings(identities: dict[str, DeviceIdentity]) -> dict[str, Any]:
    """Create epoch 1 (A creates, B then C join by password), then rotate to epoch 2 without C.

    Runs the real keyring functions with the PRODUCTION KDF; ``recorded`` captures every
    Argon2id output so ``expected.json`` can publish the password-wrap keys.
    """
    rand = DetRand("keyring")
    recorded: dict[tuple[str, str], bytes] = {}
    real = kr._argon2

    def recording(password: str, salt: bytes, profile: tuple[int, int, int]) -> bytearray:
        key = real(password, salt, profile)
        recorded[(password, salt.hex())] = bytes(key)  # own copy: the keyring wipes *key* after the wrap
        return key

    kr._argon2 = recording
    try:
        ring_a, gk1 = kr.create_group(
            PASSWORD_1, identities["A"], DEVICE_NAMES["A"], _rand=rand, _now=T0, _group_id=GROUP_ID
        )
        ring_ab, _ = kr.join_with_password(
            ring_a, PASSWORD_1, identities["B"], DEVICE_NAMES["B"], _rand=rand, _now=T0 + 60
        )
        ring1, _ = kr.join_with_password(
            ring_ab, PASSWORD_1, identities["C"], DEVICE_NAMES["C"], _rand=rand, _now=T0 + 120
        )
        ring2, gk2 = kr.rotate(ring1, gk1, identities["A"], PASSWORD_2, remove=[DEVICE_IDS["C"]], _rand=rand)
    finally:
        kr._argon2 = real
    salts = {1: ring1["kdf"]["salt"], 2: ring2["kdf"]["salt"]}
    pw_keys = {
        1: recorded[(PASSWORD_1, base64.b64decode(salts[1]).hex())],
        2: recorded[(PASSWORD_2, base64.b64decode(salts[2]).hex())],
    }
    return {"ring_ab": ring_ab, "ring1": ring1, "ring2": ring2, "gk": {1: gk1, 2: gk2}, "pw_keys": pw_keys}


def format1_keyring(ring: dict[str, Any], gk: GroupKey) -> dict[str, Any]:
    """*ring* as format 1 (no member signing keys), MAC recomputed under *gk*: what an older app wrote."""
    body = {k: v for k, v in ring.items() if k != "mac"}
    body["format"] = 1
    body["members"] = [{k: v for k, v in m.items() if k not in ("signing_public", "signing_proof")}
                       for m in ring["members"]]
    return kr._finish(body, gk, None, ring["prev_mac"])


def expected_json(built: dict[str, Any], existing: dict[str, Any], unicode_pw: dict[str, Any]) -> bytes:
    epochs = {}
    for epoch in (1, 2):
        gk: GroupKey = built["gk"][epoch]
        epochs[str(epoch)] = {
            "group_key_hex": gk.key.hex(),
            "record_key_hex": gk.record_key().hex(),
            "file_key_hex": gk.file_key().hex(),
            "keyring_mac_key_hex": kr._mac_key(gk.key, gk.group_id, gk.epoch).hex(),
            "password_wrap_key_hex": built["pw_keys"][epoch].hex(),
            "member_name_key_hex": kr._name_key(gk).hex(),
            "member_names": kr.member_names(built[f"ring{epoch}"], gk),
            "member_signing_keys": kr.member_signing_keys(built[f"ring{epoch}"]),
        }
    return dumps(
        {
            "group_id": GROUP_ID,
            "password_epoch1": PASSWORD_1,
            "password_epoch2": PASSWORD_2,
            "kdf": {"name": "argon2id", "memory_kib": 131072, "iterations": 4, "parallelism": 4},
            "epochs": epochs,
            "existing_group": existing,
            "unicode_password": unicode_pw,
            "view_magic_hex": MAGIC.hex(),
            "note": "password_wrap_key_hex is the raw 32-byte Argon2id output for that epoch's "
            "password and the salt in the matching keyring (epoch 1: keyring_epoch1*.json, "
            "epoch 2: keyring_epoch2.json). member_names are the decrypted name_ct values of that "
            "epoch's keyring (keyring_epoch1.json / keyring_epoch2.json), keyed by device id.",
        }
    )


# --- fixture records ---------------------------------------------------------------------------


def web_login(item_id, label, origin, username, password, created, updated, **extra):
    record = {
        "id": item_id,
        "kind": "web",
        "label": label,
        "username": username,
        "password": password,
        "scope": {"origin": origin},
        "created_at": T0 + created,
        "updated_at": T0 + updated,
        "favorite": False,
        "tags": [],
        "policy": {"fill": "click", "require_master_password": False, "save_prompts": True},
    }
    record.update(extra)
    return record


def typed_item(item_id, kind, title, payload, created, updated, *, tags=(), favorite=False):
    return {
        "id": item_id,
        "kind": kind,
        "title": title,
        "created_at": T0 + created,
        "updated_at": T0 + updated,
        "revision": 1,
        "favorite": favorite,
        "tags": list(tags),
        "collection_ids": [],
        "payload": payload,
    }


def wrapped(ns: str, record: dict) -> dict:
    """The bridge's wrapper for *record* (validated and normalised by the bridge itself)."""
    return _wrapper(ns, record)


def fixtures() -> dict[str, dict[str, dict]]:
    """Wrapper content per device and item id (``None`` marks a tombstone, see ``views``)."""
    login_base = dict(
        origin="https://accounts.example.com",
        label="Example account",
        username="sample.user@example.com",
        created=-86400,
    )
    login_a = web_login(
        LOGIN_EDITED,
        login_base["label"],
        login_base["origin"],
        login_base["username"],
        "Maple-Orbit-7731",
        login_base["created"],
        500,
        tags=["personal"],
        notes="Password rotated from the desk PC.",
        password_history=[{"password": "hunter2-sample-only", "changed_at": T0 - 3600}],
        totp={"secret": "JBSWY3DPEHPK3PXP", "digits": 6, "period": 30, "algorithm": "SHA1"},
    )
    login_b = web_login(
        LOGIN_EDITED,
        "Example account (work)",
        login_base["origin"],
        "work.user@example.com",
        "hunter2-sample-only",
        login_base["created"],
        400,
        tags=["work"],
        notes="Renamed from the laptop.",
        recovery_codes=["7Q4K-2M9X", "B8T1-5ZHP"],
    )
    login_base_rec = web_login(
        LOGIN_EDITED,
        login_base["label"],
        login_base["origin"],
        login_base["username"],
        "hunter2-sample-only",
        login_base["created"],
        -3600,
    )
    doomed = web_login(
        LOGIN_DELETED, "Old forum", "https://forum.example.org", "forum_sample", "forum-pass-sample",
        -172800, -172800, notes="Account closed; C removes this entry.",
    )
    desktop = {
        "id": DESKTOP,
        "kind": "desktop",
        "label": "Sample Mail Client",
        "username": "desk.user",
        "password": "desk-pass-sample",
        "scope": {
            "exe_path": "C:/Program Files/SampleMail/samplemail.exe",
            "exe_sha256": "ab" * 32,
            "window_title": "SampleMail - Sign in",
            "control_fingerprint": [
                {"control_type": "Edit", "name": "Username", "automation_id": "txtUser"},
                {"control_type": "Edit", "name": "Password", "automation_id": "txtPass"},
            ],
            "username_selector": {"automation_id": "txtUser"},
            "password_selector": {"automation_id": "txtPass"},
            "binding_mode": "strict",
        },
        "created_at": T0 - 7200,
        "updated_at": T0 - 7200,
        "favorite": False,
        "tags": [],
        "policy": {"fill": "click", "require_master_password": False, "save_prompts": True},
    }
    note = typed_item(
        NOTE,
        "note",
        "Wi-Fi at the cabin",
        {
            "body": "Router sits behind the pantry door.\nReset button: hold 10 s.",
            "fields": [
                {"name": "SSID", "value": "CabinNet-5G", "hidden": False},
                {"name": "Passphrase", "value": "pine-cone-lantern-88", "hidden": True},
            ],
            "template_id": None,
        },
        -43200,
        -43200,
        tags=["home"],
        favorite=True,
    )
    bookmark_base = typed_item(
        BOOKMARK, "bookmark", "Bank help page",
        {"url": "https://www.example.net/help", "notes": "Opening hours.", "template_id": None},
        -86400, -86400,
    )
    bookmark_b = typed_item(
        BOOKMARK, "bookmark", "Bank help page",
        {"url": "https://www.example.net/help/contact", "notes": "Opening hours and phone.", "template_id": None},
        -86400, 450,
    )
    note_unicode = typed_item(
        NOTE_UNICODE,
        "note",
        'Z\u00fcrich trip \u2708 "caf\u00e9" back\\slash',
        {
            "body": "Gr\u00fc\u00dfe aus Z\u00fcrich \U0001f511\n\tTab, \"quotes\", back\\slash, slash/ok, \u00e9\u4e2d\u6587",
            "fields": [{"name": "Hotel", "value": "H\u00f4tel du Lac", "hidden": False}],
            "template_id": None,
        },
        300,
        300,
        tags=["travel"],
    )
    # Equal updated_at: the engine ranks by sha256 of the canonical item. The custom field row
    # carries canonical-JSON edge cases: keys that sort differently by code point and by UTF-16
    # ("ｚ" U+FF5A vs "\U0001f511" U+1F511), and floats/ints with fixed Python repr output.
    tie_extras = [
        {
            "a": "ascii",
            "é": "e-acute",
            "ｚ": "fullwidth z",
            "\U0001f511": "key emoji",
            "f_0_1": 0.1,
            "f_1e-07": 1e-07,
            "f_1e+16": 1e16,
            "f_100": 100.0,
            "f_neg_zero": -0.0,
            "i_2p62": 2**62,
        }
    ]
    tie_base = dict(
        origin="https://café.example.com", username="user@café.example.com", created=-5000,
    )
    login_tie_base = web_login(
        LOGIN_TIE, "Café Zürich", tie_base["origin"], tie_base["username"],
        "base-pass-sample", tie_base["created"], -2000,
    )
    login_tie_a = web_login(
        LOGIN_TIE, "Café Zürich ☕", tie_base["origin"], tie_base["username"],
        "tie-pass-from-A", tie_base["created"], 600,
        notes="Änderung auf dem Desktop — 中文", custom_fields=tie_extras,
    )
    login_tie_b = web_login(
        LOGIN_TIE, "Café Zürich \U0001f511", tie_base["origin"], tie_base["username"],
        "tie-pass-from-B", tie_base["created"], 600,
        notes="Changement sur l'ordinateur portable — café", custom_fields=tie_extras,
    )
    return {
        "login_tie_base": wrapped("entry", login_tie_base),
        "login_tie_a": wrapped("entry", login_tie_a),
        "login_tie_b": wrapped("entry", login_tie_b),
        "login_a": wrapped("entry", login_a),
        "login_b": wrapped("entry", login_b),
        "login_base": wrapped("entry", login_base_rec),
        "doomed": wrapped("entry", doomed),
        "desktop": wrapped("entry", desktop),
        "note": wrapped("item", note),
        "bookmark_base": wrapped("item", bookmark_base),
        "bookmark_b": wrapped("item", bookmark_b),
        "note_unicode": wrapped("item", note_unicode),
    }


def device_states() -> dict[str, list[ItemState]]:
    """The engine states each device publishes at epoch 1.

    Version vectors are what the vault bridge would hold: A created everything except the desktop
    entry and the unicode note (B did), then A and B edited the login concurrently, B edited the
    bookmark, and C deleted the old login and the bookmark.
    """
    f = fixtures()

    def live(item_id, vv, wrapper):
        return ItemState(item_id, vv, False, None, wrapper)

    def tomb(item_id, vv, at):
        return ItemState(item_id, vv, True, T0 + at, None)

    a, b, c = DEVICE_IDS["A"], DEVICE_IDS["B"], DEVICE_IDS["C"]
    return {
        "A": [
            live(LOGIN_EDITED, {a: 2}, f["login_a"]),
            live(NOTE, {a: 1}, f["note"]),
            live(DESKTOP, {b: 1}, f["desktop"]),
            live(LOGIN_DELETED, {a: 1}, f["doomed"]),
            live(BOOKMARK, {a: 1}, f["bookmark_base"]),
            live(LOGIN_TIE, {a: 2}, f["login_tie_a"]),
        ],
        "B": [
            live(LOGIN_EDITED, {a: 1, b: 1}, f["login_b"]),
            live(NOTE, {a: 1}, f["note"]),
            live(DESKTOP, {b: 1}, f["desktop"]),
            live(LOGIN_DELETED, {a: 1}, f["doomed"]),
            live(BOOKMARK, {a: 1, b: 1}, f["bookmark_b"]),
            live(NOTE_UNICODE, {b: 1}, f["note_unicode"]),
            live(LOGIN_TIE, {a: 1, b: 1}, f["login_tie_b"]),
        ],
        "C": [
            live(LOGIN_EDITED, {a: 1}, f["login_base"]),
            live(NOTE, {a: 1}, f["note"]),
            live(DESKTOP, {b: 1}, f["desktop"]),
            tomb(LOGIN_DELETED, {a: 1, c: 1}, 300),
            tomb(BOOKMARK, {a: 1, c: 1}, 350),
            live(LOGIN_TIE, {a: 1}, f["login_tie_base"]),
        ],
    }


def encode_devices(gk1: GroupKey, states: dict[str, list[ItemState]]) -> dict[str, bytes]:
    out = {}
    for name in DEVICES:
        counter, written = VIEW_HEADERS[name]
        out[name] = encode_view(
            gk1,
            DEVICE_IDS[name],
            counter,
            states[name],
            T0 + written,
            nonce_source=DetRand(f"view|{name}"),
        )
    return out


DEVICES = ("A", "B", "C")

# --- rollback witnesses (view format 2, 2026-10-29) --------------------------------------------

#: Vault generation each device publishes, and what it has seen from its peers.
WITNESS_GENERATIONS = {"A": 40, "B": 12, "C": 9}
WITNESS_SEEN = {"A": {"B": 12}, "B": {"A": 40}, "C": {}}
#: A's witness file next to the format-1 ``devices/A.lgksync`` (same counter 7).
SIDECAR_WITNESS = {"B": 12, "C": 9}


def _witness_ids(names: dict[str, int]) -> dict[str, int]:
    return {DEVICE_IDS[n]: g for n, g in names.items()}


def encode_devices_v2(gk1: GroupKey, states: dict[str, list[ItemState]]) -> dict[str, bytes]:
    """The device views of ``devices/`` again, as format 2 (generation and witness in the header)."""
    out = {}
    for name in DEVICES:
        counter, written = VIEW_HEADERS[name]
        out[name] = encode_view(
            gk1, DEVICE_IDS[name], counter, states[name], T0 + written,
            vault_generation=WITNESS_GENERATIONS[name], witness=_witness_ids(WITNESS_SEEN[name]),
            nonce_source=DetRand(f"view-v2|{name}"),
        )
    return out


def _hand_header(gk: GroupKey, header: Any, label: str) -> bytes:
    """A view file with *header* written as is (canonical JSON) over an empty record list."""
    line = canonical_json(header)
    nonce = DetRand(f"witness-case|{label}")(12)
    return MAGIC + line + b"\n" + nonce + AESGCM(gk.file_key()).encrypt(nonce, b"[]", line)


def witness_files(identities: dict[str, DeviceIdentity], gk1: GroupKey, view_a: bytes,
                  states: dict[str, list[ItemState]]) -> dict[str, bytes]:
    """``witness/*``: format-2 views, A's witness file and its signature, A's LAN witness message, cases."""
    from localvault.sync import witness as wit

    files = {f"witness/devices_v2/{n}.lgksync": raw for n, raw in encode_devices_v2(gk1, states).items()}
    counter, written = VIEW_HEADERS["A"]
    sidecar = encode_view(gk1, DEVICE_IDS["A"], counter, (), T0 + written,
                          vault_generation=WITNESS_GENERATIONS["A"], witness=_witness_ids(SIDECAR_WITNESS),
                          nonce_source=DetRand("witness|A"))
    files["witness/sidecar/A.lgksync"] = sidecar
    files["witness/sidecar/A.lgksig"] = sign_view(sidecar, identities["A"].signing_key)
    lan_raw = encode_view(gk1, DEVICE_IDS["A"], 0, (), T0 + 1000, vault_generation=WITNESS_GENERATIONS["A"],
                          witness=_witness_ids({"B": 12}), nonce_source=DetRand("witness|lan|A"))
    files["witness/lan_witness_A.bin"] = encode_message({
        "type": "witness", "group_id": gk1.group_id, "epoch": gk1.epoch,
        "view": base64.b64encode(lan_raw).decode("ascii")})

    a, b = DEVICE_IDS["A"], DEVICE_IDS["B"]
    base = {"format": 2, "group_id": gk1.group_id, "device_id": a, "epoch": 1, "counter": 7,
            "written_at": T0 + 900, "vault_generation": 40, "witness": {b: 12}}
    header_inputs = [
        ("valid", base),
        ("valid, empty witness", {**base, "witness": {}}),
        ("valid, 64 witness entries", {**base, "witness": {f"peer-{i:02}": i for i in range(64)}}),
        ("valid, largest values", {**base, "vault_generation": 2**53 - 1, "witness": {b: 2**53 - 1}}),
        ("65 witness entries", {**base, "witness": {f"peer-{i:02}": i for i in range(65)}}),
        ("witness names the writer", {**base, "witness": {a: 1}}),
        ("witness id not an identifier", {**base, "witness": {"bad id": 1}}),
        ("witness value negative", {**base, "witness": {b: -1}}),
        ("witness value 2**53", {**base, "witness": {b: 2**53}}),
        ("witness value true", {**base, "witness": {b: True}}),
        ("witness value 1.5", {**base, "witness": {b: 1.5}}),
        ("witness is a list", {**base, "witness": []}),
        ("generation negative", {**base, "vault_generation": -1}),
        ("generation 2**53", {**base, "vault_generation": 2**53}),
        ("generation true", {**base, "vault_generation": True}),
        ("generation null", {**base, "vault_generation": None}),
        ("no witness", {k: v for k, v in base.items() if k != "witness"}),
        ("no generation", {k: v for k, v in base.items() if k != "vault_generation"}),
        ("format 1 with the new fields", {**base, "format": 1}),
        ("format 3", {**base, "format": 3}),
        ("extra field", {**base, "x": 1}),
    ]
    headers = []
    for name, header in header_inputs:
        raw = _hand_header(gk1, header, name)
        try:
            decode_view(gk1, raw)
            expected = "valid"
        except SyncFormatError as exc:
            expected = exc.reason
        headers.append({"name": name, "file_b64": b64(raw), "expected": expected})

    view_a1 = decode_view(gk1, view_a)

    def side(label: str, **over: Any) -> bytes:
        fields = {"device_id": a, "counter": counter, "states": (), "generation": 40}
        fields.update(over)
        return encode_view(gk1, fields["device_id"], fields["counter"], fields["states"], T0 + written,
                           vault_generation=fields["generation"], witness={}, nonce_source=DetRand(label))

    match_inputs = [
        ("matches", side("m|ok")),
        ("older counter", side("m|old", counter=counter - 1)),
        ("newer counter", side("m|new", counter=counter + 1)),
        ("another device", side("m|dev", device_id=b)),
        ("holds a record", side("m|rec", states=states["A"][:1])),
        ("format 1", encode_view(gk1, a, counter, (), T0 + written, nonce_source=DetRand("m|v1"))),
    ]
    matches = []
    for name, raw in match_inputs:
        obs = wit.observation(view_a1, decode_view(gk1, raw))
        matches.append({"name": name, "witness_file_b64": b64(raw),
                        "expected": None if obs is None else {"peer_id": obs.peer_id,
                                                              "vault_generation": obs.vault_generation,
                                                              "witness": dict(obs.witness)}})

    check_inputs = [
        ("peer moves forward", "A", 10, [("B", 51, {"A": 9})], {"B": 50}, 0),
        ("peer equal", "A", 10, [("B", 50, {"A": 10})], {"B": 50}, 0),
        ("peer goes backwards", "A", 10, [("B", 30, {})], {"B": 50}, 0),
        ("first sight of a peer", "A", 10, [("B", 3, {})], {}, 0),
        ("peer saw a newer copy of us", "A", 30, [("B", 5, {"A": 50})], {}, 0),
        ("suspicion persists without views", "A", 31, [], {"B": 5}, 50),
        ("suspicion is sticky after saves pass it", "A", 51, [("B", 6, {"A": 50})], {"B": 5}, 50),
        ("highest suspicion is kept", "A", 1, [("B", 5, {"A": 40}), ("C", 5, {"A": 70})], {}, 60),
        ("both at once", "A", 20, [("B", 4, {"A": 25})], {"B": 9}, 0),
        ("own observation ignored", "A", 1, [("A", 0, {"A": 99})], {}, 0),
    ]
    checks = []
    for name, own, gen, obs_in, remembered, suspected in check_inputs:
        ids = {n: DEVICE_IDS[n] for n in DEVICES}
        observations = [wit.Observation(ids[p], g, {ids[k]: v for k, v in wv.items()}) for p, g, wv in obs_in]
        res = wit.check(ids[own], gen, observations, {ids[k]: v for k, v in remembered.items()}, suspected)
        checks.append({
            "name": name, "own_id": ids[own], "own_generation": gen,
            "observations": [{"peer_id": o.peer_id, "vault_generation": o.vault_generation,
                              "witness": dict(o.witness)} for o in observations],
            "peer_generations": {ids[k]: v for k, v in remembered.items()}, "rollback_suspected": suspected,
            "expected": {"issues": [[i.kind, i.detail] for i in res.issues],
                         "peer_generations": res.peer_generations, "rollback_suspected": res.rollback_suspected,
                         "capable": sorted(res.capable)},
        })
    files["witness/cases.json"] = dumps({
        "constants": {"FORMAT_WITNESS": 2, "MAX_WITNESS": 64, "MAX_WITNESS_BYTES": 16384,
                      "LAN_GENERATION_SLACK": 32},
        "headers": headers,
        "witness_file_matches": matches,
        "checks": checks,
        "note": "headers: decode each file with the epoch-1 group key; expected is valid or the reason. "
                "witness_file_matches: the observation of devices/A.lgksync with each witness file (null = "
                "none). checks: the pure witness rule (witness.check) on each input.",
    })
    return files


# --- merge expectations --------------------------------------------------------------------------


def dump_states(states) -> list[dict]:
    return [
        {
            "id": s.item_id,
            "vv": s.vv,
            "deleted": s.deleted,
            "deleted_at": s.deleted_at,
            "item": s.item,
            # sha256 hex of canonical_json(item) (see keyring.py "Canonical JSON"); null for tombstones
            "canonical_sha256": None if s.item is None else hashlib.sha256(canonical_json(s.item)).hexdigest(),
        }
        for s in sorted(states, key=lambda s: s.item_id)
    ]


def fold(order, views) -> tuple[dict[str, ItemState], list[dict]]:
    """Merge the device views in *order*: the first is local, each later one is merged into it."""
    local = {s.item_id: s for s in views[order[0]]}
    steps = []
    for name in order[1:]:
        outcome = merge(local, views[name])
        steps.append(
            {
                "local": "+".join(order[: len(steps) + 1]),
                "remote": name,
                "upserts": sorted(s.item_id for s in outcome.upserts),
                "deletes": sorted(s.item_id for s in outcome.deletes),
                "copies": sorted(s.item_id for s in outcome.copies),
                "conflicts": sorted(loc.item_id for loc, _remote in outcome.conflicts),
            }
        )
        for state in (*outcome.upserts, *outcome.deletes, *outcome.copies):
            local[state.item_id] = state
    return local, steps


def bridge_stored_form(local: dict[str, ItemState]) -> tuple[list[dict], list[dict]]:
    """What ``vault_bridge.apply`` stores for the engine result.

    Only conflict copies differ: the bridge sets the record id to the copy id and appends
    ``CONFLICT_SUFFIX`` to the entry ``label`` (typed items: ``title``), then re-normalises.
    """
    originals = {s.item_id for s in local.values() if "id" not in (s.item or {})}
    stored = []
    copy_info: list[dict[str, Any]] = []
    for state in sorted(local.values(), key=lambda s: s.item_id):
        if state.deleted or state.item_id in originals:
            stored.append(state)
            continue
        wrapper = json.loads(canonical_json(state.item))
        original_id = wrapper["record"]["id"]
        wrapper.pop("id")
        record = wrapper["record"]
        record["id"] = state.item_id
        key = "label" if wrapper["ns"] == "entry" else "title"
        record[key] = record[key] + CONFLICT_SUFFIX
        normalised = _wrapper(wrapper["ns"], record)
        stored.append(ItemState(state.item_id, state.vv, False, None, normalised))
        loser = json.loads(canonical_json(state.item))
        loser.pop("id")
        digest = hashlib.sha256(canonical_json(loser)).hexdigest()
        assert conflict_copy_id(original_id, digest) == state.item_id
        copy_info.append(
            {
                "copy_id": state.item_id,
                "original_id": original_id,
                "content_digest": digest,
                "loser_wrapper": loser,
            }
        )
    return dump_states(stored), copy_info


def expected_merge_json(views: dict[str, list[ItemState]]) -> bytes:
    orders = [("A", "B", "C"), ("C", "B", "A")]
    results = {}
    for order in orders:
        local, steps = fold(order, views)
        results["".join(order)] = (local, steps)
    final_a = results["ABC"][0]
    final_c = results["CBA"][0]
    assert dump_states(final_a.values()) == dump_states(final_c.values()), "merge must not depend on order"
    stored, copy_info = bridge_stored_form(final_a)
    return dumps(
        {
            "description": "Final state after merging the three device files in any order "
            "(see README.md). engine_states is the engine result (what merge returns, applied to "
            "the local map). bridge_stored_states is the same set as the vault bridge stores it: "
            "identical except that the conflict copy has no top-level 'id', its record id is the "
            "copy id and its label carries the ' (sync conflict)' suffix.",
            "conflict_suffix": CONFLICT_SUFFIX,
            "engine_states": dump_states(final_a.values()),
            "bridge_stored_states": stored,
            "conflict_copies": copy_info,
            "fold_steps": {
                "ABC": results["ABC"][1],
                "CBA": results["CBA"][1],
            },
            "notes": {
                LOGIN_EDITED: "concurrent edit by A and B: A has the larger updated_at and keeps the "
                "id with the merged vector; B's version becomes the conflict copy.",
                NOTE: "unchanged everywhere.",
                DESKTOP: "unchanged everywhere.",
                LOGIN_DELETED: "C's tombstone dominates A's and B's live copies: deleted.",
                BOOKMARK: "B edited while C deleted: concurrent edit vs delete keeps the live item "
                "with the merged vector; the tombstone is not applied.",
                NOTE_UNICODE: "only B has it; exercises non-ASCII canonical JSON.",
                LOGIN_TIE: "concurrent edit with EQUAL updated_at (T0+600): the larger sha256 of the "
                "canonical item wins (digest tie-break); the other becomes a conflict copy. The "
                "custom field row holds keys a, é, U+FF5A, U+1F511 (code point order, not "
                "UTF-16) and the floats 0.1, 1e-07, 1e+16, 100.0, -0.0 plus the int 2**62.",
            },
        }
    )


# --- LAN files ----------------------------------------------------------------------------------


def lan_files(identities: dict[str, DeviceIdentity], gk1: GroupKey) -> dict[str, bytes]:
    rand = DetRand("lan")
    inviter, invitee = identities["A"], identities["B"]
    offer = PairingOffer(
        offer_id="d4e5f6a7-0b1c-4d2e-8f30-415263748596",
        group_id=GROUP_ID,
        endpoint_host="192.168.1.20",
        endpoint_port=48201,
        inviter_device_id=inviter.device_id,
        inviter_signing_public=inviter.signing_public_key,
        inviter_exchange_public=inviter.exchange_public_key,
        certificate_fingerprint=inviter.fingerprint,
        expires_at=T0 + 120,  # an int: whole seconds (pairing.py format rules)
        transcript_nonce=rand(32),
        pairing_secret=rand(32),
        code="04817352",
    )
    qr = offer_qr_payload(offer)
    parsed = parse_qr_payload(qr)
    now = T0 + 30
    from localvault.sync import pairing as pr

    def pub(seed_bytes: bytes) -> bytes:
        return pr._public_bytes(x25519.X25519PrivateKey.from_private_bytes(seed_bytes).public_key())

    def exchange(seed_bytes: bytes, peer_public: bytes) -> bytes:
        return x25519.X25519PrivateKey.from_private_bytes(seed_bytes).exchange(
            x25519.X25519PublicKey.from_public_bytes(peer_public)
        )

    def enroll(endpoint, name):
        """One request + reply round; returns (request, reply, expected-dict fragment)."""
        req_eph, req_nonce = rand(32), rand(12)
        request = build_enrollment_request(
            offer, invitee, endpoint=endpoint, name=name, now=now, _eph_seed=req_eph, _nonce=req_nonce
        )
        _peer, verified = PairingSession(offer).accept_enrollment(inviter, request, now=now)
        assert verified.name == name
        rep_eph, rep_nonce = rand(32), rand(12)
        reply = seal_enrollment_reply(
            inviter, offer, verified, GROUP_ID, gk1.epoch, gk1.key, _eph_seed=rep_eph, _nonce=rep_nonce
        )
        group_id, epoch, key = open_enrollment_reply(offer, invitee, reply, endpoint=endpoint, name=name)
        assert (group_id, epoch, key) == (GROUP_ID, gk1.epoch, gk1.key)
        # the verification code, recomputed from the documented recipe
        digest = hashlib.sha256(b"localgatekeys|sync|enroll-verify|v2|" + verified.transcript).digest()
        code = f"{int.from_bytes(digest[:4], 'big') % 10**6:06d}"
        assert code == verified.code == pr.verification_code(verified.transcript)

        bound = hashlib.sha256(verified.transcript).digest()
        offer_id = offer.offer_id.encode("ascii")
        # request: recompute the HKDF key and decrypt independently of pairing's helpers
        req_key = pr._hkdf(exchange(req_eph, offer.inviter_exchange_public), offer.transcript_nonce,
                           pr._REQUEST_INFO + offer_id)
        outer = json.loads(request[len(pr.ENROLL_REQUEST_MAGIC):])
        req_aad = pr._canonical({"offer_id": outer["offer_id"], "eph": outer["eph"]})
        req_plain = AESGCM(req_key).decrypt(base64.b64decode(outer["nonce"]), base64.b64decode(outer["ct"]), req_aad)
        # reply
        rep_key = pr._hkdf(exchange(rep_eph, invitee.exchange_public_key), bound, pr._REPLY_INFO + offer_id)
        outer = json.loads(reply[len(pr.ENROLL_REPLY_MAGIC):])
        rep_header = pr._canonical({"eph": outer["eph"], "nonce": outer["nonce"]})
        rep_plain = AESGCM(rep_key).decrypt(
            base64.b64decode(outer["nonce"]), base64.b64decode(outer["ct"]), rep_header + bound
        )
        return request, reply, {
            "request": {
                "device_id": verified.device_id,
                "name": name,
                "verification_code": code,
                "invitee_endpoint": None if endpoint is None else {"host": endpoint[0], "port": endpoint[1]},
                "endpoint_list": None if endpoint is None else [endpoint[0], endpoint[1]],
                "transcript": verified.transcript.decode("ascii"),
                "transcript_sha256_hex": bound.hex(),
                "ephemeral_private_hex": req_eph.hex(),
                "ephemeral_public_b64": b64(pub(req_eph)),
                "nonce_b64": b64(req_nonce),
                "hkdf_key_hex": req_key.hex(),
                "aad": req_aad.decode("ascii"),
                "plaintext": req_plain.decode("ascii"),
            },
            "reply": {
                "group_id": group_id,
                "epoch": epoch,
                "key_hex": key.hex(),
                "key_b64": b64(key),
                "ephemeral_private_hex": rep_eph.hex(),
                "ephemeral_public_b64": b64(pub(rep_eph)),
                "nonce_b64": b64(rep_nonce),
                "hkdf_key_hex": rep_key.hex(),
                "aad_hex": (rep_header + bound).hex(),
                "plaintext": rep_plain.decode("ascii"),
            },
        }

    request, reply, with_endpoint = enroll(("192.168.1.31", 48202), DEVICE_NAMES["B"])
    # a non-ASCII name: the canonical JSON escapes it (\u2019, \u00e9) in the body and the transcript
    request2, reply2, without_endpoint = enroll(None, "Alex\u2019s iPhone \u00e9")
    expected = {
        "description": "QR enrollment (version 2: device name, verification code, Accept step) of device B "
        "by device A at epoch 1 (see README.md). Top-level request/reply: B announces its listening "
        "endpoint; request_no_endpoint/reply_no_endpoint: B announces none (invitee_endpoint is null in "
        "the body and the transcript) and a non-ASCII name.",
        "now": now,
        "qr_payload": qr,
        "offer_bundle": parsed,
        **with_endpoint,
        "request_no_endpoint": without_endpoint["request"],
        "reply_no_endpoint": without_endpoint["reply"],
        "framing": {
            "request_magic": "LGKENROLL1\\n",
            "request_magic_hex": pr.ENROLL_REQUEST_MAGIC.hex(),
            "reply_magic": "LGKENROLLOK1\\n",
            "reply_magic_hex": pr.ENROLL_REPLY_MAGIC.hex(),
            "refused_magic": "LGKENROLLNO1\\n",
            "refused_magic_hex": pr.ENROLL_REFUSED_MAGIC.hex(),
            "refusals_hex": {reason: pr.enrollment_refusal(reason).hex() for reason in sorted(pr.REFUSAL_REASONS)},
            "json": "pairing._canonical: sorted keys, compact, ensure_ascii=True (differs from "
            "the sealed-view canonical JSON, which keeps non-ASCII literally)",
        },
    }
    return {
        "lan/qr_payload.txt": qr.encode("ascii"),
        "lan/enroll_request.bin": request,
        "lan/enroll_reply.bin": reply,
        "lan/enroll_request_no_endpoint.bin": request2,
        "lan/enroll_reply_no_endpoint.bin": reply2,
        "lan/expected_lan.json": dumps(expected),
    }


# --- LAN session, frames and messages -----------------------------------------------------------

#: The LAN view the 2-chunk exchange carries is CHUNK_BYTES + at least this many bytes.
VIEW_EXTRA_BYTES = 1000
#: Filler items in each LAN view: FILLER_FIXED items with FILLER_PAD notes characters, plus one
#: last item whose notes length is the smallest that makes the encoded view reach the target size.
FILLER_FIXED = 19
FILLER_PAD = 20000

def filler_view(gk: GroupKey, name: str) -> tuple[bytes, dict[str, Any]]:
    """A real ``encode_view`` output of deterministic filler login states, just over one chunk.

    The size is the smallest the encoding reaches that is at least ``CHUNK_BYTES + VIEW_EXTRA_BYTES``
    (sizes move in steps of 4 bytes because of base64, so the exact target may be skipped).
    """
    device_id = DEVICE_IDS[name]
    counter, written = VIEW_HEADERS[name]
    target = CHUNK_BYTES + VIEW_EXTRA_BYTES
    prefix = name.lower()

    def build(last_pad: int) -> bytes:
        rand = DetRand(f"lan|filler|{name}")
        states = []
        for index, pad in enumerate([FILLER_PAD] * FILLER_FIXED + [last_pad]):
            item_id = f"f{prefix}{index:06d}-aaaa-4000-8000-{index:012d}"
            notes = rand((pad + 1) // 2).hex()[:pad]
            record = web_login(item_id, f"Filler {name}{index}", "https://filler.example.com",
                               "filler.user", "filler-password", 0, 10, notes=notes)
            states.append(ItemState(item_id, {device_id: 1}, False, None, wrapped("entry", record)))
        return encode_view(gk, device_id, counter, states, T0 + written,
                           nonce_source=DetRand(f"lan|filler-nonce|{name}"))

    low, high = 0, FILLER_PAD
    assert len(build(high)) >= target
    while low < high:
        mid = (low + high) // 2
        if len(build(mid)) >= target:
            high = mid
        else:
            low = mid + 1
    raw = build(low)
    assert len(raw) >= target and (low == 0 or len(build(low - 1)) < target)
    return raw, {
        "device": name,
        "device_id": device_id,
        "header_counter": counter,
        "written_at": T0 + written,
        "items": FILLER_FIXED + 1,
        "notes_characters_per_fixed_item": FILLER_PAD,
        "notes_characters_last_item": low,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def paired(identity: DeviceIdentity) -> PairedDevice:
    """The trust record a peer pins for *identity* (the enrollment signature is not part of a session)."""
    return PairedDevice(identity.device_id, GROUP_ID, identity.signing_public_key,
                        identity.exchange_public_key, identity.fingerprint, float(T0 + 30), bytes(64))


class LanSession:
    """One LAN connection: *initiator* and the other device, fixed session id, hello nonces and
    ephemeral keys (protocol version 2, or 3 with *version*: the same hellos and key recipe with the
    ``v3`` labels; the sealed first frames are built by ``lan_v3_files``).

    The desktop opens one connection per request/response (``sync_with`` makes a new connection,
    hello pair, session id and key for every chunk request), so every frame counter here is 1.
    """

    def __init__(self, label: str, identities: dict[str, DeviceIdentity], *, initiator: str = "A",
                 counters: tuple[int, int] = (1, 1), version: int = 2) -> None:
        self.label = label
        self.version = version
        self.initiator_name = initiator
        self.responder_name = "B" if initiator == "A" else "A"
        self.session_id = seed(f"lan|{label}|session-id")[:16]
        self.a, self.b = identities[self.initiator_name], identities[self.responder_name]
        self.counters = counters
        self.eph = {role: seed(f"lan|{label}|ephemeral|{role}") for role in ("initiator", "responder")}
        self.hello_a = create_session_hello(self.a, GROUP_ID, self.session_id, counter=counters[0],
                                            _nonce=seed(f"lan|{label}|hello-nonce|initiator"),
                                            _ephemeral=self.eph["initiator"], version=version)
        self.hello_b = create_session_hello(self.b, GROUP_ID, self.session_id, counter=counters[1],
                                            _nonce=seed(f"lan|{label}|hello-nonce|responder"),
                                            _ephemeral=self.eph["responder"], version=version)
        self.initiator = SecureChannel.from_paired_identities(
            self.a, paired(self.b), group_id=GROUP_ID, session_id=self.session_id, role="initiator",
            local_hello=self.hello_a, remote_hello=self.hello_b)
        self.responder = SecureChannel.from_paired_identities(
            self.b, paired(self.a), group_id=GROUP_ID, session_id=self.session_id, role="responder",
            local_hello=self.hello_b, remote_hello=self.hello_a)
        # The key again, derived here from the documented recipe and not from transport.py.
        ordered = sorted((self.hello_a.to_bytes(), self.hello_b.to_bytes()))
        self.transcript = b"".join(ordered)
        self.sorted_first = "initiator" if ordered[0] == self.hello_a.to_bytes() else "responder"
        self.shared = self.a.exchange_key.exchange(
            x25519.X25519PublicKey.from_public_bytes(self.b.exchange_public_key))
        self.ephemeral_shared = x25519.X25519PrivateKey.from_private_bytes(self.eph["initiator"]).exchange(
            x25519.X25519PublicKey.from_public_bytes(self.hello_b.ephemeral_public))
        assert self.ephemeral_shared == x25519.X25519PrivateKey.from_private_bytes(self.eph["responder"]).exchange(
            x25519.X25519PublicKey.from_public_bytes(self.hello_a.ephemeral_public))
        tag = f"v{version}|".encode("ascii")
        self.salt = hashlib.sha256(b"localgatekeys|sync|session-salt|" + tag + self.transcript).digest()
        self.info = b"localgatekeys|sync|session-key|" + tag + self.session_id
        self.ikm = self.ephemeral_shared + self.shared
        self.key = HKDF(algorithm=hashes.SHA256(), length=32, salt=self.salt, info=self.info).derive(self.ikm)
        assert self.key == self.initiator._key == self.responder._key
        # both ephemeral secrets were used up by the two derivations
        assert self.hello_a.ephemeral_secret.used and self.hello_b.ephemeral_secret.used
        self.prefix = {role: hashlib.sha256(self.key + b"send|" + role.encode()).digest()[:4]
                       for role in ("initiator", "responder")}
        assert self.prefix["initiator"] == self.initiator._send_prefix
        assert self.prefix["responder"] == self.responder._send_prefix

    def hello_json(self) -> dict[str, Any]:
        def one(hello, name, role):
            return {
                "device": name,
                "counter": hello.counter,
                "text": hello.to_bytes().decode("ascii"),
                "signing_input_hex": hello.signing_bytes().hex(),
                "nonce_hex": hello.nonce.hex(),
                "ephemeral_private_hex": self.eph[role].hex(),
                "ephemeral_public_hex": hello.ephemeral_public.hex(),
            }
        return {"initiator": one(self.hello_a, self.initiator_name, "initiator"),
                "responder": one(self.hello_b, self.responder_name, "responder")}

    def key_json(self) -> dict[str, Any]:
        return {
            "initiator_device": self.initiator_name,
            "responder_device": self.responder_name,
            "session_id": self.session_id.hex(),
            "hello": self.hello_json(),
            "transcript_sorted_hex": self.transcript.hex(),
            "sorted_first": self.sorted_first,
            "shared_secret_hex": self.shared.hex(),
            "ephemeral_shared_secret_hex": self.ephemeral_shared.hex(),
            "ikm_hex": self.ikm.hex(),
            "salt": self.salt.hex(),
            "info_hex": self.info.hex(),
            "key": self.key.hex(),
            "prefix_initiator": self.prefix["initiator"].hex(),
            "prefix_responder": self.prefix["responder"].hex(),
        }

    def seal(self, role: str, plaintext: bytes) -> tuple[dict[str, Any], bytes]:
        """Seal *plaintext* on the channel of *role*; returns (frame description, frame bytes).

        The nonce, the AAD and the decryption are recomputed here from the documented rules.
        """
        sender, receiver = (
            (self.initiator, self.responder) if role == "initiator" else (self.responder, self.initiator))
        frame = sender.seal(plaintext)
        assert int.from_bytes(frame[:4], "big") == len(frame) - 4
        outer = json.loads(frame[4:])
        counter = outer["counter"]
        assert counter == 1, "one request and one response per connection"
        nonce = self.prefix[role] + counter.to_bytes(8, "big")
        metadata = {"version": 2, "session_id": b64(self.session_id), "counter": counter, "nonce": b64(nonce)}
        aad = json.dumps(metadata, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
        assert {k: v for k, v in outer.items() if k != "ciphertext"} == metadata
        assert AESGCM(self.key).decrypt(nonce, base64.b64decode(outer["ciphertext"]), aad) == plaintext
        opened = receiver.open(frame)
        assert opened == plaintext
        return {
            "sender": role,
            "counter": counter,
            "nonce": nonce.hex(),
            "aad": aad.decode("ascii"),
            "plaintext_size": len(plaintext),
            "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
            "frame_size": len(frame),
            "frame_sha256": hashlib.sha256(frame).hexdigest(),
        }, frame

    def round_trip(self, request: bytes, response: bytes) -> tuple[dict[str, Any], bytes, dict[str, Any], bytes]:
        """The one request and one response of this connection."""
        req, req_frame = self.seal("initiator", request)
        resp, resp_frame = self.seal("responder", response)
        return req, req_frame, resp, resp_frame


#: The documented LAN address table (``tests/test_sync_lan_address.py`` runs it too): address text and
#: whether ``is_lan_address`` accepts it.  An IPv6 zone id (``%eth0``, ``%1``) is never accepted.
LAN_RANGE_CASES: tuple[tuple[str, bool], ...] = (
    ("10.1.2.3", True), ("172.31.255.255", True), ("172.32.0.1", False), ("192.168.1.20", True),
    ("169.254.9.9", True), ("127.0.0.1", True), ("100.64.0.1", False), ("192.0.2.1", False),
    ("8.8.8.8", False), ("0.0.0.0", False), ("224.0.0.1", False), ("::1", True), ("fe80::1", True),  # noqa: S104
    ("fd12:3456::1", True), ("2001:db8::1", False), ("::ffff:192.168.1.1", False), ("::", False),
    ("fe80::1%eth0", False), ("fe80::1%1", False),
)


def legacy_hello(identities: dict[str, DeviceIdentity]) -> dict[str, Any]:
    """A signed version-1 hello of B (no ephemeral key): a version-2 responder must refuse it with
    ``version_refusal`` and may verify the signature only to report that B needs an update."""
    b = identities["B"]
    unsigned = {"version": 1, "session_id": b64(seed("lan|legacy|session-id")[:16]), "group_id": GROUP_ID,
                "device_id": b.device_id, "signing_public": b64(b.signing_public_key),
                "exchange_public": b64(b.exchange_public_key), "nonce": b64(seed("lan|legacy|nonce")),
                "counter": 5}
    canonical = json.dumps(unsigned, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
    signature = b.sign(b"localgatekeys|sync|session-hello|v1|" + canonical)
    text = json.dumps({**unsigned, "signature": b64(signature)}, ensure_ascii=True, separators=(",", ":"),
                      sort_keys=True)
    return {"device": "B", "text": text}


def prefixed(payload: bytes) -> bytes:
    return len(payload).to_bytes(4, "big") + payload


#: Inline the plaintext in messages.json only below this size.
INLINE_LIMIT = 4096


def lan_session_files(identities: dict[str, DeviceIdentity], gk1: GroupKey,
                      removal_v2: dict[str, Any]) -> tuple[dict[str, bytes], dict[str, Any]]:
    files: dict[str, bytes] = {}

    # session.json: three connections whose transcript order differs (see README). Each has the one
    # request and one response of a real connection: a `next` for a transfer the responder never
    # started, answered with the `bad-chunk` error.
    def refused_next(label: str) -> tuple[bytes, bytes]:
        transfer = seed(f"lan|{label}|transfer").hex()[:32]
        return (encode_message({"type": "next", "transfer": transfer, "seq": 1}),
                encode_message({"type": "error", "reason": "bad-chunk"}))

    variants = [
        ("a-initiates", "A", (1, 1)),
        ("b-initiates", "B", (1, 1)),
        ("counters-9-10", "A", (9, 10)),
    ]
    sessions = []
    for name, initiator, counters in variants:
        session = LanSession(name, identities, initiator=initiator, counters=counters)
        request, response = refused_next(name)
        req, req_frame, resp, resp_frame = session.round_trip(request, response)
        for entry, text in ((req, request), (resp, response)):
            entry["plaintext"] = text.decode("ascii")
        entry = {"name": name, **session.key_json(),
                 "request": {**req, "frame_hex": req_frame.hex()},
                 "response": {**resp, "frame_hex": resp_frame.hex()}}
        sessions.append(entry)
        if name == "a-initiates":
            assert session.sorted_first == "initiator"
            files["lan/hello_initiator.bin"] = prefixed(session.hello_a.to_bytes())
            files["lan/hello_responder.bin"] = prefixed(session.hello_b.to_bytes())
            files["lan/frame_initiator.bin"] = req_frame
            files["lan/frame_responder.bin"] = resp_frame
        else:
            # initiator-then-responder order would give a different key here
            assert session.sorted_first == "responder"
        if name == "counters-9-10":
            assert session.hello_a.to_bytes() > session.hello_b.to_bytes() and counters[0] < counters[1]
    files["lan/session.json"] = dumps({
        "description": "Three LAN connections (protocol version 2, ephemeral keys) of A and B (group id and "
        "identities as in identities.json), each "
        "with its one sealed request and one sealed response, both with frame counter 1. The first has A "
        "as initiator and both hello counters 1, the second B as initiator, the third hello counters 9 "
        "(initiator A) and 10 (responder B), where bytewise order (counter 10 before counter 9) "
        "disagrees with numeric order and with initiator-first order. lan/hello_*.bin and lan/frame_*.bin "
        "are the first connection. Every .bin file and every frame_hex INCLUDES the 4-byte big-endian "
        "length prefix (README.md).",
        "group_id": GROUP_ID,
        # what a released version-2 responder sends (a version-3 build sends version 3, lan/v3/session.json)
        "version_refusal": '{"refused":"version","version":2}',
        "legacy_hello": legacy_hello(identities),
        "sessions": sessions,
    })

    # messages: the 2-chunk exchange, one connection per request/response
    raw_a, info_a = filler_view(gk1, "A")
    raw_b, info_b = filler_view(gk1, "B")
    parts_a, parts_b = split_view(raw_a), split_view(raw_b)
    assert len(parts_a) == len(parts_b) == 2 and len(parts_a[0]) == len(parts_b[0]) == CHUNK_BYTES
    transfer_a = seed("lan|messages|transfer|initiator").hex()[:32]
    transfer_b = seed("lan|messages|transfer|responder").hex()[:32]
    flow = [
        (_view_message(gk1, transfer_a, 0, parts_a, len(raw_a)), {"type": "ack", "transfer": transfer_a, "seq": 0}),
        (_view_message(gk1, transfer_a, 1, parts_a, len(raw_a)), _view_message(gk1, transfer_b, 0, parts_b, len(raw_b))),
        ({"type": "next", "transfer": transfer_b, "seq": 1}, _view_message(gk1, transfer_b, 1, parts_b, len(raw_b))),
    ]
    connections = []
    for number, (request, response) in enumerate(flow, start=1):
        session = LanSession(f"messages-{number}", identities)
        plains = (encode_message(request), encode_message(response))
        for plain, message in zip(plains, (request, response), strict=True):
            assert parse_message(plain) == message
        req, req_frame, resp, resp_frame = session.round_trip(*plains)
        entries = {}
        for role, desc, frame, message, plain in (
                ("request", req, req_frame, request, plains[0]), ("response", resp, resp_frame, response, plains[1])):
            name = f"messages/{number:02d}_{role}_{message['type']}_{message['seq']}.bin"
            files[f"lan/{name}"] = frame
            entry = {"type": message["type"], "seq": message["seq"], "transfer": message["transfer"],
                     "file": name, **desc}
            if len(plain) < INLINE_LIMIT:
                entry["plaintext"] = plain.decode("ascii")
            entries[role] = entry
        connections.append({"connection": number, **session.key_json(), **entries})
    # every reason a responder can send; the sealed example of an error is session.json "response"
    errors = [{"reason": reason, "plaintext": encode_message({"type": "error", "reason": reason}).decode("ascii")}
              for reason in ERROR_REASONS]
    for error in errors:
        assert parse_message(error["plaintext"].encode("ascii"))["reason"] == error["reason"]
    files["lan/messages.json"] = dumps({
        "description": "A 2-chunk view exchange between A (initiator, view of A) and B (responder, view of B). "
        "The protocol is one request and one response per connection, so each of the three connections has "
        "its own hello pair, session id and key, and every frame has counter 1. Each sealed frame is its "
        "own .bin file under lan/messages/ (with the 4-byte length prefix); the plaintext is inline only "
        "when it is under 4096 bytes, otherwise check plaintext_size and plaintext_sha256. errors lists the "
        "plaintext of one error message per reason; lan/session.json holds a sealed error frame.",
        "group_id": GROUP_ID,
        "epoch": gk1.epoch,
        "chunk_bytes": CHUNK_BYTES,
        "views": {
            "initiator": {**info_a, "transfer": transfer_a, "total": 2, "chunk_sizes": [len(p) for p in parts_a]},
            "responder": {**info_b, "transfer": transfer_b, "total": 2, "chunk_sizes": [len(p) for p in parts_b]},
        },
        "connections": connections,
        "errors": errors,
        "removal_v2": removal_v2_lan(identities, files, **removal_v2),
    })

    cases = LAN_RANGE_CASES
    for text, ok in cases:
        assert is_lan_address(ipaddress.ip_address(text)) is ok
    files["lan/lan_ranges.json"] = dumps({
        "description": "The explicit LAN address ranges (lan_address.LAN_NETWORKS) and the "
        "test_lan_address_table cases with the expected result of is_lan_address. An IPv4-mapped IPv6 "
        "address is never accepted, nor is an IPv6 address with a zone id.",
        "networks": [str(n) for n in LAN_NETWORKS],
        "cases": [{"address": text, "lan": ok} for text, ok in cases],
    })
    facts = {"size_a": info_a["size"], "size_b": info_b["size"], "chunk_1_a": info_a["size"] - CHUNK_BYTES,
             "chunk_1_b": info_b["size"] - CHUNK_BYTES, "last_a": info_a["notes_characters_last_item"],
             "last_b": info_b["notes_characters_last_item"]}
    return files, facts


# --- removal v2: records, same-epoch keyring drop, Wi-Fi messages (docs/formats/REMOVAL_RECORDS_V2.md) --

#: issued_at of every removal record below.
RECORD_ISSUED_AT = T0 + 600
#: A device id that is in no keyring (a Wi-Fi-only device).
LAN_ONLY_ID = "e5555555-0000-4000-8000-00000000000e"


def _record_body(**over: Any) -> dict[str, Any]:
    body = {"format": rr.RECORD_FORMAT, "kind": "lost", "group_id": GROUP_ID, "device_id": DEVICE_IDS["C"],
            "epoch": 2, "signer": DEVICE_IDS["A"], "issued_at": RECORD_ISSUED_AT}
    body.update(over)
    return body


def _signed_record(identity: DeviceIdentity, body: dict[str, Any]) -> bytes:
    """*body* signed by *identity*, also where ``make_record`` would refuse it (the rejection cases)."""
    sig = identity.signing_key.sign(rr.RECORD_LABEL + canonical_json(body))
    return canonical_json({**body, "sig": b64(sig)})


def _record_result(raw: bytes, signers: dict[str, bytes]) -> dict[str, Any]:
    try:
        rec = rr.verify_record(raw, group_id=GROUP_ID, signers=signers)
    except rr.RecordError as exc:
        return {"accept": False, "code": exc.code, "record": None}
    return {"accept": True, "code": None, "record": {
        "kind": rec.kind, "group_id": rec.group_id, "device_id": rec.device_id, "epoch": rec.epoch,
        "signer": rec.signer, "issued_at": rec.issued_at}}


def _utf8_or_none(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def removal_records_file(identities: dict[str, DeviceIdentity]) -> tuple[bytes, dict[str, bytes]]:
    """``removal/records.json`` and the record the Wi-Fi vectors carry (A's lost removal of C)."""
    a, b, c = identities["A"], identities["B"], identities["C"]
    signers = {d.device_id: d.signing_public_key for d in (a, b)}

    def make(who: DeviceIdentity, kind: str, device: str, epoch: int) -> bytes:
        return rr.make_record(who.signing_key, kind=kind, group_id=GROUP_ID, device_id=device, epoch=epoch,
                              signer=who.device_id, now=RECORD_ISSUED_AT)

    lost = make(a, "lost", c.device_id, 2)
    drop = make(a, "drop", c.device_id, 1)
    writer = []
    for name, raw in (("drop", drop), ("lost", lost)):
        body = {k: v for k, v in json.loads(raw).items() if k != "sig"}
        writer.append({"name": name, "signer": "A", "body": body,
                       "signed_message_hex": (rr.RECORD_LABEL + canonical_json(body)).hex(),
                       "record_text": raw.decode("ascii")})
    flipped = bytearray(base64.b64decode(json.loads(lost)["sig"]))
    flipped[0] ^= 1
    oversize = lost[:-1] + b" " * (rr.MAX_RECORD_BYTES + 1 - len(lost)) + b"}"
    only_b = {b.device_id: b.signing_public_key}
    cases = [
        ("valid-lost", "A removed C with the rotation to epoch 2.", lost, signers, None),
        ("valid-drop", "A removed C at epoch 1, no key change.", drop, signers, None),
        ("valid-lan-only-device", "A removed a device that is in no keyring.",
         make(a, "drop", LAN_ONLY_ID, 1), signers, None),
        ("oversize", "4097 bytes (the valid record padded with spaces).", oversize, signers, "malformed"),
        ("not-canonical", "The valid record plus a trailing LF.", lost + b"\n", signers, "malformed"),
        ("format-1", "format 1.", _signed_record(a, _record_body(format=1)), signers, "malformed"),
        ("unknown-kind", 'kind "gone".', _signed_record(a, _record_body(kind="gone")), signers, "malformed"),
        ("epoch-0", "epoch 0.", _signed_record(a, _record_body(epoch=0)), signers, "malformed"),
        ("extra-field", "An extra field.", canonical_json({**json.loads(lost), "note": "x"}), signers, "malformed"),
        ("not-json", "Not JSON.", b"removed", signers, "malformed"),
        ("wrong-group", "Signed for another group.",
         _signed_record(a, _record_body(group_id=EXISTING_GROUP_ID)), signers, "wrong-group"),
        ("self-signed", "A removes A.", _signed_record(a, _record_body(device_id=a.device_id)), signers,
         "self-signed"),
        ("unknown-signer", "Signed by A; only B is a known signer.", lost, only_b, "unknown-signer"),
        ("bad-signature", "The first signature byte flipped.",
         canonical_json({**json.loads(lost), "sig": b64(bytes(flipped))}), signers, "bad-signature"),
        ("bad-signature-other-key", "Signed by B but naming A as the signer.",
         _signed_record(b, _record_body()), signers, "bad-signature"),
    ]
    verify = []
    for name, desc, raw, keys, code in cases:
        result = _record_result(raw, keys)
        assert result["code"] == code, (name, result)
        verify.append({"name": name, "description": desc, "record_b64": b64(raw), "record_text": _utf8_or_none(raw),
                       "signers": {d: b64(k) for d, k in sorted(keys.items())}, "expected": result})

    a_drops_b = make(a, "drop", b.device_id, 1)
    b_drops_a = make(b, "drop", a.device_id, 1)
    b_drops_c = make(b, "drop", c.device_id, 1)
    a_drops_c = make(a, "drop", c.device_id, 1)
    c_drops_a = rr.make_record(c.signing_key, kind="drop", group_id=GROUP_ID, device_id=a.device_id, epoch=1,
                               signer=c.device_id, now=T0)  # backdated: issued before A's record
    c_drops_b = make(c, "drop", b.device_id, 1)
    stranger = DeviceIdentity(LAN_ONLY_ID, ed25519.Ed25519PrivateKey.from_private_bytes(seed("removal|D|signing")),
                              x25519.X25519PrivateKey.from_private_bytes(seed("removal|D|exchange")))
    d_drops_c = make(stranger, "drop", c.device_id, 1)
    abc = {d.device_id: d.signing_public_key for d in (a, b, c)}
    quota = [make(a, "drop", f"device-{i:03d}", 1) for i in range(rr.MAX_PER_SIGNER + 2)]
    known_quota = [make(a, "drop", f"device-{i:03d}", 1) for i in range(rr.MAX_PER_SIGNER)]
    over = make(a, "drop", "device-100", 1)
    # The total cap: MAX_RECORDS // MAX_PER_SIGNER + 1 signers of MAX_PER_SIGNER records each; only the last two
    # sign incoming records, so only their keys are signers.
    per = rr.MAX_PER_SIGNER
    others = rr.MAX_RECORDS // per - 1  # signers of known records; two more sign the incoming ones
    assert rr.MAX_RECORDS == (others + 1) * per
    fill = [ed25519.Ed25519PrivateKey.from_private_bytes(seed(f"removal|S{n:02d}|signing"))
            for n in range(others + 2)]

    def fill_record(n: int, i: int) -> bytes:
        return rr.make_record(fill[n], kind="drop", group_id=GROUP_ID, device_id=f"dev-{n:02d}-{i:02d}", epoch=1,
                              signer=f"signer-{n:02d}", now=RECORD_ISSUED_AT)

    full_known = [fill_record(n, i) for n in range(others) for i in range(per)]
    full_incoming = [fill_record(n, i) for n in (others + 1, others) for i in range(per)]
    fill_signers = {f"signer-{n:02d}": fill[n].public_key().public_bytes_raw() for n in (others, others + 1)}
    merges = [
        ("first-per-device", "Two records for C: the known one wins (the incoming one is not new).", [drop], [lost],
         abc, [drop], []),
        ("known-first-per-device", "Two known records for C: the first in the known order is kept.", [lost, drop],
         [], abc, [lost], []),
        ("two-incoming-for-one-device", "Two incoming records for C by A: the one first in (device_id, signer, "
         "raw bytes) order is kept, whatever the input order.", [], [lost, drop], abc, *([min(lost, drop)],) * 2),
        ("two-incoming-for-one-device-reversed", "The same two records in the other order: the same result.", [],
         [drop, lost], abc, *([min(lost, drop)],) * 2),
        ("replay", "A known record arrives again: nothing new.", [lost], [lost], abc, [lost], []),
        ("removed-signer", "A removed B (known); B's record is refused.", [a_drops_b], [b_drops_c], abc,
         [a_drops_b], [], {"refused": [b_drops_c]}),
        ("backdated-retaliation", "A removed C (known); C answers with records issued earlier, removing A and B. "
         "C's removal of A mirrors A's record: kept, a conflict, both out. C's removal of B is refused. "
         "issued_at plays no part.", [a_drops_c], [c_drops_b, c_drops_a], abc, [a_drops_c, c_drops_a],
         [c_drops_a], {"refused": [c_drops_b], "conflicts": [sorted((a.device_id, c.device_id))]}),
        ("mirror-of-known", "B removed A (known, it arrived first); A's record removing B is B's mirror: kept, "
         "a conflict, both out (whatever the order the two arrived in).", [b_drops_a], [a_drops_b], abc,
         [b_drops_a, a_drops_b], [a_drops_b], {"conflicts": [sorted((a.device_id, b.device_id))]}),
        ("mutual-removal", "Both incoming: A removes B and B removes A. Both are kept (both devices are out) "
         "and the pair is a conflict.", [], [b_drops_a, a_drops_b], abc, sorted([a_drops_b, b_drops_a],
         key=lambda r: (json.loads(r)["device_id"], json.loads(r)["signer"], r)), None,
         {"conflicts": [sorted((a.device_id, b.device_id))]}),
        ("mutual-removal-backdated", "A removes C and C removes A (issued earlier), both incoming: both kept, "
         "a conflict.", [], [a_drops_c, c_drops_a], abc, sorted([a_drops_c, c_drops_a],
         key=lambda r: (json.loads(r)["device_id"], json.loads(r)["signer"], r)), None,
         {"conflicts": [sorted((a.device_id, c.device_id))]}),
        ("known-mutual-no-conflict", "Two known records that remove each other: both stay, no conflict (no new "
         "record).", [a_drops_b, b_drops_a], [], abc, [a_drops_b, b_drops_a], []),
        ("chain-in-one-batch", "Both incoming: A removes B, B removes C. B's record is refused (another "
         "incoming record names its signer and is not its mirror image).", [], [b_drops_c, a_drops_b], abc,
         [a_drops_b], [a_drops_b], {"refused": [b_drops_c]}),
        ("mirror-and-third", "A removes B, B removes A, C removes B, all incoming: not every record naming B is "
         "the mirror of B's record, so B's is refused; of the two records for B, A's comes first.", [],
         [c_drops_b, b_drops_a, a_drops_b], abc, [a_drops_b], [a_drops_b], {"refused": [b_drops_a]}),
        ("known-removed-signer-stays", "Known records are kept as accepted: B removed A after A removed C; "
         "both stay although B's record removes A.", [b_drops_a, a_drops_c], [], abc, [b_drops_a, a_drops_c], []),
        ("known-signer-not-in-signers", "A known record whose signer is no longer a signer (D) stays kept.",
         [d_drops_c], [], abc, [d_drops_c], []),
        ("incoming-signer-removed-by-known", "B removed A (known); A's incoming record is refused.",
         [b_drops_a], [a_drops_c], abc, [b_drops_a], [], {"refused": [a_drops_c]}),
        ("invalid-skipped", "Invalid records are skipped silently (a known one too: bad shape).", [b"junk"],
         [_signed_record(a, _record_body(group_id=EXISTING_GROUP_ID)), lost], abc, [lost], [lost]),
        ("per-signer-quota", f"{per + 2} incoming records of A: {per} kept (device-000.. in order), 2 over the "
         "quota.", [], list(reversed(quota)), abc, quota[:per], quota[:per], {"full": quota[per:]}),
        ("known-count-toward-quota", f"A already has {per} known records: its next one is over the quota.",
         known_quota, [over], abc, known_quota, [], {"full": [over]}),
        ("cap", f"{len(full_known)} known records ({others} signers) and {len(full_incoming)} incoming (signers "
         f"{others} and {others + 1}): {rr.MAX_RECORDS} kept; signer {others}'s come first in device_id order, "
         f"signer {others + 1}'s are over the cap.",
         full_known, full_incoming, fill_signers, full_known + full_incoming[per:], full_incoming[per:],
         {"full": full_incoming[:per]}),
    ]
    merge_cases = []
    for name, desc, known, incoming, keys, want_kept, want_new, *extra in merges:
        want = {"refused": [], "full": [], "conflicts": [], **(extra[0] if extra else {})}
        result = rr.merge(known, incoming, group_id=GROUP_ID, signers=keys)
        if want_new is None:
            want_new = want_kept
        assert list(result.kept) == want_kept, name
        assert [r.raw for r in result.new] == want_new, name
        assert [r.raw for r in result.refused] == want["refused"], name
        assert [r.raw for r in result.full] == want["full"], name
        assert [list(p) for p in result.conflicts] == want["conflicts"], name
        merge_cases.append({"name": name, "description": desc, "known_b64": [b64(r) for r in known],
                            "incoming_b64": [b64(r) for r in incoming],
                            "signers": {d: b64(k) for d, k in sorted(keys.items())},
                            "kept_b64": [b64(r) for r in result.kept], "new_b64": [b64(r.raw) for r in result.new],
                            "refused_b64": [b64(r.raw) for r in result.refused],
                            "full_b64": [b64(r.raw) for r in result.full],
                            "conflicts": [list(p) for p in result.conflicts]})
    # Rotation note (re-review round 3): void_by_note(known, note_removed, members), then merge(the rest,
    # incoming, signers, note_removed).
    notes = [
        ("note-refuses-the-mirror", "A's lost rotation listed B (A holds A's record removing B): B's record "
         "removing A mirrors it but is refused, no conflict.", [a_drops_b], [b_drops_a], [b], [a, c],
         [], [a_drops_b], [], {"refused": [b_drops_a]}),
        ("note-voids-the-retaliation", "D accepted the lost B's record removing A while offline; A's rotation "
         "(note: B; key file: A, C) voids it, A's record removing B is kept, B's records are refused.",
         [b_drops_a], [a_drops_b, b_drops_c], [b], [a, c], [b_drops_a], [a_drops_b], [a_drops_b],
         {"refused": [b_drops_c]}),
        ("note-voids-a-mirror-pair", "Both halves of A and B's mutual removal are known; the note lists B and "
         "the key file keeps A: only B's half is voided.", [a_drops_b, b_drops_a], [], [b], [a, c],
         [b_drops_a], [a_drops_b], []),
        ("note-lists-both", "The note lists B and C: C (listed) stays removed by B's record.", [b_drops_c], [],
         [b, c], [a, c], [], [b_drops_c], []),
        ("note-device-not-in-key-file", "B's record removing C stays: the key file does not keep C in.",
         [b_drops_c], [], [b], [a], [], [b_drops_c], []),
        ("note-other-signer", "C's record removing A stays: C is not in the note.", [c_drops_a], [], [b], [a, c],
         [], [c_drops_a], []),
    ]
    note_cases = []
    for name, desc, known, incoming, listed, kept_in, want_voided, want_kept, want_new, *extra in notes:
        want = {"refused": [], "full": [], "conflicts": [], **(extra[0] if extra else {})}
        note_removed = sorted(d.device_id for d in listed)
        members = sorted(d.device_id for d in kept_in)
        rest, voided = rr.void_by_note(known, group_id=GROUP_ID, note_removed=note_removed, members=members)
        result = rr.merge(rest, incoming, group_id=GROUP_ID, signers=abc, note_removed=note_removed)
        assert [r.raw for r in voided] == want_voided, name
        assert list(result.kept) == want_kept, name
        assert [r.raw for r in result.new] == want_new, name
        assert [r.raw for r in result.refused] == want["refused"], name
        assert [list(p) for p in result.conflicts] == want["conflicts"], name
        note_cases.append({"name": name, "description": desc, "known_b64": [b64(r) for r in known],
                           "incoming_b64": [b64(r) for r in incoming],
                           "signers": {d: b64(k) for d, k in sorted(abc.items())},
                           "note_removed": note_removed, "members": members,
                           "voided_b64": [b64(r.raw) for r in voided],
                           "kept_b64": [b64(r) for r in result.kept], "new_b64": [b64(r.raw) for r in result.new],
                           "refused_b64": [b64(r.raw) for r in result.refused],
                           "full_b64": [b64(r.raw) for r in result.full],
                           "conflicts": [list(p) for p in result.conflicts]})
    # A bound note loses its authority (re-review R5-M1): names_signer(incoming, signers, note_signer).
    without_a = {d: k for d, k in abc.items() if d != a.device_id}
    drops = []
    for name, desc, incoming, keys, note_signer, want_drop in (
            ("trusted-record-names-the-signer", "A's record removing B, A trusted (also when the note lists A).",
             [a_drops_b], abc, b, True),
            ("names-another-device", "C's record removing A: not the signer B.", [c_drops_a], abc, b, False),
            ("untrusted-record", "A's record removing B, A not a trusted signer.", [a_drops_b], without_a, b,
             False),
            ("among-others", "B's record removing C and A's removing B.", [b_drops_c, a_drops_b], abc, b, True)):
        got = rr.names_signer(incoming, group_id=GROUP_ID, signers=keys, note_signer=note_signer.device_id)
        assert got is want_drop, name
        drops.append({"name": name, "description": desc, "incoming_b64": [b64(r) for r in incoming],
                      "signers": {d: b64(k) for d, k in sorted(keys.items())},
                      "note_signer": note_signer.device_id, "expected": want_drop})
    data = dumps({
        "WARNING": "TEST ONLY. The signing keys are those of identities.json; never use one for a real device.",
        "description": "Removal records v2 (docs/formats/REMOVAL_RECORDS_V2.md, src/localvault/sync/"
        "removal_records.py). writer: make_record output for fixed inputs (signer A, issued_at T0 + 600). "
        "verify: verify_record(record, group_id, signers) -> expected {accept, code, record}; signers maps a "
        "device id to its raw 32-byte Ed25519 public key (base64 here). merge: merge(known, incoming, signers) "
        "-> kept, new, refused, full (raw record bytes in order) and conflicts (sorted [a, b] pairs), as in "
        "REMOVAL_RECORDS_V2.md section 3. Known records are only parsed and group-checked (already accepted); "
        "incoming ones are verified, refused when a record names their signer (unless every such incoming "
        "record is their mirror image: mutual removal), and kept one per device within the quotas. note: "
        "void_by_note(known, note_removed, members) -> voided, then merge(the rest, incoming, signers, "
        "note_removed): a known record signed by a listed id and naming a key-file member the note does not "
        "list is voided; an incoming record signed by a listed id is refused (section 3). The note is one "
        "bound to its epoch (section 6: taken together with that epoch's key, signed by a trusted signer that "
        "no record removes; never one listing this device); voiding runs only in the call that takes that "
        "key, on the records known before it. note_drop: names_signer(incoming, signers, note_signer) -> "
        "expected: true when an incoming record verified against signers names the note's signer; a held "
        "bound note then loses its authority for good (section 6). The caller passes the trusted signers "
        "without the ids the note lists that are not members of the note epoch's key file.",
        "constants": {"format": rr.RECORD_FORMAT, "label": rr.RECORD_LABEL.decode("ascii"),
                      "suffix": rr.RECORD_SUFFIX, "max_record_bytes": rr.MAX_RECORD_BYTES,
                      "max_records": rr.MAX_RECORDS, "max_per_signer": rr.MAX_PER_SIGNER,
                      "feature": rr.FEATURE, "kinds": list(rr.KINDS),
                      "codes": ["malformed", "wrong-group", "self-signed", "unknown-signer", "removed-signer",
                                "bad-signature"]},
        "group_id": GROUP_ID,
        "devices": {n: {"device_id": d.device_id, "signing_public_b64": b64(d.signing_public_key)}
                    for n, d in sorted(identities.items())},
        "writer": writer,
        "verify": verify,
        "merge": merge_cases,
        "note": note_cases,
        "note_drop": drops,
    })
    return data, {"lost": lost}


def _note_with_mac(gk: GroupKey, body: dict[str, Any], signer: DeviceIdentity | None = None) -> bytes:
    """*body* with a valid ``mac`` under *gk* and, with *signer*, a valid ``sig`` by it (whatever
    ``body["signer"]`` says), also where ``make_note`` would refuse it."""
    out = {**body, "mac": b64(rn._mac(gk, body))}
    if signer is not None:
        out["sig"] = b64(signer.signing_key.sign(rn.SIGN_LABEL + canonical_json(body)))
    return canonical_json(out)


def rotation_notes_file(identities: dict[str, DeviceIdentity], gk2: GroupKey) -> tuple[bytes, bytes]:
    """``removal/rotation_notes.json`` and the note the Wi-Fi ``key-update`` vector carries (C removed, signed
    by A)."""
    a, b = identities["A"], identities["B"]
    c = identities["C"].device_id
    makes = []
    for name, removed in (("empty", []), ("c-and-lan-only", [LAN_ONLY_ID, c, c])):
        raw = rn.make_note(gk2, removed, a)
        body = {k: v for k, v in json.loads(raw).items() if k not in ("mac", "sig")}
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=GROUP_ID.encode("utf-8"),
                    info=rn.NOTE_INFO + str(gk2.epoch).encode("ascii")).derive(gk2.key)
        makes.append({"name": name, "removed_input": removed, "signer": "A", "mac_key_hex": hkdf.hex(),
                      "body_text": canonical_json(body).decode("ascii"), "note_text": raw.decode("ascii")})
    valid = rn.make_note(gk2, [c], a)
    good = {"format": rn.NOTE_FORMAT, "group_id": GROUP_ID, "epoch": gk2.epoch, "removed": [c],
            "signer": a.device_id}
    many = sorted(f"device-{i:04d}" for i in range(rn.MAX_NOTE_REMOVED + 1))
    doc = json.loads(valid)
    mac, sig = doc["mac"], doc["sig"]

    def signed(body: dict[str, Any]) -> bytes:
        return _note_with_mac(gk2, body, a)

    cases = [
        ("valid", "C removed, signed by A.", valid, None),
        ("valid-empty", "Nothing removed.", rn.make_note(gk2, [], a), None),
        ("valid-max", f"{rn.MAX_NOTE_REMOVED} ids.", signed({**good, "removed": many[:-1]}), None),
        ("valid-bad-signature", "B's signature under A's id: verify_note accepts it (the MAC is valid; the "
         "signature is checked by signed_by).", _note_with_mac(gk2, good, b), None),
        ("trailing-newline", "The valid note plus LF.", valid + b"\n", "malformed"),
        ("not-canonical", "The valid note with a space after the first comma.",
         valid.replace(b",", b", ", 1), "malformed"),
        ("extra-field", "An extra field (valid mac and sig over the body with it).",
         signed({**good, "note": "x"}), "malformed"),
        ("format-1", "format 1 (the unsigned draft).", signed({**good, "format": 1}), "malformed"),
        ("no-signer", "Without signer and sig (the format 1 shape).",
         _note_with_mac(gk2, {k: v for k, v in good.items() if k != "signer"}), "malformed"),
        ("no-sig", "Without sig.", _note_with_mac(gk2, good), "malformed"),
        ("signer-listed", "The signer is in removed.", signed({**good, "removed": sorted([c, a.device_id])}),
         "malformed"),
        ("bad-signer-id", "An invalid signer id.", signed({**good, "signer": "bad id"}), "malformed"),
        ("epoch-0", "epoch 0.", signed({**good, "epoch": 0}), "malformed"),
        ("unsorted", "removed not sorted.",
         signed({**good, "removed": sorted([c, LAN_ONLY_ID], reverse=True)}), "malformed"),
        ("duplicate", "removed with a duplicate id.", signed({**good, "removed": [c, c]}), "malformed"),
        ("bad-id", "removed with an invalid id.", signed({**good, "removed": ["bad id"]}), "malformed"),
        ("too-many", f"{rn.MAX_NOTE_REMOVED + 1} ids.", signed({**good, "removed": many}), "malformed"),
        ("mac-not-strict", "mac without its padding.",
         canonical_json({**good, "mac": mac.rstrip("="), "sig": sig}), "malformed"),
        ("mac-31-bytes", "mac of 31 bytes.",
         canonical_json({**good, "mac": b64(base64.b64decode(mac)[:31]), "sig": sig}), "malformed"),
        ("sig-63-bytes", "sig of 63 bytes.",
         canonical_json({**good, "mac": mac, "sig": b64(base64.b64decode(sig)[:63])}), "malformed"),
        ("wrong-group", "A note of another group.",
         rn.make_note(GroupKey(EXISTING_GROUP_ID, gk2.epoch, gk2.key), [c], a), "wrong-group"),
        ("wrong-epoch", "A note of epoch 3 under the same key.",
         rn.make_note(GroupKey(GROUP_ID, 3, gk2.key), [c], a), "wrong-epoch"),
        ("bad-mac", "Made under another key.", rn.make_note(GroupKey(GROUP_ID, gk2.epoch, bytes(32)), [c], a),
         "bad-mac"),
    ]
    verify = []
    for name, desc, raw, code in cases:
        try:
            note = rn.verify_note(raw, gk2)
        except rn.NoteError as exc:
            assert exc.code == code, (name, exc.code)
            expected: dict[str, Any] = {"accept": False, "code": exc.code, "removed": None, "signer": None}
        else:
            assert code is None, name
            expected = {"accept": True, "code": None, "removed": list(note.removed), "signer": note.signer}
        verify.append({"name": name, "description": desc, "note_b64": b64(raw), "note_text": _utf8_or_none(raw),
                       "expected": expected})
    signatures = []
    for name, case, key_of, want in (("valid-by-a", "valid", "A", True), ("valid-by-b", "valid", "B", False),
                                     ("forged-by-a", "valid-bad-signature", "A", False)):
        raw = next(r for n, _d, r, _c in cases if n == case)
        got = rn.signed_by(rn.verify_note(raw, gk2), identities[key_of].signing_public_key)
        assert got is want, name
        signatures.append({"name": name, "note_case": case, "key_of": key_of, "expected": want})
    refusals = []
    for name, removed, code in (("bad-id", ["bad id"], "malformed"), ("too-many", many, "too-many"),
                                ("signer-listed", [a.device_id], "malformed")):
        try:
            rn.make_note(gk2, removed, a)
        except rn.NoteError as exc:
            assert exc.code == code, name
        else:
            raise AssertionError(name)
        refusals.append({"name": name, "removed_count": len(removed), "removed_first": removed[0], "code": code})
    data = dumps({
        "WARNING": "TEST ONLY. The group key is the epoch-2 key of expected.json and the signing keys are those of "
        "identities.json; never use one for a real group or device.",
        "description": "Rotation notes, format 2 (docs/formats/REMOVAL_RECORDS_V2.md section 6, src/localvault/sync/"
        "rotation_note.py), all for the epoch-2 group key G(2) of expected.json (key_hex). make: make_note(G(2), "
        "removed_input, signer identity) -> note_text (removed sorted, duplicates dropped); body_text = the note "
        "without mac and sig; mac_key_hex = HKDF-SHA256(G(2), salt = group_id UTF-8, info = label + \"2\", 32 "
        "bytes); mac = HMAC-SHA256(mac key, body_text); sig = Ed25519 by the signer's record-signing key over "
        "sign_label + body_text (deterministic). verify: verify_note(note, G(2)) -> expected {accept, code, "
        "removed, signer}, code one of malformed, wrong-group, wrong-epoch, bad-mac (checked in that order; the "
        "signature is not checked there). signed_by: signed_by(verified note of note_case, signing public key of "
        "key_of) -> expected. make_refusals: the NoteError code make_note raises (signer A).",
        "constants": {"format": rn.NOTE_FORMAT, "label": rn.NOTE_INFO.decode("ascii"),
                      "sign_label": rn.SIGN_LABEL.decode("ascii"), "suffix": rn.NOTE_SUFFIX,
                      "file_name_epoch_2": rn.note_name(2), "max_removed": rn.MAX_NOTE_REMOVED,
                      "max_note_bytes": rn.MAX_NOTE_BYTES,
                      "codes": ["malformed", "wrong-group", "wrong-epoch", "bad-mac"]},
        "group_id": GROUP_ID,
        "epoch": gk2.epoch,
        "key_hex": gk2.key.hex(),
        "make": makes,
        "verify": verify,
        "signed_by": signatures,
        "make_refusals": refusals,
    })
    return data, valid


def keyring_drop_file(identities: dict[str, DeviceIdentity], built: dict[str, Any]) -> bytes:
    """``keyring_drop.json``: A drops C from the epoch-1 keyring at the same epoch (``keyring.drop_members``)."""
    ring1, gk1 = built["ring1"], built["gk"][1]
    a, b, c = identities["A"], identities["B"], identities["C"]
    dropped = kr.drop_members(ring1, gk1, a, [c.device_id])
    assert kr.accept_keyring(dropped, gk1, b) == gk1
    refusals = []
    for reason, trusted, remove in (
            ("cannot-remove-self", gk1, [a.device_id]),
            ("not-member", gk1, [LAN_ONLY_ID]),
            ("stale-trust", GroupKey(GROUP_ID, 2, gk1.key), [c.device_id]),
            ("tampered", GroupKey(GROUP_ID, 1, bytes(32)), [c.device_id])):
        try:
            kr.drop_members(ring1, trusted, a, remove)
        except kr.KeyringError as exc:
            assert exc.reason == reason, (reason, exc.reason)
        else:
            raise AssertionError(reason)
        refusals.append({"reason": reason, "remove": remove, "trusted_epoch": trusted.epoch,
                         "trusted_key_hex": trusted.key.hex()})
    output = canonical_json(dropped)
    return dumps({
        "description": "Plain removal (no key change): keyring.drop_members(keyring_epoch1.json, trusted = the "
        "epoch-1 group key, identity A, remove = [C]). The output keeps the epoch, the KDF, the password wrap "
        "and prev_mac, drops C's member entry and device wrap and recomputes mac under the same group key; "
        "output_text is the exact keyring.lgkkeys bytes (canonical JSON). B accepts it with accept_keyring at "
        "trusted epoch 1 (same key). refusals: the KeyringError reason for each input (keyring_epoch1.json, "
        "identity A).",
        "input": "keyring_epoch1.json",
        "input_sha256": hashlib.sha256(canonical_json(ring1)).hexdigest(),
        "group_key_hex": gk1.key.hex(),
        "device": "A",
        "remove": [c.device_id],
        "output_text": output.decode("utf-8"),
        "output_sha256": hashlib.sha256(output).hexdigest(),
        "refusals": refusals,
    })


def removal_v2_lan(identities: dict[str, DeviceIdentity], files: dict[str, bytes], *, gk2: GroupKey,
                   ring2: dict[str, Any], record: bytes, note: bytes) -> dict[str, Any]:
    """The ``removals`` / ``key-update`` / ``key-ok`` messages (LAN_SYNC_V3.md section 7): two sealed
    connections (frames 04 and 05 under lan/messages/), plus valid and invalid plaintexts."""
    removals = {"type": "removals", "records": [b64(record)]}
    removals_reply = {"type": "removals", "records": []}
    key_update = {"type": "key-update", "group_id": GROUP_ID, "epoch": gk2.epoch, "key": b64(gk2.key),
                  "keyring": b64(canonical_json(ring2)), "records": [b64(record)], "note": b64(note)}
    key_ok = {"type": "key-ok", "epoch": gk2.epoch}
    connections = []
    for number, request, response in ((4, removals, removals_reply), (5, key_update, key_ok)):
        session = LanSession(f"messages-{number}", identities)
        plains = (encode_message(request), encode_message(response))
        for plain, message in zip(plains, (request, response), strict=True):
            assert parse_message(plain) == message
        req, req_frame, resp, resp_frame = session.round_trip(*plains)
        entries = {}
        for role, desc, frame, message, plain in (
                ("request", req, req_frame, request, plains[0]), ("response", resp, resp_frame, response, plains[1])):
            name = f"messages/{number:02d}_{role}_{message['type']}.bin"
            files[f"lan/{name}"] = frame
            entry = {"type": message["type"], "file": name, **desc}
            if len(plain) < INLINE_LIMIT:
                entry["plaintext"] = plain.decode("ascii")
            entries[role] = entry
        connections.append({"connection": number, **session.key_json(), **entries})
    invalid = [
        ("removals", "a record that is not strict padded base64",
         {"type": "removals", "records": [b64(record).rstrip("=")]}),
        ("removals", f"{rr.MAX_RECORDS + 1} records",
         {"type": "removals", "records": ["e30="] * (rr.MAX_RECORDS + 1)}),
        ("key-update", "a 31-byte key", {**key_update, "key": b64(gk2.key[:31]), "keyring": None}),
        ("key-update", "no note", {k: v for k, v in key_update.items() if k != "note"}),
        ("key-update", "a null note", {**key_update, "note": None}),
        ("key-update", "an empty note", {**key_update, "note": ""}),
        ("key-update", "a note that is not strict padded base64", {**key_update, "note": b64(note)[:-1]}),
        ("key-ok", "epoch 0", {"type": "key-ok", "epoch": 0}),
    ]
    refused = []
    for kind, why, message in invalid:
        plain = encode_message(message)
        try:
            parse_message(plain)
        except lan_sync.LanSyncError as exc:
            assert exc.reason == "bad-message", why
        else:
            raise AssertionError(why)
        refused.append({"type": kind, "why": why, "plaintext": plain.decode("ascii"), "reason": "bad-message"})
    valid = [{"type": m["type"], "plaintext": encode_message(m).decode("ascii")}
             for m in (removals, removals_reply, {**key_update, "keyring": None, "records": []}, key_ok)]
    return {
        "description": "Removal v2 messages (docs/formats/LAN_SYNC_V3.md section 7, feature \"removal-v2\"). "
        "connections: two more A -> B connections like the ones above (removals answered by removals; "
        "key-update answered by key-ok), frames under lan/messages/. key-update carries the epoch-2 group key "
        "of expected.json, keyring_epoch2.json, A's lost removal of C (removal/records.json valid-lost) and the "
        "rotation note naming C (removal/rotation_notes.json valid). "
        "valid: plaintexts parse_message accepts; invalid: plaintexts it refuses with bad-message.",
        "connections": connections,
        "valid": valid,
        "invalid": refused,
    }


# --- LAN protocol version 3: sealed hello, commit-then-reveal enrollment ------------------------

#: docs/formats/LAN_SYNC_V3.md
SEALED_LABEL = b"localgatekeys|sync|sealed-hello|v3|"


def _canonical_ascii(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def _padded(inner: bytes) -> bytes:
    return len(inner).to_bytes(2, "big") + inner + bytes(SEALED_HELLO_PLAINTEXT_BYTES - 2 - len(inner))


def _refuses(call: Any) -> bool:
    try:
        call()
    except Exception:  # noqa: BLE001 - any refusal will do; the tests name the exact error
        return True
    return False


def lan_v3_session_files(identities: dict[str, DeviceIdentity]) -> dict[str, bytes]:
    """Two version-3 connections (A initiates, B initiates): sealed first frames, then the session."""
    files: dict[str, bytes] = {}
    sessions = []
    for name, initiator in (("a-initiates", "A"), ("b-initiates", "B")):
        session = LanSession(f"v3|{name}", identities, initiator=initiator, version=3)
        assert session.hello_a.version == session.hello_b.version == 3
        seal_private = seed(f"lan|v3|{name}|seal-ephemeral")
        first, ctx_i = seal_initiator_hello(session.hello_a, session.b.exchange_public_key, _ephemeral=seal_private)
        raw = json.loads(first)
        opened, ctx_r = open_initiator_hello(raw, session.b)
        assert opened.to_bytes() == session.hello_a.to_bytes()
        answer = seal_responder_hello(session.hello_b, ctx_r)
        assert open_responder_hello(answer, ctx_i).to_bytes() == session.hello_b.to_bytes()
        # nobody but the intended responder can open it: C (same group) and the sender cannot
        for outsider in (identities["C"], session.a):
            assert _refuses(lambda frame=raw, ident=outsider: open_initiator_hello(frame, ident))

        # the same again from the documented recipe, not from transport.py
        private = x25519.X25519PrivateKey.from_private_bytes(seal_private)
        eph_public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        static = session.b.exchange_public_key
        es = private.exchange(x25519.X25519PublicKey.from_public_bytes(static))
        assert es == session.b.exchange_key.exchange(x25519.X25519PublicKey.from_public_bytes(eph_public))
        salt = eph_public + static
        keys = {role: HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                           info=SEALED_LABEL + role.encode("ascii")).derive(es)
                for role in ("initiator", "responder")}
        aad = SEALED_LABEL + eph_public
        plain_i, plain_r = _padded(session.hello_a.to_bytes()), _padded(session.hello_b.to_bytes())
        box_i = AESGCM(keys["initiator"]).encrypt(bytes(12), plain_i, aad)
        box_r = AESGCM(keys["responder"]).encrypt(bytes(12), plain_r, aad)
        assert first == _canonical_ascii({"box": b64(box_i), "eph": b64(eph_public), "signature": "", "version": 3})
        assert answer == _canonical_ascii({"box": b64(box_r), "version": 3})
        for frame in (first, answer):
            for ident in (session.a, session.b):
                assert ident.device_id.encode() not in frame
                assert b64(ident.signing_public_key).encode() not in frame
                assert b64(ident.exchange_public_key).encode() not in frame
            assert GROUP_ID.encode() not in frame

        transfer = seed(f"lan|v3|{name}|transfer").hex()[:32]
        request = encode_message({"type": "next", "transfer": transfer, "seq": 1})
        response = encode_message({"type": "error", "reason": "bad-chunk"})
        req, req_frame, resp, resp_frame = session.round_trip(request, response)
        req["plaintext"], resp["plaintext"] = request.decode("ascii"), response.decode("ascii")
        sessions.append({
            "name": name,
            **session.key_json(),
            "sealed_hello": {
                "ephemeral_private_hex": seal_private.hex(),
                "ephemeral_public_hex": eph_public.hex(),
                "responder_static_public_hex": static.hex(),
                "es_hex": es.hex(),
                "hkdf_salt_hex": salt.hex(),
                "info_initiator": (SEALED_LABEL + b"initiator").decode("ascii"),
                "info_responder": (SEALED_LABEL + b"responder").decode("ascii"),
                "key_initiator_hex": keys["initiator"].hex(),
                "key_responder_hex": keys["responder"].hex(),
                "nonce_hex": bytes(12).hex(),
                "aad_hex": aad.hex(),
                "initiator_inner_length": len(session.hello_a.to_bytes()),
                "initiator_plaintext_sha256": hashlib.sha256(plain_i).hexdigest(),
                "responder_inner_length": len(session.hello_b.to_bytes()),
                "responder_plaintext_sha256": hashlib.sha256(plain_r).hexdigest(),
                "initiator_frame": first.decode("ascii"),
                "responder_frame": answer.decode("ascii"),
            },
            "request": {**req, "frame_hex": req_frame.hex()},
            "response": {**resp, "frame_hex": resp_frame.hex()},
        })
        if name == "a-initiates":
            files["lan/v3/sealed_hello_initiator.bin"] = prefixed(first)
            files["lan/v3/sealed_hello_responder.bin"] = prefixed(answer)
            files["lan/v3/frame_initiator.bin"] = req_frame
            files["lan/v3/frame_responder.bin"] = resp_frame
    assert version_refusal() == b'{"refused":"version","version":3}'
    files["lan/v3/session.json"] = dumps({
        "description": "Two LAN connections of protocol version 3 (sealed hello, docs/formats/LAN_SYNC_V3.md) "
        "of A and B: the first has A as initiator, the second B. Each lists the two inner version-3 hellos "
        "(same fields as version 2, signed with the session-hello|v3| label), the sealed first frame of the "
        "initiator and the sealed answer of the responder with every intermediate value, the session key "
        "(session-salt|v3| and session-key|v3| labels, otherwise as version 2) and one sealed request and "
        "response (frame metadata version stays 2). lan/v3/*.bin are the first connection; every .bin file "
        "and frame_hex includes the 4-byte big-endian length prefix. A sealed first frame must open only "
        "with the intended responder's exchange key: C and A cannot open the first connection's frame.",
        "group_id": GROUP_ID,
        "sealed_plaintext_bytes": SEALED_HELLO_PLAINTEXT_BYTES,
        "version_refusal": version_refusal().decode("ascii"),
        "pinning": "A device pinned to version 3 for a peer answers that peer's clear-text version-2 hello "
        "with version_refusal (never with a hello) and never sends a clear-text hello itself.",
        "sessions": sessions,
    })
    return files


def lan_v3_names_files(identities: dict[str, DeviceIdentity]) -> dict[str, bytes]:
    """The ``name`` message (docs/formats/LAN_SYNC_V3.md section 5): verdicts and stored-name scenarios."""
    a, b, c = (identities[k].device_id for k in ("A", "B", "C"))

    def canon(value: Any) -> str:
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)

    def verdict(text: str) -> str:
        try:
            lan_sync.parse_message(text.encode("utf-8"))
        except lan_sync.LanSyncError as exc:
            return exc.reason
        return "ok"

    texts = [
        ("own_name", canon({"type": "name", "device_id": a, "name": "Office PC"})),
        ("non_ascii_name", canon({"type": "name", "device_id": a, "name": "B\u00fcro-PC"})),
        ("max_64_bytes", canon({"type": "name", "device_id": a, "name": "x" * 64})),
        ("empty_name", canon({"type": "name", "device_id": a, "name": ""})),
        ("name_65_bytes", canon({"type": "name", "device_id": a, "name": "x" * 65})),
        ("control_character", canon({"type": "name", "device_id": a, "name": "a\nb"})),
        ("delete_character", canon({"type": "name", "device_id": a, "name": "a\u007fb"})),
        ("name_not_a_string", canon({"type": "name", "device_id": a, "name": 5})),
        ("no_device_id", canon({"type": "name", "name": "Office PC"})),
        ("extra_field", canon({"type": "name", "device_id": a, "name": "Office PC", "seq": 0})),
    ]
    messages = []
    for label, text in texts:
        messages.append({"case": label, "text": text, "verdict": verdict(text)})
    assert [m["verdict"] for m in messages] == ["ok"] * 3 + ["bad-message"] * 7, messages
    scenarios = [
        {"case": "old_pairing_without_name", "responder": b, "stored_before": {a: None},
         "peer": a, "message": {"type": "name", "device_id": a, "name": "Office PC"},
         "stored_after": {a: "Office PC"}, "reply": {"type": "name", "device_id": b, "name": "Mac"}},
        {"case": "renamed_device", "responder": b, "stored_before": {a: "Office PC"},
         "peer": a, "message": {"type": "name", "device_id": a, "name": "Study PC"},
         "stored_after": {a: "Study PC"}, "reply": {"type": "name", "device_id": b, "name": "Mac"}},
        {"case": "name_for_another_device_ignored", "responder": b, "stored_before": {a: None, c: None},
         "peer": a, "message": {"type": "name", "device_id": c, "name": "Forged"},
         "stored_after": {a: None, c: None}, "reply": {"type": "name", "device_id": b, "name": "Mac"}},
        {"case": "older_responder", "responder": b, "stored_before": {a: None},
         "peer": a, "message": {"type": "name", "device_id": a, "name": "Office PC"}, "older": True,
         "stored_after": {a: None}, "reply": {"type": "error", "reason": "bad-message"}},
    ]
    return {"lan/v3/names.json": dumps({
        "description": "Device names over Wi-Fi sync (docs/formats/LAN_SYNC_V3.md section 5). After a view "
        "exchange the initiator sends {type:name, device_id: its own id, name}; the responder stores the name on "
        "the authenticated peer's lan_peers entry only when device_id is that peer's id (check_device_name rules), "
        "and answers with its own id and name ('Mac' in the scenarios), which the initiator stores the same way. "
        "An older build answers bad-message and nothing is stored (older: true). Names in 'text' are ASCII "
        "canonical JSON. Enrollment is unchanged: the joiner learns the inviter's name on its first sync.",
        "fields": ["device_id", "name", "type"],
        "max_name_bytes": 64,
        "messages": messages,
        "scenarios": scenarios,
    })}


def lan_v3_enroll_files(identities: dict[str, DeviceIdentity], gk1: GroupKey) -> dict[str, bytes]:
    """QR enrollment with a version-2 offer (commitment in the QR, reveal after the request)."""
    from localvault.sync import pairing as pr

    rand = DetRand("lan-v3")
    inviter, invitee = identities["A"], identities["B"]
    reveal = rand(32)
    offer = PairingOffer(
        offer_id="e5f6a7b8-1c2d-4e3f-9a41-526374859607",
        group_id=GROUP_ID,
        endpoint_host="192.168.1.20",
        endpoint_port=48201,
        inviter_device_id=inviter.device_id,
        inviter_signing_public=inviter.signing_public_key,
        inviter_exchange_public=inviter.exchange_public_key,
        certificate_fingerprint=inviter.fingerprint,
        expires_at=T0 + 120,
        transcript_nonce=rand(32),
        pairing_secret=rand(32),
        code="27364918",
        version=2,
        commit=enrollment_commit(reveal),
        reveal=reveal,
    )
    commit = hashlib.sha256(b"localgatekeys|sync|enroll-commit|v3|" + reveal).digest()
    assert offer.commit == commit
    qr = offer_qr_payload(offer)
    parsed = parse_qr_payload(qr)
    assert "reveal" not in parsed and parsed["commit"] == b64(commit)
    scanned = PairingOffer.from_bundle_dict(parsed)
    assert scanned.commit == commit and scanned.reveal is None
    now = T0 + 30
    endpoint, name = ("192.168.1.31", 48202), DEVICE_NAMES["B"]
    req_eph, req_nonce = rand(32), rand(12)
    request = build_enrollment_request(scanned, invitee, endpoint=endpoint, name=name, now=now,
                                       _eph_seed=req_eph, _nonce=req_nonce)
    _peer, verified = PairingSession(offer).accept_enrollment(inviter, request, now=now)
    reveal_frame = enrollment_reveal(offer)
    assert reveal_frame == pr.ENROLL_REVEAL_MAGIC + _canonical_ascii({"reveal": b64(reveal)})
    assert open_enrollment_reveal(scanned, reveal_frame) == reveal
    wrong = pr.ENROLL_REVEAL_MAGIC + _canonical_ascii({"reveal": b64(rand(32))})
    assert _refuses(lambda: open_enrollment_reveal(scanned, wrong))
    rep_eph, rep_nonce = rand(32), rand(12)
    reply = seal_enrollment_reply(inviter, offer, verified, GROUP_ID, gk1.epoch, gk1.key,
                                  _eph_seed=rep_eph, _nonce=rep_nonce)
    assert open_enrollment_reply(scanned, invitee, reply, endpoint=endpoint, name=name,
                                 reveal=reveal) == (GROUP_ID, gk1.epoch, gk1.key)
    # a reply without the reveal is refused: the new device must have seen the reveal first
    assert _refuses(lambda: open_enrollment_reply(scanned, invitee, reply, endpoint=endpoint, name=name))
    transcript = verified.transcript
    assert json.loads(transcript)["version"] == 3
    digest = hashlib.sha256(b"localgatekeys|sync|enroll-verify|v3|" + transcript + reveal).digest()
    code = f"{int.from_bytes(digest[:4], 'big') % 10**6:06d}"
    assert code == verified.code
    outer = json.loads(request[len(pr.ENROLL_REQUEST_MAGIC):])
    key = pr._hkdf(x25519.X25519PrivateKey.from_private_bytes(req_eph).exchange(
        x25519.X25519PublicKey.from_public_bytes(offer.inviter_exchange_public)), offer.transcript_nonce,
        pr._REQUEST_INFO + offer.offer_id.encode("ascii"))
    body = AESGCM(key).decrypt(base64.b64decode(outer["nonce"]), base64.b64decode(outer["ct"]),
                               pr._canonical({"offer_id": outer["offer_id"], "eph": outer["eph"]}))
    assert json.loads(body)["version"] == 3
    expected = {
        "description": "QR enrollment with a version-2 offer (commit-then-reveal, docs/formats/LAN_SYNC_V3.md) "
        "of device B by device A at epoch 1. The QR carries commit = SHA-256(commit_label + reveal); the "
        "request body and transcript have version 3; after the request verifies, A sends the reveal frame "
        "(lan/v3/enroll_reveal.bin, no length prefix, like the other enrollment frames) on the same "
        "connection and then the usual reply. The code covers the reveal; B shows it only after the reveal "
        "matches the commitment and refuses a reply without it. Request and reply encryption are as in "
        "lan/expected_lan.json.",
        "now": now,
        "qr_payload": qr,
        "offer_bundle": parsed,
        "reveal_hex": reveal.hex(),
        "commit_label": "localgatekeys|sync|enroll-commit|v3|",
        "commit_hex": commit.hex(),
        "request": {
            "device_id": verified.device_id,
            "name": name,
            "invitee_endpoint": {"host": endpoint[0], "port": endpoint[1]},
            "transcript": transcript.decode("ascii"),
            "ephemeral_private_hex": req_eph.hex(),
            "nonce_b64": b64(req_nonce),
            "plaintext": body.decode("ascii"),
        },
        "reveal_frame": {
            "magic": "LGKENROLLRV1\\n",
            "magic_hex": pr.ENROLL_REVEAL_MAGIC.hex(),
            "text": reveal_frame.decode("ascii"),
        },
        "verification_code": {
            "label": "localgatekeys|sync|enroll-verify|v3|",
            "recipe": "SHA-256(label + transcript + reveal), first 4 bytes big-endian mod 10^6, 6 digits",
            "code": code,
        },
        "reply": {
            "group_id": GROUP_ID,
            "epoch": gk1.epoch,
            "key_hex": gk1.key.hex(),
            "ephemeral_private_hex": rep_eph.hex(),
            "nonce_b64": b64(rep_nonce),
        },
        "refusals": {
            "version_2_body_on_version_2_offer": pr.enrollment_refusal("update-needed").decode("ascii"),
        },
    }
    return {
        "lan/v3/qr_payload.txt": qr.encode("ascii"),
        "lan/v3/enroll_request.bin": request,
        "lan/v3/enroll_reveal.bin": reveal_frame,
        "lan/v3/enroll_reply.bin": reply,
        "lan/v3/enroll.json": dumps(expected),
    }


# --- normalisation vectors -------------------------------------------------------------------------

NORM_ID = "88888888-aaaa-4000-8000-000000000008"


def _entry_base(**over: Any) -> dict:
    """A complete valid web login; each case varies one field of it."""
    rec = web_login(
        NORM_ID, "Norm login", "https://example.com", "norm.user", "norm-pass-sample", -100, -50,
    )
    rec.update(over)
    return rec


def _entry_with_scope(**scope: Any) -> dict:
    return _entry_base(scope=scope)


def _desktop_base(**scope: Any) -> dict:
    base_scope = {
        "exe_path": "C:/Program Files/SampleMail/samplemail.exe",
        "exe_sha256": "ab" * 32,
        "window_title": "SampleMail - Sign in",
        "control_fingerprint": [{"control_type": "Edit", "name": "Username", "automation_id": "txtUser"}],
        "username_selector": {"automation_id": "txtUser"},
        "password_selector": {"automation_id": "txtPass"},
        "binding_mode": "strict",
    }
    base_scope.update(scope)
    return _entry_base(scope=base_scope, kind="desktop", label="Norm desktop")


def _norm_cases_entries() -> list[tuple[str, dict]]:
    cases: list[tuple[str, dict]] = []

    def add(name: str, record: dict) -> None:
        cases.append((name, record))

    add("plain_web_login", _entry_base())
    # origins
    for name, origin in (
        ("origin_upper_case_scheme_and_host", "HTTPS://Example.COM"),
        ("origin_default_https_port", "https://example.com:443"),
        ("origin_trailing_dot", "https://example.com."),
        ("origin_ipv6_upper_case_with_port", "https://[2001:DB8::1]:8443"),
        ("origin_localhost_http_with_port", "http://localhost:8080"),
        ("origin_plain_http_rejected", "http://example.com"),
        ("origin_idna_umlaut", "https://b\u00fccher.example"),
        ("origin_idna_sharp_s_non_transitional", "https://fa\u00df.de"),
        ("origin_idna_japanese", "https://\u4f8b\u3048.\u30c6\u30b9\u30c8"),
        ("origin_with_path_rejected", "https://example.com/login"),
    ):
        add(name, _entry_with_scope(origin=origin))
    # scope.urls
    add("urls_bare_string_row", _entry_with_scope(origin="https://example.com", urls=["https://app.example.com"]))
    add("urls_each_match_mode", _entry_with_scope(origin="https://example.com", urls=[
        {"url": "https://a.example.com", "match": "exact_origin"},
        {"url": "https://b.example.com", "match": "host"},
        {"url": "https://c.example.com", "match": "base_domain"},
        {"url": "https://d.example.com", "match": "starts_with"},
    ]))
    add("urls_duplicate_row_dropped", _entry_with_scope(origin="https://example.com", urls=[
        "https://app.example.com", {"url": "HTTPS://App.Example.com", "match": "host"},
        {"url": "https://app.example.com", "match": "host"},
    ]))
    add("urls_bad_match_mode", _entry_with_scope(origin="https://example.com", urls=[
        {"url": "https://a.example.com", "match": "regex"},
    ]))
    # TOTP
    add("totp_minimal", _entry_base(totp={"secret": "JBSWY3DPEHPK3PXP"}))
    add("totp_all_fields", _entry_base(totp={
        "secret": "jbswy3dpehpk3pxp", "digits": 8, "period": 60, "algorithm": "SHA256",
        "issuer": "Example", "account": "norm.user",
    }))
    add("totp_digits_7", _entry_base(totp={"secret": "JBSWY3DPEHPK3PXP", "digits": 7}))
    add("totp_period_15", _entry_base(totp={"secret": "JBSWY3DPEHPK3PXP", "period": 15}))
    add("totp_period_120", _entry_base(totp={"secret": "JBSWY3DPEHPK3PXP", "period": 120}))
    add("totp_extra_scalar_key", _entry_base(totp={"secret": "JBSWY3DPEHPK3PXP", "note": "kept"}))
    for name, totp in (
        ("totp_digits_5_rejected", {"secret": "JBSWY3DPEHPK3PXP", "digits": 5}),
        ("totp_digits_9_rejected", {"secret": "JBSWY3DPEHPK3PXP", "digits": 9}),
        ("totp_digits_as_text_rejected", {"secret": "JBSWY3DPEHPK3PXP", "digits": "6"}),
        ("totp_digits_as_bool_rejected", {"secret": "JBSWY3DPEHPK3PXP", "digits": True}),
        ("totp_period_14_rejected", {"secret": "JBSWY3DPEHPK3PXP", "period": 14}),
        ("totp_period_121_rejected", {"secret": "JBSWY3DPEHPK3PXP", "period": 121}),
        ("totp_algorithm_not_text_rejected", {"secret": "JBSWY3DPEHPK3PXP", "algorithm": 5}),
        ("totp_secret_not_text_rejected", {"secret": 5}),
        ("totp_algorithm_unknown_name_kept", {"secret": "JBSWY3DPEHPK3PXP", "algorithm": "MD5"}),
        ("totp_empty_secret_kept", {"secret": ""}),
        ("totp_without_secret_kept", {"digits": 6}),
        ("totp_secret_not_base32_kept", {"secret": "!!!!"}),
    ):
        add(name, _entry_base(totp=totp))
    add("totp_secret_with_spaces_and_padding", _entry_base(totp={"secret": "JBSW Y3DP EHPK 3PXP===="}))
    # custom fields
    add("custom_fields_name_value_hidden", _entry_base(custom_fields=[
        {"name": "Security answer", "value": "blue", "hidden": True},
        {"name": "Branch", "value": "Zurich", "hidden": False},
    ]))
    add("custom_fields_int_float_null", _entry_base(custom_fields=[
        {"name": "n", "value": 3, "ratio": 0.5, "whole": 100.0, "nothing": None, "flag": True},
    ]))
    add("custom_fields_16_keys", _entry_base(custom_fields=[{f"k{i:02d}": i for i in range(16)}]))
    add("custom_fields_17_keys_rejected", _entry_base(custom_fields=[{f"k{i:02d}": i for i in range(17)}]))
    add("custom_fields_nested_value_rejected", _entry_base(custom_fields=[{"name": "x", "value": {"a": 1}}]))
    # policy
    base_no_policy = _entry_base()
    del base_no_policy["policy"]
    add("policy_missing", base_no_policy)
    add("policy_full_dict", _entry_base(policy={"fill": "click", "require_master_password": True, "save_prompts": False}))
    add("policy_unknown_key", _entry_base(policy={"fill": "click", "require_master_password": False,
                                                  "save_prompts": True, "surprise": 1}))
    add("policy_fill_auto", _entry_base(policy={"fill": "auto", "require_master_password": False, "save_prompts": True}))
    add("policy_fill_unknown_value", _entry_base(policy={"fill": "sometimes"}))
    add("policy_is_a_list", _entry_base(policy=["fill", "click"]))
    # tags, history, misc
    add("tags_plain", _entry_base(tags=["work", "Work", "bank"]))
    add("tags_too_long_rejected", _entry_base(tags=["x" * 41]))
    add("password_history_changed_at", _entry_base(password_history=[
        {"password": "old-1", "changed_at": T0 - 100},
    ]))
    add("password_history_replaced_at", _entry_base(password_history=[
        {"password": "old-1", "replaced_at": T0 - 100},
    ]))
    add("password_history_both_times_prefers_changed_at", _entry_base(password_history=[
        {"password": "old-1", "changed_at": T0 - 100, "replaced_at": T0 - 200},
    ]))
    add("recovery_codes_and_notes", _entry_base(notes="n", recovery_codes=["AAAA-1111"]))
    add("unknown_top_level_field_rejected", _entry_base(surprise="x"))
    add("float_timestamp_rejected", _entry_base(updated_at=1.5))
    # desktop entries
    add("desktop_plain", _desktop_base())
    add("desktop_exe_sha256_upper_case", _desktop_base(exe_sha256="AB" * 32))
    add("desktop_exe_sha256_lower_case", _desktop_base(exe_sha256="cd" * 32))
    add("desktop_bad_exe_sha256", _desktop_base(exe_sha256="zz"))
    return cases


def _norm_cases_items() -> list[tuple[str, dict]]:
    cases: list[tuple[str, dict]] = []

    def item(kind: str, payload: dict, **over: Any) -> dict:
        rec = {
            "id": NORM_ID, "kind": kind, "title": f"Norm {kind}",
            "created_at": T0 - 100, "updated_at": T0 - 50, "payload": payload,
        }
        rec.update(over)
        return rec

    cases.append(("note_minimal", item("note", {})))
    cases.append(("note_full", item("note", {"body": "hello", "fields": [
        {"name": "a", "value": "b", "hidden": False}], "template_id": None},
        favorite=True, tags=["home"], revision=7, collection_ids=[])))
    cases.append(("note_already_normal", item("note", {
        "body": "hello", "fields": [{"hidden": False, "name": "a", "value": "b"}], "template_id": None,
    }, favorite=False, tags=["home"])))
    cases.append(("card_minimal", item("card", {})))
    cases.append(("identity_minimal", item("identity", {})))
    cases.append(("identity_populated", item("identity", {
        "name": "Ann Lee", "given_name": "Ann", "middle_name": "", "family_name": "Lee",
        "organization": "", "company": "Example Ltd", "job_title": "", "email": "ann@example.com",
        "phone": "", "address": "", "address_line1": "1 Main Street", "address_line2": "",
        "city": "Zurich", "state": "", "postal_code": "8001", "country": "CH",
        "website": "https://example.com",
    })))
    cases.append(("identity_template_id_null", item("identity", {"template_id": None})))
    cases.append(("identity_unknown_field_rejected", item("identity", {"first_name": "Ann"})))
    cases.append(("bookmark_minimal", item("bookmark", {"url": "https://www.example.net/help"})))
    cases.append(("bookmark_without_url_rejected", item("bookmark", {})))
    cases.append(("tags_case_fold_dedup", item("note", {}, tags=["Work", "work", "WORK", "Home"])))
    cases.append(("id_upper_case_uuid", item("note", {}, id=NORM_ID.upper())))
    cases.append(("local_only_fields_stripped", item(
        "license", {"license_value": "AAAA-BBBB", "document_ids": ["99999999-aaaa-4000-8000-000000000009"]},
        revision=3, collection_ids=["99999999-aaaa-4000-8000-00000000000a"])))
    # Kinds the phone creates and edits since it gained every synced typed kind (all but `document`).
    cases.append(("bookmark_full", item("bookmark", {"url": "http://[2001:db8::1]:8080/a?b#c", "notes": "n",
                                                     "template_id": None})))
    cases.append(("bookmark_ftp_rejected", item("bookmark", {"url": "ftp://example.com/"})))
    cases.append(("bookmark_credentials_rejected", item("bookmark", {"url": "https://me@example.com/"})))
    cases.append(("bookmark_space_rejected", item("bookmark", {"url": "https://example.com/a b"})))
    cases.append(("bookmark_no_host_rejected", item("bookmark", {"url": "https:///path"})))
    cases.append(("license_minimal", item("license", {})))
    cases.append(("license_full", item("license", {
        "license_value": "AAAA-BBBB", "product": "Editor", "vendor": "Acme", "purchase_date": "2024-02-29",
        "expiration_date": "2025-02-28", "notes": "seat 1", "template_id": None})))
    cases.append(("license_week_date", item("license", {"purchase_date": "2024W01", "expiration_date": "2024-W01-3"})))
    cases.append(("license_expiry_before_purchase_rejected", item("license", {
        "purchase_date": "2025-01-02", "expiration_date": "2025-01-01"})))
    cases.append(("license_bad_date_rejected", item("license", {"purchase_date": "2023-02-29"})))
    cases.append(("license_duplicate_document_ids_rejected", item("license", {"document_ids": [
        "99999999-aaaa-4000-8000-000000000009", "99999999-AAAA-4000-8000-000000000009"]})))
    for kind in ("purchase", "warranty", "subscription"):
        cases.append((f"{kind}_minimal", item(kind, {})))
    cases.append(("purchase_full", item("purchase", {
        "product": "Laptop", "vendor": "Shop", "provider": "", "purchase_date": "2024-05-01",
        "expiration_date": "2026-05-01", "renewal_date": "", "amount_minor": 129999, "currency": "chf",
        "notes": "", "active": False})))
    cases.append(("subscription_negative_amount", item("subscription", {"amount_minor": -500, "currency": "EUR",
                                                                        "renewal_date": "2025-06-01"})))
    cases.append(("purchase_currency_without_amount_rejected", item("purchase", {"currency": "EUR"})))
    cases.append(("purchase_amount_without_currency_rejected", item("purchase", {"amount_minor": 5})))
    cases.append(("purchase_float_amount_rejected", item("purchase", {"amount_minor": 5.0, "currency": "EUR"})))
    cases.append(("purchase_bool_amount_rejected", item("purchase", {"amount_minor": True, "currency": "EUR"})))
    cases.append(("purchase_huge_amount_rejected", item("purchase", {"amount_minor": 10**15 + 1, "currency": "EUR"})))
    cases.append(("purchase_bad_currency_rejected", item("purchase", {"amount_minor": 1, "currency": "E1R"})))
    cases.append(("warranty_renewal_before_purchase_rejected", item("warranty", {
        "purchase_date": "2024-05-01", "renewal_date": "2024-04-30"})))
    cases.append(("subscription_active_not_bool_rejected", item("subscription", {"active": 1})))
    cases.append(("bank_account_minimal", item("bank_account", {})))
    cases.append(("bank_account_iban", item("bank_account", {
        "bank": "Bank", "account_holder": "Ann Lee", "account_number": " ch93 0076 2011 6238 5295 7 ",
        "routing": " ubswchzh80a ", "pin": "1234", "notes": ""})))
    cases.append(("bank_account_other_number", item("bank_account", {"account_number": "12-345-678",
                                                                     "routing": "021000021"})))
    cases.append(("bank_account_iban_checksum_rejected", item("bank_account", {
        "account_number": "CH9400762011623852957"})))
    cases.append(("bank_account_number_format_recomputed", item("bank_account", {
        "account_number": "12345678", "number_format": "iban"})))
    cases.append(("bank_account_bad_routing_rejected", item("bank_account", {"routing": "UBS WCH"})))
    cases.append(("bank_account_short_pin_rejected", item("bank_account", {"pin": "12"})))
    cases.append(("ssh_key_minimal", item("ssh_key", {})))
    cases.append(("ssh_key_openssh", item("ssh_key", {
        "private_key": "  -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----\n",
        "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ann@laptop",
        "passphrase": "pw", "fingerprint": "ignored", "key_format": "putty"})))
    cases.append(("ssh_key_encrypted_rsa", item("ssh_key", {
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAA==\n"
                       "-----END RSA PRIVATE KEY-----"})))
    cases.append(("ssh_key_unknown_format_user_fingerprint", item("ssh_key", {
        "private_key": "not a key", "public_key": "-----BEGIN PUBLIC KEY-----", "fingerprint": "  MD5:aa:bb  "})))
    cases.append(("ssh_key_bad_base64_rejected", item("ssh_key", {"public_key": "ssh-rsa AAA*"})))
    cases.append(("ssh_key_missing_padding_rejected", item("ssh_key", {"public_key": "ssh-rsa QQ"})))
    cases.append(("api_key_minimal", item("api_key", {})))
    cases.append(("api_key_full", item("api_key", {"service": "Cloud", "key": "k", "secret": "s",
                                                   "expires": "20261231", "notes": "x"})))
    cases.append(("api_key_bad_expiry_rejected", item("api_key", {"expires": "2026-13-01"})))
    cases.append(("api_key_website", item("api_key", {"service": "Cloud", "website": "  https://console.example.com/keys  "})))
    cases.append(("api_key_bad_website_rejected", item("api_key", {"website": "javascript:alert(1)"})))
    cases.append(("app_login_minimal", item("app_login", {})))
    cases.append(("app_login_full", item("app_login", {"app": "Steam", "username": "u", "password": "p",
                                                        "android_package": "  com.example.app  ", "notes": "x"})))
    cases.append(("app_login_bad_package_rejected", item("app_login", {"android_package": "com.ex\u00e4mple.app"})))
    cases.append(("app_login_totp", item("app_login", {"app": "Steam", "username": "u", "password": "p",
                                                        "totp": {"secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1",
                                                                 "digits": 6, "period": 30}})))
    cases.append(("app_login_totp_null_dropped", item("app_login", {"app": "Steam", "totp": None})))
    cases.append(("app_login_bad_totp_rejected", item("app_login", {"totp": {"secret": 5}})))
    cases.append(("wifi_minimal", item("wifi", {})))
    cases.append(("wifi_full", item("wifi", {"ssid": "Home", "password": "secret", "security": " WPA3 ",
                                             "hidden": True})))
    cases.append(("wifi_blank_security_defaults", item("wifi", {"security": "  "})))
    cases.append(("wifi_unknown_security_rejected", item("wifi", {"security": "wpa4"})))
    cases.append(("wifi_hidden_not_bool_rejected", item("wifi", {"hidden": "yes"})))
    cases.append(("wifi_long_ssid_rejected", item("wifi", {"ssid": "x" * 33})))
    cases.append(("collection_id_not_a_uuid_rejected", item("note", {}, collection_ids=["c1"])))
    cases.append(("unknown_kind_rejected", item("spaceship", {})))
    cases.append(("float_timestamp_rejected", item("note", {}, updated_at=1.5)))
    cases.extend(_norm_cases_custom_fields(item))
    return cases


# Custom fields on every kind (contract 2026-11-18 F1): the kinds whose payload takes ``fields`` besides ``note``.
CUSTOM_FIELD_VECTOR_KINDS = ("bookmark", "license", "purchase", "warranty", "subscription", "identity", "card",
                             "bank_account", "ssh_key", "api_key", "wifi")


def _custom_field_base(kind: str) -> dict:
    """The smallest valid payload of *kind* (a bookmark needs its URL)."""
    return {"url": "https://www.example.net/help"} if kind == "bookmark" else {}


def _custom_field_rows() -> list[dict]:
    # Keys out of order on purpose: the normal form sorts them; one row omits ``hidden`` (false).
    return [{"value": "42", "name": "Account", "hidden": False}, {"name": "PIN", "value": "1234", "hidden": True},
            {"name": "Branch", "value": ""}]


def _norm_cases_custom_fields(item: Any) -> list[tuple[str, dict]]:
    """Normalisation of ``payload.fields`` on every kind but ``note`` (which has its own cases above)."""
    cases: list[tuple[str, dict]] = []
    for kind in CUSTOM_FIELD_VECTOR_KINDS:
        cases.append((f"{kind}_custom_fields", item(kind, {**_custom_field_base(kind), "fields": _custom_field_rows()})))
    # An empty list is left out of the normal form on every kind but a note: the record stays byte for byte
    # what it was before custom fields (and its wrapper stays schema 1).
    cases.append(("card_custom_fields_empty_list_omitted", item("card", {"fields": []})))
    cases.append(("bookmark_custom_fields_empty_list_omitted", item("bookmark", {**_custom_field_base("bookmark"),
                                                                                 "fields": []})))
    cases.append(("card_custom_fields_null_omitted", item("card", {"fields": None})))
    cases.append(("card_custom_fields_already_normal", item("card", {"fields": [
        {"hidden": True, "name": "PIN", "value": "1234"}]})))
    cases.append(("card_custom_fields_hidden_not_bool_is_false", item("card", {"fields": [
        {"name": "PIN", "value": "1234", "hidden": "yes"}]})))
    # Limits: 50 rows, a name of 1-100 characters, a value of at most 4096 characters.
    row = {"name": "n", "value": "v", "hidden": False}
    cases.append(("card_custom_fields_50_rows", item("card", {"fields": [dict(row) for _ in range(50)]})))
    cases.append(("card_custom_fields_51_rows_rejected", item("card", {"fields": [dict(row) for _ in range(51)]})))
    cases.append(("card_custom_fields_name_100", item("card", {"fields": [{**row, "name": "n" * 100}]})))
    cases.append(("card_custom_fields_name_101_rejected", item("card", {"fields": [{**row, "name": "n" * 101}]})))
    cases.append(("card_custom_fields_empty_name_rejected", item("card", {"fields": [{**row, "name": ""}]})))
    cases.append(("card_custom_fields_value_4096", item("card", {"fields": [{**row, "value": "v" * 4096}]})))
    cases.append(("card_custom_fields_value_4097_rejected", item("card", {"fields": [{**row, "value": "v" * 4097}]})))
    cases.append(("card_custom_fields_unknown_row_key_rejected", item("card", {"fields": [{**row, "type": "text"}]})))
    cases.append(("card_custom_fields_row_not_object_rejected", item("card", {"fields": ["PIN"]})))
    cases.append(("card_custom_fields_not_a_list_rejected", item("card", {"fields": {"name": "PIN"}})))
    cases.append(("card_custom_fields_value_not_text_rejected", item("card", {"fields": [{**row, "value": 1234}]})))
    cases.append(("identity_custom_fields_51_rows_rejected", item("identity", {"fields": [dict(row) for _ in range(51)]})))
    cases.append(("wifi_custom_fields_value_4097_rejected", item("wifi", {"fields": [{**row, "value": "v" * 4097}]})))
    # Passkeys and documents take no custom fields.
    cases.append(("passkey_custom_fields_rejected", item("passkey", {"fields": [dict(row)]})))
    return cases


def _norm_error_reason(exc: BaseException) -> str:
    # The desktop has no stable error codes: every rejection is the one contract reason.
    return "rejected"


def _norm_file(ns: str, cases: list[tuple[str, dict]]) -> bytes:
    rows = []
    names = set()
    for name, record in cases:
        assert name not in names, name
        names.add(name)
        # Round trip through JSON so int/float and key differences count, as on the wire.
        wire = json.loads(json.dumps(record))
        try:
            output = normal_form(ns, wire)
            error = None
            detail = None
        except (VaultError, ItemSchemaError, TotpError, OriginError) as exc:
            output = None
            error = _norm_error_reason(exc)
            detail = str(exc)
        normal = None if output is None else json.loads(json.dumps(output))
        rows.append({
            "name": name, "ns": ns, "input": wire, "output": normal, "error": error,
            "already_normal": normal is not None and canonical_json(wire) == canonical_json(normal),
        })
        if detail is not None:
            rows[-1]["detail"] = detail
    return dumps({"cases": rows})


def normalise_files() -> dict[str, bytes]:
    return {
        "normalise/entries.json": _norm_file("entry", _norm_cases_entries()),
        "normalise/items.json": _norm_file("item", _norm_cases_items()),
    }


def wrapper_schema_file() -> bytes:
    """The wrapper each record gets (contract 2026-11-18 F2): schema 2 only for a non-note item with custom fields."""
    rows = [{"name": "PIN", "value": "1234", "hidden": True}]
    cases: list[tuple[str, str, dict]] = []

    def item(kind: str, payload: dict, n: int) -> dict:
        return typed_item(f"77777777-aaaa-4000-8000-{n:012x}", kind, f"Wrapper {kind}", payload, -3600, -1800)

    for n, kind in enumerate(CUSTOM_FIELD_VECTOR_KINDS, start=1):
        cases.append((f"{kind}_custom_fields_schema_2", "item",
                      item(kind, {**_custom_field_base(kind), "fields": rows}, n)))
    card = {"cardholder": "Ann", "fields": rows}
    cases.append(("card_custom_fields_removed_schema_1", "item", item("card", {"cardholder": "Ann", "fields": []}, 20)))
    cases.append(("card_without_fields_key_schema_1", "item", item("card", {"cardholder": "Ann"}, 20)))
    cases.append(("card_custom_fields_added_schema_2", "item", item("card", card, 20)))
    cases.append(("note_custom_fields_schema_1", "item", item("note", {"body": "b", "fields": rows}, 21)))
    cases.append(("note_without_custom_fields_schema_1", "item", item("note", {"body": "b"}, 21)))
    cases.append(("entry_custom_fields_schema_1", "entry", _entry_base(custom_fields=[
        {"name": "PIN", "value": "1234", "hidden": True}])))
    out = []
    for name, ns, record in cases:
        wire = json.loads(json.dumps(record))
        wrapper = json.loads(json.dumps(_wrapper(ns, wire)))
        assert wrapper["schema"] == wrapper_schema(ns, wrapper["record"])
        assert wrapper["schema"] == (2 if name.endswith("_schema_2") else 1), name
        out.append({"name": name, "ns": ns, "record": wire, "wrapper": wrapper, "digest": wrapper_digest(wrapper)})
    return dumps({
        "cases": out,
        "note": "Each record and the wrapper every device writes for it: the record is normalised first, then "
        "schema is 2 when ns is item, the kind is not note and the normal-form payload has a non-empty fields "
        "list, else 1. An empty fields list is left out of a non-note normal form, so removing every custom "
        "field gives back the schema-1 wrapper byte for byte. Build your wrapper from record and compare its "
        "canonical JSON with wrapper and its sha256 (wrapper_digest) with digest.",
    })



# --- existing-group keyrings (P4) and the NFC / NFD password pair ---------------------------------


def build_existing_keyrings(identities: dict[str, DeviceIdentity]) -> dict[str, Any]:
    """First keyrings of a group the device already holds a key for, and B attaching to epoch 1.

    Same real functions and PRODUCTION KDF as ``build_keyrings``: A creates an epoch-1 and an
    epoch-3 keyring for two fixed group keys, then B attaches to the epoch-1 one.
    """
    rand = DetRand("keyring-existing")
    recorded: dict[tuple[str, str], bytes] = {}
    real = kr._argon2

    def recording(password: str, salt: bytes, profile: tuple[int, int, int]) -> bytearray:
        key = real(password, salt, profile)
        recorded[(password, salt.hex())] = bytes(key)  # own copy: the keyring wipes *key* after the wrap
        return key

    gk1 = GroupKey(EXISTING_GROUP_ID, 1, seed("existing-group|key|1"))
    gk3 = GroupKey(EXISTING_GROUP_ID, 3, seed("existing-group|key|3"))
    kr._argon2 = recording
    try:
        ring1 = kr.create_for_existing_group(
            gk1, PASSWORD_1, identities["A"], DEVICE_NAMES["A"], _rand=rand, _now=T0 + 300
        )
        ring3 = kr.create_for_existing_group(
            gk3, PASSWORD_2, identities["A"], DEVICE_NAMES["A"], _rand=rand, _now=T0 + 360
        )
        attach = kr.attach_with_password(
            ring1, PASSWORD_1, identities["B"], DEVICE_NAMES["B"], gk1, _rand=rand, _now=T0 + 420
        )
    finally:
        kr._argon2 = real
    passwords = {1: PASSWORD_1, 3: PASSWORD_2}
    rings = {1: ring1, 3: ring3}
    pw_keys = {
        e: recorded[(passwords[e], base64.b64decode(rings[e]["kdf"]["salt"]).hex())] for e in (1, 3)
    }
    return {"ring1": ring1, "ring3": ring3, "attach": attach, "gk": {1: gk1, 3: gk3},
            "pw_keys": pw_keys, "passwords": passwords}


def existing_expected(built: dict[str, Any]) -> dict[str, Any]:
    epochs = {}
    for epoch in (1, 3):
        gk: GroupKey = built["gk"][epoch]
        epochs[str(epoch)] = {
            "group_key_hex": gk.key.hex(),
            "record_key_hex": gk.record_key().hex(),
            "file_key_hex": gk.file_key().hex(),
            "keyring_mac_key_hex": kr._mac_key(gk.key, gk.group_id, gk.epoch).hex(),
            "password": built["passwords"][epoch],
            "password_wrap_key_hex": built["pw_keys"][epoch].hex(),
            "member_name_key_hex": kr._name_key(gk).hex(),
            "member_names": kr.member_names(built[f"ring{epoch}"], gk),
        }
    return {
        "group_id": EXISTING_GROUP_ID,
        "epochs": epochs,
        "attach": {
            "password": PASSWORD_1,
            "password_wrap_key_hex": built["pw_keys"][1].hex(),
            "member_names": kr.member_names(built["attach"], built["gk"][1]),
            "note": "keyring_attach.json is keyring_existing_epoch1.json with device B added by "
            "attach_with_password (trusted key = the epoch-1 group key above, B keeps its own identity).",
        },
        "note": "keyring_existing_epoch1.json and keyring_existing_epoch3.json are the first keyring "
        "of a group the creating device (A) already held a key for (create_for_existing_group): "
        "prev_mac is null at every epoch, the epoch is the one of the supplied key.",
    }


def unicode_password() -> dict[str, Any]:
    """Argon2id of the same password text in NFC and NFD form: the password is NOT normalised."""
    nfc = unicodedata.normalize("NFC", PASSWORD_UNICODE)
    nfd = unicodedata.normalize("NFD", PASSWORD_UNICODE)
    assert nfc != nfd
    salt = seed("unicode-password|salt")[:16]
    out_nfc = kr._argon2(nfc, salt, kr._PRODUCTION_KDF)
    out_nfd = kr._argon2(nfd, salt, kr._PRODUCTION_KDF)
    assert out_nfc != out_nfd
    return {
        "password_nfc": nfc,
        "password_nfd": nfd,
        "password_nfc_utf8_hex": nfc.encode("utf-8").hex(),
        "password_nfd_utf8_hex": nfd.encode("utf-8").hex(),
        "kdf": {"name": "argon2id", "memory_kib": 131072, "iterations": 4, "parallelism": 4},
        "salt_hex": salt.hex(),
        "argon2id_nfc_hex": out_nfc.hex(),
        "argon2id_nfd_hex": out_nfd.hex(),
        "note": "The two passwords look the same but differ in UTF-8 bytes; the sync password is used "
        "exactly as typed, so the two outputs differ and must stay different.",
    }


# --- canonical JSON known answers -----------------------------------------------------------------

#: JSON texts whose canonical bytes are published, in both dialects.
CANONICAL_VALUES = (
    '"\\u2028"', '"\\u2029"', '"\\u007f"', '"\\u0000"', '"\\u001f"',
    '"\\/"', '"\\\\/"',
    '"\\ud83d\\udd11"', '"\U0001f511"',
    '"caf\\u00e9"', '"cafe\\u0301"',
    '"a\\"b\\\\c\\n\\t\\b\\f\\r"',
    "1e15", "1e16", "0.1", "-0.0", "1e-07", "1.5", "100.0",
    "9007199254740992", "9223372036854775807", "-9223372036854775807",
    '{"b":[1e15,{"z":null,"a":true}],"a":"\\u2028\\ud83d\\udd11"}',
)

#: (text, reason, rejected_by).  Each decoder is asserted in tests/test_sync_vectors.py.
CANONICAL_REJECTED = (
    ('{"n":9223372036854775808}',
     "2**63 does not fit the signed 64-bit item integer range; the item engine (ItemState) rejects "
     "it, although a plain JSON parser and the canonical encoder accept it",
     ["engine_item_state"]),
    ('{"x":NaN}',
     "NaN is not JSON; the canonical encoder (allow_nan=False), the item engine and the strict parsers reject it",
     ["canonical_encoder", "engine_item_state", "strict_parser"]),
    ('{"x":Infinity}',
     "Infinity is not JSON; the canonical encoder (allow_nan=False), the item engine and the strict parsers reject it",
     ["canonical_encoder", "engine_item_state", "strict_parser"]),
    ('{"a":1,"a":2}',
     "a duplicate object key; the strict parsers reject it (a lenient parser keeps the last value)",
     ["strict_parser"]),
    ('{"s":"\\ud800"}',
     "a lone surrogate has no UTF-8 form; the canonical encoder and the item engine (ItemState) "
     "reject it; the strict parsers accept the escape text",
     ["canonical_encoder", "engine_item_state"]),
)


def canonical_json_file() -> bytes:
    utf8 = []
    ascii_ = []
    for text in CANONICAL_VALUES:
        value = json.loads(text)
        utf8.append({"value_json": text, "canonical_hex": canonical_json(value).hex()})
        encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        ascii_.append({"value_json": text, "canonical_hex": encoded.encode("ascii").hex()})
    rejected = []
    for text, reason, by in CANONICAL_REJECTED:
        _assert_rejected(text, by)
        rejected.append({"text": text, "reason": reason, "rejected_by": by})
    return dumps({
        "utf8": utf8,
        "ascii": ascii_,
        "rejected": rejected,
        "note": "utf8 = localvault.updates.canonical_json (views, keyrings): sorted keys, no whitespace, "
        "ensure_ascii=False, allow_nan=False. ascii = json.dumps(sort_keys=True, separators=(',', ':'), "
        "ensure_ascii=True) (pairing, transport, LAN). value_json is the JSON text to parse; "
        "canonical_hex the hex of the output bytes. Floats use Python repr (1e15 -> "
        "1000000000000000.0, 1e16 -> 1e+16).",
    })


def _assert_rejected(text: str, by: list[str]) -> None:
    """The generator refuses to publish a rejection claim the real decoders do not back."""
    def rejects(decoder: str) -> bool:
        try:
            if decoder == "strict_parser":
                kr.parse_keyring(text.encode("utf-8"))
            elif decoder == "canonical_encoder":
                canonical_json(json.loads(text))
            else:
                ItemState("x", {"A": 1}, False, None, json.loads(text))
        except (kr.KeyringError, ValueError, EngineError):
            return True
        return False

    for decoder in ("engine_item_state", "canonical_encoder", "strict_parser"):
        assert rejects(decoder) is (decoder in by), (text, decoder)


# --- licence state -------------------------------------------------------------------------------


def _signed_license(private: ed25519.Ed25519PrivateKey, **over: Any) -> dict[str, Any]:
    """A licence bundle signed by *private* (key id derived from its public key)."""
    key_id = hashlib.sha256(private.public_key().public_bytes_raw()).digest()[:8].hex()
    lic = {
        "format": 1,
        "license_id": "lic-vector-0001",
        "edition": "pro",
        "name": "Ada Lovelace",
        "email": "ada@example.com",
        "issued_at": "2026-09-21",
        "updates_until": "2027-09-21",
        **over,
    }
    return {
        "license": lic,
        "signature": {
            "alg": "Ed25519",
            "key_id": key_id,
            "signature": b64(private.sign(canonical_json(lic))),
        },
    }


def license_cases(private: ed25519.Ed25519PrivateKey, bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Licence states and what the desktop bridge does with each when only the TEST key is known."""
    cases: list[dict[str, Any]] = []

    def add(name: str, wrapper: dict[str, Any], expect: str, *, state_id: str | None = None,
            copy: bool = False) -> None:
        sid = state_id or licensing.sync_state_id(wrapper["record"]["license"]["license_id"])
        cases.append({"name": name, "state_id": sid, "copy": copy, "wrapper": wrapper, "expect": expect})

    def fork(value: Any) -> Any:
        return json.loads(json.dumps(value))

    wrapper = _license_wrapper(bundle)
    sid = licensing.sync_state_id(bundle["license"]["license_id"])
    add("valid", wrapper, "accepted")
    tampered = fork(bundle)
    tampered["license"]["name"] = "Someone Else"
    add("bad_signature", _license_wrapper(tampered), "bad-remote")
    add("id_mismatch", wrapper, "bad-remote", state_id=licensing.sync_state_id("lic-vector-9999"))
    other = ed25519.Ed25519PrivateKey.from_private_bytes(seed("licence-other-key"))
    add("unknown_key_id", _license_wrapper(_signed_license(other, license_id="lic-vector-0002")), "update-needed")
    malformed = fork(bundle)
    malformed["signature"]["key_id"] = "not-a-key-id"
    add("malformed_key_id", _license_wrapper(malformed), "bad-remote")
    bad_alg = fork(bundle)
    bad_alg["signature"]["alg"] = "Ed448"
    add("unknown_alg", _license_wrapper(bad_alg), "update-needed")
    add("format_2_signed", _license_wrapper(_signed_license(private, license_id="lic-vector-0003", format=2)),
        "update-needed")
    add("format_2_unsigned", _license_wrapper({**fork(bundle), "license": {**bundle["license"], "format": 2}}),
        "bad-remote")
    add("updated_at_1", {**fork(wrapper), "updated_at": 1}, "bad-remote")
    add("top_level_id", {**fork(wrapper), "id": sid}, "bad-remote")
    add("schema_2", {**fork(wrapper), "schema": 2}, "update-needed")
    entry = web_login(sid, "Not a licence", "https://lic.example.com", "u@example.com", "pw", -3600, -1800)
    add("entry_under_lic_prefix", wrapped("entry", entry), "bad-remote", state_id=sid)
    copy_id = conflict_copy_id(sid, hashlib.sha256(canonical_json(wrapper)).hexdigest())
    add("conflict_copy", {**fork(wrapper), "id": copy_id}, "dropped", state_id=copy_id, copy=True)
    return cases


def discovery_file(identities: dict[str, DeviceIdentity], gk: GroupKey) -> bytes:
    """Bonjour TXT tags (``sync/discovery.py``): host A at epoch 1, a few UTC days and a window."""
    host = identities["A"].device_id
    days = ["2026-10-29", "2026-10-30", "2026-12-31", "2027-01-01"]
    now = T0 + 3600  # 2026-09-21T14:33:20Z
    return dumps({
        "_comment": "TEST ONLY. tag = base32(HMAC-SHA256(discovery_key, device_id|day)[:10]) lowercase, no padding.",
        "group_id": gk.group_id, "epoch": gk.epoch, "group_key_b64": b64(gk.key), "host_device_id": host,
        "discovery_key_b64": b64(discovery.discovery_key(gk)),
        "tags": [{"day": d, "tag": discovery.tag(gk, host, d)} for d in days],
        "window": {"now": now, "accepted": sorted(discovery.accepted_tags(gk, host, now))},
        "txt": discovery.txt_record(gk, host, now),
        "service_type": discovery.SERVICE_TYPE,
        "instance_name_example": discovery.instance_name("3f9a"),
    })


def license_state_file() -> bytes:
    """A licence signed with the vectors' own TEST licence key and its sync state (ruling R1)."""
    private = ed25519.Ed25519PrivateKey.from_private_bytes(seed("licence-test-key"))
    raw_public = private.public_key().public_bytes_raw()
    key_id = hashlib.sha256(raw_public).digest()[:8].hex()
    bundle = _signed_license(private)
    public_b64 = b64(raw_public)
    verified = licensing.verify_bundle(bundle, keys={key_id: public_b64})
    wrapper = _license_wrapper(bundle)
    return dumps({
        "WARNING": "TEST ONLY. This signing key exists only for these vectors; the production licence "
        "keys never verify it, and it never verifies a production licence.",
        "key_id": key_id,
        "public_key_b64": public_b64,
        "license": {
            "license_id": verified.license_id, "edition": verified.edition, "name": verified.name,
            "email": verified.email, "issued_at": verified.issued_at.isoformat(),
            "updates_until": verified.updates_until.isoformat(),
        },
        "bundle": bundle,
        "state_id": licensing.sync_state_id(verified.license_id),
        "wrapper": wrapper,
        "wrapper_canonical_hex": canonical_json(wrapper).hex(),
        "cases": license_cases(private, bundle),
        "note": "Verify bundle with keys = {key_id: public_key_b64}; key_id is the first 8 bytes of "
        "sha256(raw public key) in hex; the signature covers canonical_json(bundle.license). state_id "
        "is 'lic:' + the first 32 hex digits of sha256(license_id). A licence travels as the wrapper "
        "{ns: license, schema: 1, updated_at: 0, record: bundle}. cases: each wrapper is a remote state "
        "under state_id (a conflict copy of the engine when copy is true), applied with only this TEST key "
        "known; expect is accepted (stored and republished), dropped (no write, no report), update-needed "
        "or bad-remote (that state is skipped and reported).",
    })


# --- wrapper schema cases ------------------------------------------------------------------------


def schema_cases_file() -> bytes:
    """Wrappers at several ``schema`` values and what a reader does with each."""
    entry = web_login(
        "99999999-aaaa-4000-8000-000000000009", "Schema sample", "https://schema.example.com",
        "schema.user@example.com", "schema-pass-sample", -3600, -1800,
    )
    note = typed_item("99999999-aaaa-4000-8000-00000000000a", "note", "Schema note",
                      {"body": "Sample text.", "fields": [], "template_id": None},
                      -3600, -1800)
    cases = []

    def add(name: str, base: dict, expect: str, *, schema: Any = ..., drop: bool = False,
            extra: dict | None = None) -> None:
        wrapper = json.loads(json.dumps(base))
        if drop:
            del wrapper["schema"]
        elif schema is not ...:
            wrapper["schema"] = schema
        wrapper.update(extra or {})
        cases.append({"name": name, "item_id": base["record"]["id"], "wrapper": wrapper, "expect": expect})

    entry_w = wrapped("entry", entry)
    item_w = wrapped("item", note)
    # Custom fields on every kind (contract 2026-11-18 F2): a card with custom fields is wrapped at schema 2.
    card = typed_item("99999999-aaaa-4000-8000-00000000000b", "card", "Schema card",
                      {"cardholder": "Ann", "fields": [{"name": "PIN", "value": "1234", "hidden": True}]},
                      -3600, -1800)
    card_w = wrapped("item", card)
    assert card_w["schema"] == 2, card_w["schema"]
    add("entry_schema_1", entry_w, "accepted")
    add("item_schema_1", item_w, "accepted")
    add("entry_schema_2", entry_w, "update-needed", schema=2)
    # An item state takes schema 1 and 2, whatever its record holds (the reader stores and republishes the
    # record at the schema the rule gives it); 3 and above are update-needed.
    add("item_schema_2", item_w, "accepted", schema=2)
    add("item_schema_2_card_custom_fields", card_w, "accepted")
    add("item_schema_1_card_custom_fields", card_w, "accepted", schema=1)
    add("item_schema_3", item_w, "update-needed", schema=3)
    add("item_schema_3_card_custom_fields", card_w, "update-needed", schema=3)
    add("item_schema_3_extra_wrapper_key", card_w, "update-needed", schema=3, extra={"signed_by": "future"})
    add("item_schema_2_extra_wrapper_key", card_w, "bad-remote", extra={"signed_by": "future"})
    add("entry_schema_99", entry_w, "update-needed", schema=99)
    add("entry_schema_2_extra_wrapper_key", entry_w, "update-needed", schema=2, extra={"signed_by": "future"})
    add("entry_schema_1_extra_wrapper_key", entry_w, "bad-remote", extra={"signed_by": "future"})
    add("entry_schema_true_extra_wrapper_key", entry_w, "bad-remote", schema=True, extra={"signed_by": "future"})
    add("entry_schema_missing", entry_w, "bad-remote", drop=True)
    add("entry_schema_0", entry_w, "bad-remote", schema=0)
    add("entry_schema_negative", entry_w, "bad-remote", schema=-1)
    add("entry_schema_string_1", entry_w, "bad-remote", schema="1")
    add("entry_schema_float_1", entry_w, "bad-remote", schema=1.0)
    add("entry_schema_true", entry_w, "bad-remote", schema=True)
    add("entry_schema_null", entry_w, "bad-remote", schema=None)
    # Only item states take schema 2: a personal collection state (here a catalog record) at 2 is update-needed.
    catalog = _catalog_record({"id": "99999999-aaaa-4000-8000-00000000000c", "name": "Schema collection",
                               "description": "", "created_at": T0 - 3600, "updated_at": T0 - 1800,
                               "revision": 1, "starter": False})
    collection_w = _collection_wrapper(_check_collection_record(CATALOG_ID_PREFIX + catalog["collection_id"],
                                                                catalog))
    collection_id = CATALOG_ID_PREFIX + catalog["collection_id"]
    assert collection_w["schema"] == 1
    cases.append({"name": "collection_schema_2", "item_id": collection_id,
                  "wrapper": {**json.loads(json.dumps(collection_w)), "schema": 2}, "expect": "update-needed"})
    return dumps({
        "cases": cases,
        "note": "Each wrapper is an item state's body. expect is what the desktop reader does: accepted "
        "(applied), update-needed (this item is kept as it is here, reported, everything else "
        "syncs) or bad-remote (this item is skipped and reported as damaged). schema must be a JSON "
        "integer; true, 1.0 and '1' are not. The schema is checked first (an integer above the newest "
        "the namespace takes is update-needed whatever else the wrapper holds), then the exact key set, "
        "then the rest. The newest schema is 2 for an item state (custom fields on every kind, "
        "2026-11-18) and 1 for every other namespace (entry, collection, licence, emergency plan).",
    })


# --- README --------------------------------------------------------------------------------------

README = """\
# Sync test vectors (desktop <-> iOS, Mac and Android contract)

Generated by `scripts/make_sync_vectors.py`; `tests/test_sync_vectors.py` regenerates them and
requires byte-for-byte equality, so they only change when a format changes on purpose. The iOS and Mac
core (`ios/LGKCore`) and the Android core (`android/lgk-core`) must decode, decrypt, verify and merge
exactly these files. "iOS test" below means a test of either core. EVERY KEY HERE IS TEST ONLY.

Fixed facts: group id `{group}`; `T0 = {t0}` (all times are `T0 + n`); devices A, B, C are the
Windows desk PC, a Windows laptop and an old tablet (see `identities.json`). Format rules live in
the docstrings of `src/localvault/sync/{{group,keyring,engine,pairing}}.py`. The password is used exactly as typed (UTF-8, no Unicode normalisation); key derivation is Argon2id version 1.3.

## Files

| File | What it is | How an iOS test uses it |
| --- | --- | --- |
| `identities.json` | Private and public keys of A, B, C (Ed25519 signing, X25519 exchange, raw base64). | Build `DeviceIdentity` values; the iOS test device can act as any of them. |
| `keyring_epoch1_ab.json` | Keyring after A created the group and B joined by password (2 members). | Optional: join as C with the password and check structure (output differs, joins are randomised). |
| `keyring_epoch1.json` | Epoch-1 keyring: A created it, B and C joined by password. Exact bytes of `keyring.lgkkeys` (canonical JSON, no trailing newline). | Parse, re-canonicalise, verify `mac`; open the password wrap with `correct horse battery staple 42` (Argon2id 128 MiB / 4 passes / 4 lanes, production parameters) and each device wrap with its identity. All three give `expected.json` epoch-1 group key. Decrypt every member's `name_ct` (key `member_name_key_hex`, AAD bound to group, epoch and device id) and compare with `member_names`. Keyring format 2: every member lists its Ed25519 view-signing key `signing_public` and `signing_proof`, its signature over `localgatekeys|sync|keyring-member|v2|` + group id + `|` + device id + `|` + `exchange_public` (base64 text) + `|` + `signing_public` (base64 text); verify each proof and compare the keys with `member_signing_keys`. |
| `keyring_v1_epoch1.json` | `keyring_epoch1.json` written in format 1 (members without `signing_public` / `signing_proof`, `mac` recomputed): what an older app wrote. Byte-identical to the epoch-1 keyring of the format-1 vectors. | Must still be read and accepted (same group key, names and wraps); `member_signing_keys` is empty; a join or attach writes it back as format 2 with null signing fields for the existing members. |
| `keyring_epoch2.json` | A rotated to `violet tram sundial 1987 pebble` and removed C. Members: A, B. | `accept_keyring` from trusted epoch 1 + A's or B's identity must return the epoch-2 key (checks `prev_mac` and `mac`). C must get `not-member`; epoch 2 trusted against epoch 1 keyring must give `rollback`. Names were re-encrypted under the epoch-2 name key (`member_names` of epoch 2). |
| `expected.json` | Group id, both passwords, group keys, record/file keys, keyring MAC keys, member-name keys, the decrypted member names and the raw Argon2id outputs (hex). | Compare every derived key. The Argon2id outputs let a failing KDF be told from a failing unwrap. |
| `devices/A.lgksync`, `B`, `C` | Sealed device views at epoch 1 (`LGKSYNC1` format), headers: A counter 7, B counter 4, C counter 3. | Decode with the epoch-1 group key and `expected_device_id` = the device id. |
| `expected_merge.json` | Final item set after merging A+B+C in ANY order. | Merge the decoded states in all 6 orders (first = local, then merge each other file into it and apply upserts, deletes and copies) and compare `engine_states`. Then check the stored form (below). |
| `field_merge.json` | Field merge of concurrent edits of one item: 29 cases with local, remote, the bases and the expected states and counts. | Run `merge` with the bases and the device id; see Field merge (2026-12-01) below. |
| `lan/qr_payload.txt` | The QR text (`lgk-pair:` + unpadded base64url of the canonical offer bundle), no trailing newline. | `parse_qr_payload` equivalent must give `lan/expected_lan.json` `offer_bundle`. |
| `lan/enroll_request.bin` | B's enrollment request to A, exact wire bytes (`LGKENROLL1\\n` + canonical JSON). Body version 2: it carries B's `name`, which is also `invitee_name` in the transcript. | Verify as A (inviter) at `now` from `expected_lan.json`; the decrypted transcript must equal `request.transcript`, and both devices must compute `request.verification_code` from it (first 4 bytes of SHA-256(`localgatekeys|sync|enroll-verify|v2|` + transcript), big-endian, mod 10^6, 6 digits). |
| `lan/enroll_reply.bin` | A's reply (`LGKENROLLOK1\\n` + canonical JSON), the epoch-1 group key sealed to B and signed by A. | `open_enrollment_reply` as B must return group id, epoch 1 and the epoch-1 key. |
| `lan/enroll_request_no_endpoint.bin`, `lan/enroll_reply_no_endpoint.bin` | The same enrollment where B announces no listening endpoint (`invitee_endpoint` null) and a non-ASCII name (escaped as `\\u2019` and `\\u00e9` by the ASCII canonical JSON). | As above; `expected_lan.json` `request_no_endpoint` / `reply_no_endpoint`. `framing.refusals_hex` has the refusal of every reason, including `declined` (Decline or no Accept within 60 s) and `update-needed` (a version-1 body). |
| `lan/expected_lan.json` | Decoded fields and intermediate values: ephemeral keys, nonces, transcript and its hash, both HKDF keys, the AADs, the decrypted request and reply body plaintexts, and the magics as text and hex. | Compare each value. |
| `lan/session.json` | Three LAN connections of A and B (A initiates; B initiates; hello counters 9 and 10), each with both signed hello texts, their signing inputs (hex), the X25519 shared secret, the sorted transcript (hex) and which hello sorts first, `salt`, HKDF `info`, the session `key`, `prefix_initiator`, `prefix_responder`, and the one sealed request and one sealed response (`counter` 1, `nonce`, `aad`, `plaintext`, `frame_hex`). | Verify both hellos against the pinned identities of `identities.json`, re-derive `key` independently (the transcript order is by bytes), then decrypt the frames. |
| `lan/hello_initiator.bin`, `lan/hello_responder.bin` | The two hello frames of the first connection as they go on the wire: the 4-byte length prefix plus the canonical hello JSON. | Strip the prefix, parse strictly, check the signature and that `exchange_public` is the pinned one. |
| `lan/frame_initiator.bin`, `lan/frame_responder.bin` | The sealed request and response of the first connection, WITH the 4-byte length prefix. | Decrypt with that session's `key`; the result is the `plaintext` of the frame entry. |
| `lan/messages.json` | Metadata of the 2-chunk view exchange: three connections (own hellos, session id and key each), the sealed frames as files, sizes and hashes, both views, and the plaintext of one error message per reason; `removal_v2`: the `removals`, `key-update` and `key-ok` messages (two more sealed connections, valid and invalid plaintexts; see "Removal v2"). | Seal the plaintexts yourself and compare with the `.bin` files; open the frames; reassemble both views from the chunks and decode them with the epoch-1 group key. |
| `lan/messages/*.bin` | The six sealed frames of that exchange (`01`..`03`) and the four of the removal v2 messages (`04`, `05`), WITH the 4-byte length prefix. | As above. |
| `lan/lan_ranges.json` | The LAN address ranges and the `test_lan_address_table` cases with the expected result. | Apply the same rule to every case. |
| `lan/v3/session.json` | Two protocol-version-3 connections of A and B (A initiates; B initiates): the inner version-3 hellos and session key as in `lan/session.json` (with the `v3` labels), plus `sealed_hello`: the sealing ephemeral key pair, the responder's static exchange key, `es`, HKDF salt, both `info` strings, both keys, nonce, AAD, inner lengths, padded-plaintext hashes and both first frames as text. | Seal both hellos yourself and compare the frames byte for byte; open them as the responder and as the initiator; check that A's and C's keys cannot open the initiator frame; re-derive the session key and decrypt the request and response. |
| `lan/v3/sealed_hello_initiator.bin`, `lan/v3/sealed_hello_responder.bin` | The two sealed first frames of the first version-3 connection, WITH the 4-byte length prefix. | Open with the matching role; the inner hello is the one in `session.json`. |
| `lan/v3/frame_initiator.bin`, `lan/v3/frame_responder.bin` | The sealed request and response of the first version-3 connection, WITH the 4-byte length prefix. | Decrypt with that session's `key`. |
| `lan/v3/qr_payload.txt` | The QR text of a version-2 offer (with `commit`), no trailing newline. | Parse it; the bundle is `lan/v3/enroll.json` `offer_bundle`. |
| `lan/v3/enroll_request.bin`, `lan/v3/enroll_reveal.bin`, `lan/v3/enroll_reply.bin` | The commit-then-reveal enrollment of B by A: the request (body and transcript version 3), the inviter's reveal frame and the reply, no length prefix. | Check the reveal against the commitment, compute the code from transcript and reveal, open the reply with the reveal (and refuse it without). |
| `lan/v3/names.json` | Device names over Wi-Fi sync (`name` message, docs/formats/LAN_SYNC_V3.md section 5): message texts with `ok` or `bad-message`, and the stored-name scenarios (an old pairing without a name, a rename, a name for another device id, an older peer). | Parse each text as the verdict says; replay each scenario on a responder and compare the stored name and the reply. |
| `lan/v3/enroll.json` | The values of that enrollment: reveal, commitment, transcript, request plaintext, reveal frame text, the code recipe and result, and the `update-needed` refusal sent for a version-2 body. | Compare each value. |
| `canonical_json.json` | Known answers for canonical JSON in both dialects (`utf8`, `ascii`) plus `rejected` inputs, each naming the decoder that refuses it (see "Canonical JSON known answers"). | Parse each `value_json`, canonicalise, compare the hex; expect a rejection from the named decoder for every `rejected` text. |
| `keyring_existing_epoch1.json`, `keyring_existing_epoch3.json` | First keyring of a group the creating device (A) already held a key for, at epoch 1 and at epoch 3 (group `{existing}`, two fixed group keys in `expected.json` `existing_group`). `prev_mac` is null at both epochs. | Verify structure and `mac`; open the password wrap with the password in `existing_group`; `accept_keyring` with the matching trusted key and A's identity returns that key. |
| `keyring_attach.json` | `keyring_existing_epoch1.json` after B attached with the same password (two members, trusted key = the epoch-1 key). | Same checks as above for both A and B; the password wrap, salt and A's entry are unchanged. |
| `license_state.json` | A licence signed with a TEST licence key (key id and public key included), its sync state id and its wrapper, plus `cases`: remote licence states (bad signature, id mismatch, unknown and malformed key id, unknown alg, format 2, `updated_at` 1, a conflict copy and more) with the expected outcome. | Verify the bundle with `keys = {{key_id: public_key_b64}}`, recompute `state_id`, compare the wrapper and its canonical bytes, then run your licence reader on every case with only that key known. |
| `schema_cases.json` | Wrappers at `schema` 1, 2, 99, missing, 0, negative, "1", 1.0, true and null, and with an extra wrapper field at schema 1, 2 and true, each with the expected outcome; item states at schema 1, 2 and 3 (a note and a card with custom fields) and a collection state at schema 2. | Run your wrapper reader on every `wrapper`: `accepted`, `update-needed` or `bad-remote`. |
| `wrapper_schema.json` | Records and the wrapper (and its digest) every device writes for each: schema 2 for a typed item of every kind but `note` with custom fields, schema 1 for the same item with none, a note and a login (see "Item wrapper"). | Build your wrapper from every `record` and compare its canonical JSON and digest. |
| `normalise/entries.json`, `normalise/items.json` | Input/output tables of the desktop's record normaliser, one per namespace (see "Normalisation tables"). | Run your normaliser on each `input` and compare with `output`, or expect a rejection. |
| `signatures/A.lgksig` | A's signature file for `devices/A.lgksync` (format: "View signature" block of `group.py`), signed with A's identity. | `verify_view_signature` with the decoded header of `devices/A.lgksync` returns A's `signing_public_b64`; re-signing gives the same bytes (Ed25519 is deterministic). |
| `hardening_cases.json` | Audit 2026-10-24 bounds: `constants`; `vv` cases (`remote`, `local`, `known` -> `implausible_vv` result or null); `counters` cases (`counter`, `last` or null -> `counter_verdict` result or null); `signatures` cases (signature file text for `devices/A.lgksync` -> `valid`, `sig-malformed`, `sig-stale` or `sig-mismatch`). | Run your own rule on every case and compare. |
| `witness/devices_v2/A.lgksync`, `B`, `C` | The views of `devices/` again in view format 2 (2026-10-29, "Format 2" block of `group.py`): same states, counters and `written_at`, plus `vault_generation` A 40, B 12, C 9 and `witness` A = (B: 12), B = (A: 40), C = empty. | Decode with the epoch-1 group key; the states equal those of `devices/`; compare `vault_generation` and `witness`. An app from before 2026-10-29 must NOT be given these (it rejects format 2 as `bad-header`). |
| `witness/sidecar/A.lgksync`, `witness/sidecar/A.lgksig` | A's witness file for `devices/A.lgksync` (format 2, zero records, counter 7, generation 40, witness B: 12, C: 9) and A's signature of it (same "View signature" format). | Decode it, verify the signature with A's key, and take A's generation and witness from it because its group, device, epoch and counter equal those of `devices/A.lgksync`. |
| `witness/lan_witness_A.bin` | A's LAN `witness` message (ASCII canonical JSON, no newline): `{{"type":"witness","group_id","epoch","view"}}`, `view` = base64 of a witness file with counter 0, generation 40 and witness B: 12. | `parse_message` equivalent accepts it; decode `view` with `expected_device_id` = A and at most 0 records. |
| `witness/cases.json` | `headers`: format-2 header files (valid and every rejection) with the expected decode result; `witness_file_matches`: witness files that do or do not belong to `devices/A.lgksync`; `checks`: inputs and outputs of the witness rule; `constants`. | Run your decoder, your match rule and your check on every case and compare. |
| `removal/notices.json`, `removal/writer.json`, `removal/watch.json` | Signed removal notices (`src/localvault/sync/removal.py`): `verify_notice` cases (valid and every rejection), the exact writer output for fixed removals, and the watch file (parse, derive, pin). See "Removal notices". | Run your notice verifier, writer and watch reader on every case and compare. |
| `removal/records.json` | Removal records v2 (`src/localvault/sync/removal_records.py`): writer output, `verify` cases (valid and one per code) `merge` and `note` cases. See "Removal v2". | Run your record writer, verifier and merge on every case and compare. |
| `removal/rotation_notes.json` | Rotation notes (`src/localvault/sync/rotation_note.py`): `make` output, `verify` cases (valid and every code), `signed_by` and `make_refusals`. See "Removal v2". | Run your note writer and verifier on every case and compare. |
| `keyring_drop.json` | Plain removal: `keyring_epoch1.json` with C dropped at the same epoch (`keyring.drop_members`), exact output bytes, and the refusals. See "Removal v2". | Drop C as A and compare the bytes; accept the output as B at trusted epoch 1. |

## Rollback witnesses (view format 2, 2026-10-29)

Every device publishes its vault generation and the highest generation it has seen from each peer.
Readers accept view format 1 and format 2 (exact key set per format). A writer uses format 2 only when
every reader supports it: in a folder, when every other keyring member is in its `witness_peers`;
over LAN, when that peer is. Until then it writes format 1 plus a witness file
(`witness/<device_id>.lgksync` and `.lgksig` in the sync folder) or, over LAN, sends a `witness`
message after the view exchange (an older responder answers `bad-message`, which is ignored). A
peer is added to `witness_peers` when it shows a format-2 view, a valid witness file or a LAN
`witness` message. The rule (`witness.check`): a peer generation below the remembered one is
`peer-vault-rollback` (the remembered value never goes down); a peer's witness of this device above
its own generation raises `rollback_suspected`, which is sticky and gives `vault-rollback` on every
run until acknowledged. A view without a generation is not checked.

The offer's `expires_at` is a plain JSON integer (`1790000120`, whole Unix seconds). It is embedded
in the MAC'd and signed enrollment transcript, so floats are rejected everywhere (a float would
re-serialise differently on the scanner). The byte-level rules for every `lan/*` file are the
"Format rules" block at the top of `src/localvault/sync/pairing.py`.

Pairing JSON (`lan/*`) uses `ensure_ascii=True` canonical JSON; sealed views and keyrings use
`localvault.updates.canonical_json` (`ensure_ascii=False`). Both are "sorted keys, compact".

## The device-file scenario (epoch 1)

* `{login}`: web login edited concurrently: A (vector `A:2`, `updated_at` T0+500, new password) and
  B (vector `A:1,B:1`, `updated_at` T0+400, renamed, different notes). C still has the base version
  (`A:1`). A wins (larger `updated_at`) and keeps the id; B's version becomes a conflict copy.
* `{note}`: typed note with custom fields (identical in all files).
* `{desktop}`: desktop entry with a full binding (created by B).
* `{deleted}`: login deleted by C (tombstone `A:1,C:1`, `deleted_at` T0+300) while A and B still
  hold it live: the tombstone wins.
* `{bookmark}`: typed bookmark edited by B (`A:1,B:1`) while C deleted it (`A:1,C:1`, T0+350):
  concurrent edit vs delete keeps the live item with the merged vector `A:1,B:1,C:1`.
* `{unicode}`: note only B has, with non-ASCII text, quotes, backslash and a tab/newline.
* `{tie}`: login edited by A and B with EQUAL `updated_at` (T0+600), so the winner is decided by the
  larger sha256 of the canonical item. Non-ASCII label/notes, and a custom-field row whose keys
  (`a`, U+00E9, U+FF5A, U+1F511) sort by code point rather than UTF-16, with the floats 0.1, 1e-07,
  1e+16, 100.0, -0.0 and the int 2**62 (Python `repr` formatting, see `keyring.py` "Canonical JSON").

## LAN session, frames and messages

**Length prefix.** Every frame `.bin` file here (`lan/hello_*.bin`, `lan/frame_*.bin`, `lan/messages/*.bin`)
and every `frame_hex` includes the 4-byte big-endian length prefix, exactly as the bytes travel on the
socket (a frame payload is at most 1 MiB). The enrollment `.bin` files (`lan/enroll_*.bin`) do NOT include
it: they are the payload only, and a transport adds the same prefix when it sends them.

**One request, one response per connection.** The initiator opens a TCP connection, sends its hello and
picks the 16-byte `session_id`. The responder checks the hello and replies with its own hello carrying
the SAME `session_id` (the initiator rejects a different one). Both derive the session key. The initiator
sends one sealed request, the responder answers with one sealed response and closes. Every chunk of a
view is its own request on its own connection with its own hello pair, `session_id` and key, so every
frame counter is 1. The desktop never sends two frames in one direction of a connection.
`lan/session.json` holds three such connections; `lan/messages.json` holds three more (the exchange below).

**Hello (protocol version 2).** A hello is canonical ASCII JSON (sorted keys, compact) with exactly the
fields `version` (2), `session_id` (16 bytes, base64), `group_id`, `device_id`, `signing_public` (32 bytes),
`exchange_public` (32 bytes), `ephemeral_public` (32 bytes: a fresh X25519 public key for this connection
only), `nonce` (32 bytes, base64), `counter` and `signature` (64 bytes, base64). Parse strictly: exactly
that field set, duplicate keys rejected, base64 canonical (what you re-encode must equal what you read),
exact lengths, `counter` a JSON integer from 0 to 2^63 - 1, and at most 1 MiB - 256 bytes. The signing
input is the ASCII text `localgatekeys|sync|session-hello|v2|` followed by the canonical JSON of the hello
without `signature`. A receiver checks that the group, device id, signing key, its fingerprint (lowercase
hex SHA-256 of the raw 32-byte Ed25519 public key) and `exchange_public` are exactly the pinned ones (the
pinned exchange key, not the one in the hello), that `ephemeral_public` is not all zero and not the
exchange key, then the Ed25519 signature. `version` must be the JSON integer 2: `true`, `2.0` and `"2"`
are refused, and so is a hello with a missing or an extra field.

**Other versions: no downgrade.** A first frame that is a signed hello with another integer `version`
(version 1 had no `ephemeral_public` and the label `...|session-hello|v1|`) is never used for a key. The
responder answers with the plain frame `{{"refused":"version","version":2}}` (`session.json`
`version_refusal`) and closes; a version-1 hello whose signature verifies under the pinned key only marks
that device as "needs an update" (`session.json` `legacy_hello` is B's). An initiator that reads such a
refusal instead of a hello stops and reports that one side needs an update (the announced version is
lower: the peer; higher: this device). It never retries with another version.

**Hello counter.** Each device raises its hello counter for every connection it starts or accepts. Both
sides enforce it: the responder rejects a hello whose counter is not above the last one it accepted from
that peer, and the initiator does the same with the responder's hello; this is the replay protection on
LAN. A device must persist its counter before the hello leaves it and never reuse a value, also across
restarts and a clock set backwards: the desktop refuses a hello whose counter is not above the last one
it accepted from that device, whichever side sent it.
`session.json` `counters-9-10` shows hellos with different counters.

**Session key.** `shared` (`shared_secret_hex`) = X25519 of one side's exchange private key and the other
side's exchange public key; `ephemeral_shared` (`ephemeral_shared_secret_hex`) = X25519 of one side's
ephemeral private key (`hello.*.ephemeral_private_hex`, published here for testing only) and the other
hello's `ephemeral_public`. An all-zero result of either is refused. Each ephemeral private key is used
for exactly one derivation and then erased. `transcript` = both hellos, each as the canonical re-serialisation of the parsed hello (what
`to_bytes` returns; not the bytes as received, though for a canonical sender they are equal), sorted
bytewise as byte strings and concatenated with no separator. The order is by bytes, never by role or by
counter: `session.json` `b-initiates` (A's hello sorts first although A is the responder) and `counters-9-10`
(the text `"counter":10` sorts before `"counter":9`, so the responder's hello comes first although
the initiator's counter is the smaller number) have `sorted_first` = `responder`. `salt` = SHA-256 of `localgatekeys|sync|session-salt|v2|`
followed by `transcript`. `key` = HKDF-SHA256, 32 bytes, that `salt`, `info` =
`localgatekeys|sync|session-key|v2|` followed by the 16 raw session id bytes, applied to `ikm` =
`ephemeral_shared` followed by `shared` (64 bytes, `ikm_hex`). The static part still binds the session
to the pinned exchange keys; the ephemeral part means a later leak of both exchange private keys does
not open recorded sessions.

**Frames.** The nonce is a 4-byte direction prefix plus the 8-byte big-endian counter. The prefix is the
first 4 bytes of SHA-256 of `key`, then `send|`, then the sender's role (`initiator` or `responder`).
The AAD is the canonical ASCII JSON of `version` (2), `session_id` (base64), `counter` and `nonce`
(base64). The frame payload is the canonical JSON of those four fields plus `ciphertext` (base64 of
AES-256-GCM output with the 16-byte tag at the end). A message plaintext is at most 1 MiB - 256 bytes.
Parse a frame payload as strictly as a hello: exactly the fields `ciphertext`, `counter`, `nonce`,
`session_id` and `version`, duplicate keys rejected, `version` the JSON integer 2 (not `true` or `2.0`).
A receiver rejects a counter that is not above the last one it accepted on that connection.

**Messages.** A message is canonical ASCII JSON of one of `view`, `ack`, `next` or `error` (field lists
in the docstring of `src/localvault/sync/lan_sync.py`). The `transfer` field is 32 lowercase hex
characters, chosen by the sender of the view. A view is sent in chunks of exactly `{chunk}` raw bytes
(the last chunk is what is left); `view` carries the standard base64 of chunk `seq`. The exchange in
`lan/messages.json` is three connections: (1) `view` seq 0 from A, answered with `ack` seq 0; (2) `view`
seq 1 from A (the last chunk), answered with seq 0 of B's own view; (3) `next` seq 1 for B's transfer,
answered with `view` seq 1 of B. Each sealed frame is a file under `lan/messages/` named
`NN_request|response_type_seq.bin`; `messages.json` lists, for each, the type, seq, transfer, counter,
nonce, AAD, plaintext and frame sizes and SHA-256 values, and the plaintext itself only when it is under
4096 bytes (the view chunks are not; decrypt the `.bin` and compare the hash). The `errors` list has the
plaintext of one `error` message per reason a responder can send: `bad-chunk`, `bad-message`, `bad-view`,
`device-mismatch`, `epoch-behind`, `group-mismatch`, `key-mismatch`, `local-data`, `not-joined`,
`peer-epoch-behind`, `rejoin-required`, `revoked`, `too-large`, `unknown-peer` (`lan_sync.ERROR_REASONS`). A
sealed error frame is in `lan/session.json` (`bad-chunk`, the answer to a `next` for an unknown transfer).

**The filler views.** Each view in `lan/messages.json` is a real `encode_view` output (epoch-1 group
key, the device's header from the table above, its own filler states). The states are {items} web
logins, one version-vector entry each: {fixed} items whose `notes` field is {pad} lowercase hex
characters taken from a fixed-label SHA-256 stream, and one last item whose `notes` length is the
smallest number of characters that makes the encoded view at least {chunk} + 1000 bytes (sizes move
in steps of 4 bytes, so the exact target 525288 is not reached). The result: A's view is {size_a}
bytes (chunk 0 is {chunk} bytes, chunk 1 is {chunk_1_a} bytes; last item notes {last_a} characters),
B's view is {size_b} bytes (chunk 1 is {chunk_1_b} bytes; last item notes {last_b} characters). The
sha256 and sizes of both are in `lan/messages.json` `views`.

**The LAN view header counter is informational.** It carries the stored own counter unchanged, is not monotonic on LAN and is never checked; only the folder transport enforces counters.

**Address ranges.** `lan/lan_ranges.json` lists `LAN_NETWORKS` (10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8, ::1/128, fe80::/10, fc00::/7) and the table cases. An
IPv4-mapped IPv6 address is never accepted, and the unspecified addresses `0.0.0.0` and `::` are not
LAN addresses either (no listed network contains them). An IPv6 address with a zone id (`fe80::1%eth0`,
`fe80::1%1`) is refused too: the zone names an interface of the writing device, so it never appears in
a pairing QR or an endpoint.

## LAN protocol version 3 (sealed hello, commit-then-reveal)

Byte-level rules: `docs/formats/LAN_SYNC_V3.md`. A version-3 initiator never sends its hello in clear
text. Its first frame is `{{"box","eph","signature":"","version":3}}`: `eph` is a fresh X25519 key
`X_i`, `es = X25519(x_i, S_R)` with the responder's pinned exchange key `S_R`, the keys are
`HKDF-SHA256(ikm=es, salt=X_i || S_R, info="localgatekeys|sync|sealed-hello|v3|" + role)` for the roles
`initiator` and `responder`, and `box` is AES-256-GCM (12 zero bytes nonce, AAD
`"localgatekeys|sync|sealed-hello|v3|" || X_i`) over 1024 bytes: a 2-byte big-endian length, the
canonical version-3 hello, zero bytes. The responder answers `{{"box","version":3}}` sealed the same way
with the responder key. The inner hellos and the session key are version 2 with `v3` in the three labels;
the encrypted frames keep metadata version 2. A released version-2 responder answers the sealed frame
with `{{"refused":"version","version":2}}` (`lan/session.json` `version_refusal`); a version-3
responder answers a clear-text hello of a peer it has pinned to version 3 with
`{{"refused":"version","version":3}}`.

A version-2 pairing offer carries `commit` = SHA-256(`localgatekeys|sync|enroll-commit|v3|` + reveal).
The request body and transcript of such an offer have version 3; once the request verified, the inviting
device sends `LGKENROLLRV1\\n` + `{{"reveal":base64}}` before the reply. The code is
SHA-256(`localgatekeys|sync|enroll-verify|v3|` + transcript + reveal), first 4 bytes big-endian mod 10^6.

## Item wrapper

Every item state is a wrapper `{{"ns", "schema", "updated_at", "record"}}` (a conflict copy in engine
form also has a top-level `"id"`). `schema` is the integer `1`; it must be a JSON integer (not a
boolean, string or float) and at least 1. A reader that sees a larger `schema` keeps its own copy of
that item, reports `update-needed`, and syncs the rest. A missing, non-integer or smaller-than-1
`schema`, or an unknown field at schema 1, is `bad-remote`: that one item is skipped and reported.
The check order is fixed: first the schema (a JSON integer above 1 is `update-needed`, whatever other
fields the wrapper holds, because a newer schema may add wrapper fields), then the exact key set, then
everything else. `schema_cases.json` `entry_schema_2_extra_wrapper_key` is `update-needed`, while the
same extra field at schema 1 or with `schema` `true` is `bad-remote`.

Custom fields on every kind (2026-11-18): an `item` state whose record is a typed item of a kind other
than `note` and whose normal-form `payload.fields` is a non-empty list is written with `schema` `2`;
every other state keeps `1`, byte for byte (an empty `fields` list is left out of a non-note normal
form, so removing the last custom field gives back the schema-1 wrapper). A reader takes an `item`
state at schema 1 or 2 whatever its record holds, and 3 or more is `update-needed`; `entry`,
`collection`, licence and emergency plan states take 1 only (2 is `update-needed`). Builds from
before this change answer `update-needed` for such an item alone. `wrapper_schema.json` lists records
and their wrappers; `schema_cases.json` has the reader side.

## Canonical JSON known answers

`canonical_json.json` lists the same JSON texts in both dialects. `utf8` is `localvault.updates.canonical_json`
(sealed views, keyrings, licence signatures): sorted keys, no whitespace, `ensure_ascii=False`, `allow_nan=False`.
`ascii` is the pairing, transport and LAN form: `ensure_ascii=True`. Notable points: U+2028, U+2029 and U+007F
stay raw in `utf8` and become `\\uXXXX` in `ascii`; control characters below U+0020 are always escaped; `\\/`
in the input is just `/`; an astral character such as U+1F511 is raw UTF-8 in `utf8` and a surrogate pair in
`ascii`; floats use the shortest round-trip form of Python (`1e15` is `1000000000000000.0`, `1e16` is `1e+16`,
`-0.0` and `1e-07` keep their sign and exponent); integers up to `2**63 - 1` are printed in full.
`rejected` lists inputs that must not be accepted, and `rejected_by` names where each is refused:
`engine_item_state` (an integer outside the signed 64-bit range cannot be part of an item), `canonical_encoder`
(NaN, Infinity and a lone surrogate cannot be encoded; the item engine refuses NaN and Infinity too) and `strict_parser` (NaN, Infinity and duplicate keys
are refused when reading a keyring or message).

## Existing-group keyrings, passwords and licences

A device that already holds a group key (for example from Wi-Fi enrollment) writes its first keyring with
the same body as a new group, but for the given group id, epoch and key; that is why an epoch-3 keyring can
have `prev_mac` null. Attaching a second device keeps the password wrap and everything else and adds one member
and one device wrap. The password is never Unicode-normalised: `expected.json` `unicode_password` shows the same
text in NFC and NFD form giving different Argon2id outputs. `license_state.json` is signed with a key that exists
only for these vectors; a production build does not know it, so check it with an explicit key set.

## Licence states

A Pro licence travels as an item state so that every device of a group becomes Pro.

* The id prefix `lic:` is reserved for licences. The state id is `lic:` followed by the first 32 lowercase
  hex digits of SHA-256 of the UTF-8 `license_id`. An entry or typed item under a `lic:` id, or a
  licence state under any other id, is `bad-remote`.
* The wrapper is `{{"ns": "license", "schema": 1, "updated_at": 0, "record": <signed bundle>}}`.
  `updated_at` must be the integer 0, and a licence state never has a top-level `id`; anything else is
  `bad-remote`. The wrapper rules of the section above apply first (`schema` 2 is `update-needed`).
* Verification, with the licence keys the build knows: a well-formed but unknown `key_id` (16 lowercase
  hex digits), an unknown `alg`, or a bundle correctly signed by a known key whose `format` is above 1 is
  `update-needed`. A bad signature, a state id that does not match the licence id, a malformed `key_id`
  or any other shape problem is `bad-remote`.
* Licences are only ever added. A tombstone never deletes one: a device that publishes the licence
  republishes it above the tombstone. The same state id with different bytes is `bad-remote`, and an
  engine conflict copy of a licence is dropped without a write or a report.
* A revoked licence is dropped without a write. Licences never count toward the free item limit. A
  device keeps at most 16 received licences.
* A received licence is stored apart from the items and republished by the receiver in its own views,
  so it reaches devices that never saw the sender. A desktop where the user removed the licence (removal
  pending) publishes no licence at all until one is installed again.

`license_state.json` `cases` lists remote licence states with the outcome when only the TEST key is
known: `accepted` (stored and republished), `dropped` (no write, no report), `update-needed` or
`bad-remote` (that state is skipped and reported). `copy` true means the state arrives as an engine
conflict copy.

## Conflict copy: engine form vs stored form

The engine's copy state carries the loser's wrapper plus a top-level `"id"` equal to the copy id
and an unchanged `label`. The vault bridge then stores it with the record id set to the copy id and
the label suffixed with `" (sync conflict)"` (typed items: `title`), without the top-level `id`.
`expected_merge.json` has both: `engine_states` (what `merge` returns) and `bridge_stored_states`
(what the vault holds and republishes). `conflict_copies` lists, per copy, the copy id, the original
id, the loser wrapper and the sha256 digest that `conflict_copy_id` hashes. The copy keeps the
loser's version vector in both forms. Every state also carries `canonical_sha256`, the SHA-256 of
`canonical_json(item)` (null for tombstones), so a canonical-JSON difference shows up as a digest
mismatch before any merge runs.

Suffix and truncation: the bridge appends `" (sync conflict)"` (16 characters) to an entry `label`
(limit 512) or typed-item `title` (limit 512). Text that already ends with the suffix is left
alone; otherwise the text is first cut to `limit - 16` characters and then suffixed, so the result
never exceeds the limit. Lengths count Unicode code points (Python `len`), not UTF-16 units or
grapheme clusters.

## Normalisation tables

`normalise/entries.json` (namespace `entry`: web logins and desktop entries) and `normalise/items.json`
(namespace `item`: typed items) are `{{"cases": [...]}}`; each case is `{{"name", "ns", "input", "output",
"error", "already_normal"}}`. `output` is what `vault_bridge.normal_form(ns, input)` returns today (the
record as synced: canonical, with the local-only fields removed); the generator computes it, nobody
types it. `input` is a record built around a valid base in which the case varies one field (a few cases drop a
field on purpose, such as a missing `policy` or a minimal typed-item payload). Both are plain JSON,
so `int` and `float` differ (`100.0` stays a float, `true` is not `1`).

* `already_normal` is true when the canonical JSON text of `input` equals that of `output`, a flag for
  the iOS writer: an input with `already_normal` true must come back unchanged; one with false must
  change to `output`.
* `error` is null, or the single code `"rejected"`: the desktop refused the input, `output` is null
  and `already_normal` is false. A rejected case also has `detail`, the desktop message text, for a
  human reading a failure; it is not part of the contract and tests must not assert it.
* Recorded as the desktop does it today, including results that look odd: a `policy` that is a list
  is replaced by the default policy; an unknown `policy.fill` (and `"auto"`) becomes `"never"`; unknown
  policy keys are dropped; entry `tags` keep their case and duplicates, typed-item `tags` are case-folded and
  de-duplicated (first spelling wins); a `password_history` row `replaced_at` becomes `changed_at`;
  `exe_sha256` is upper-cased; origins are lower-cased, lose a default port and a trailing dot, and
  non-ASCII hosts become IDNA (UTS 46, non-transitional: `faß.de` keeps its sharp s as `xn--fa-hia.de`).
  A `scope.urls` bare string becomes `{{"url", "match": "exact_origin"}}`, and duplicate rows are dropped.
* Custom fields (`payload.fields`, 2026-11-18): rows `{{"name", "value", "hidden"}}` on every typed kind
  but `document` and `passkey`; at most 50 rows, a name of 1-100 characters, a value of at most 4096
  characters, `hidden` a boolean (anything but `true` becomes `false`), any other row key rejected. A
  note keeps `"fields": []`; on every other kind an empty or null list is left out of the output. The
  cases are named `<kind>_custom_fields*` and `passkey_custom_fields_rejected`.

## Passkey vectors

`passkeys/*.json` pin the WebAuthn software authenticator (`src/localvault/passkeys.py`) for the iOS
credential-provider extension. Every key is derived from a fixed label (SHA-256 to a P-256 scalar),
every credential id from a fixed label; ECDSA signatures are randomised, so no signature is stored.

* `passkeys/assertion.json`: list of `{{rp_id, user_verified, private_key_b64u, client_data_hash_hex,
  authenticator_data_hex, public_key_x_hex, public_key_y_hex}}`. `private_key_b64u` is the unpadded
  base64url PKCS#8 DER P-256 key as stored in the item. The iOS test builds `authenticatorData`
  (SHA-256(rpId) + flags + `00000000`; flags UP|BE|BS, +UV when `user_verified`), compares it with
  `authenticator_data_hex`, signs `authenticatorData || clientDataHash` (DER ECDSA-SHA256) and
  verifies the signature with the public key `(x, y)`.
* `passkeys/registration.json`: list of `{{rp_id, credential_id_hex, private_key_b64u,
  authenticator_data_hex, cose_key_hex, attestation_object_hex}}` (UV set, AT set, AAGUID
  `b7d2a6f0-1c4e-4a5b-9e3d-5a1f7c2e8d41`). The iOS test rebuilds the COSE key from the private key,
  the authenticator data and the CBOR attestation object (`fmt` `none`, empty `attStmt`, `authData`)
  and compares each with the hex.
* `passkeys/records.json`: list of `{{name, input, valid, usable, normalised?}}`. `input` is a stored
  passkey payload; `valid` is whether `validate_passkey_fields` accepts it, `normalised` its result
  (only when valid: rp id casefolded, `discoverable` defaulting to true); `usable` is
  `passkeys.usable_record(input)` (ES256, a P-256 PKCS#8 key and a non-empty credential id).

## Removal notices (2026-10-31)

`removal/` is made by `scripts/gen_removal_vectors.py` and checked by `tests/test_removal_vectors.py`
(byte-for-byte regeneration plus every case through the Python code). The removed device is C,
trusted at epoch 1 (`keyring_epoch1.json`, signers A and B); A's removal writes
`keyring_epoch2.json` and the notice. D is a stranger (seed SHA-256 of
`localgatekeys|test|removal-vectors|stranger`). Every time is fixed (`issued_at` = T0 + 600); no
case depends on the clock. All byte fields are standard padded base64 (`*_b64`); `*_text` is the
same bytes as text, for reading only (null when not UTF-8).

* `notices.json`: `identities` (Ed25519 seed and public key of A, B, C, D), `keyrings` (name ->
  `b64`, `source`, `synthetic`: an edited copy whose MAC no longer verifies; `verify_notice` only
  parses the folder keyring and reads `group_id`, `epoch` and `members[].device_id`), `watches`
  (name -> watch object as in the watch file) and `cases`: `notice_b64`, `watch`, `folder_keyring`
  and `expected` = `{{accept, reason, notice}}`. `reason` is the Python `RemovalError` code: null,
  `bad-notice`, `not-for-this-device`, `stale`, `unknown-signer`, `bad-key`, `bad-signature` or
  `keyring`, checked in that order. A notice need not be canonical: the signature covers
  `notice_label` + canonical JSON of the parsed body (all fields but `sig`).
* `writer.json`: `cases` with the inputs of `make_notice`, the canonical body, the signed message
  (hex), the signature and the exact notice text (no trailing newline) and its path in the folder;
  `refusals`: inputs the writer refuses (`bad-notice`).
* `watch.json`: the watch file C writes (`example`), file names (`paths`), `parse` (bytes ->
  `load_watch` result, null = ignored), `derive` (`watch_from_state`: signers are the trusted
  keyring's members with a signing key, minus this device and the unconfirmed members) and
  `pinned` (`removal.pinned(fresh, old)`).

## Removal v2 (2026-11-26)

Remove a device without a new sync password: `docs/formats/REMOVAL_RECORDS_V2.md` and section 7 of
`docs/formats/LAN_SYNC_V3.md`. Made by this script (unlike the rest of `removal/`), no Argon2id.

* `removal/records.json`: `constants`; `writer` (A's `drop` of C at epoch 1 and `lost` of C at epoch 2,
  `issued_at` = T0 + 600: the body, the signed message as hex and the exact record text); `verify`
  (`record_b64`, `signers` = device id -> base64 of the raw 32-byte Ed25519 key, `expected` =
  `{{accept, code, record}}`, `code` one of `malformed`, `wrong-group`, `self-signed`, `unknown-signer`,
  `bad-signature`, checked in that order); `merge` (`known_b64`, `incoming_b64`, `signers` ->
  `kept_b64`, `new_b64`, `refused_b64`, `full_b64`, `conflicts`; `removed-signer`, mutual removal and the
  quotas show here); `note` (the same fields plus `note_removed` and `members` -> `voided_b64`: run
  `void_by_note` on the known records, then the merge with `note_removed`; the rotation note overrides a
  lost device's records; only a note bound to its epoch and signed by a trusted signer that no record
  removes counts, and voiding runs only when the key and note are taken, on the records known then). Known records were accepted earlier: they are only parsed and group-checked, never
  refused later (only a rotation note voids one). A record must be canonical JSON byte for byte.
* `removal/rotation_notes.json` (format 2, signed): `constants`; `make` (the epoch-2 group key,
  `removed_input`, `signer` -> `mac_key_hex`, `body_text`, `note_text`; `sig` is Ed25519 over `sign_label`
  + `body_text`, deterministic); `verify` (`note_b64` -> `{{accept, code, removed, signer}}`, `code` one of
  `malformed`, `wrong-group`, `wrong-epoch`, `bad-mac`, checked in that order; the signature is not checked
  there); `signed_by` (`note_case`, `key_of` -> `expected`); `make_refusals`.
* `keyring_drop.json`: input `keyring_epoch1.json`, the epoch-1 group key, identity A, remove C ->
  `output_text` (exact bytes, `prev_mac` unchanged, `mac` recomputed); `refusals` with their reasons.
* `lan/messages.json` `removal_v2`: `connections` 4 (`removals` answered by `removals`) and 5
  (`key-update` answered by `key-ok`; it carries the rotation note `valid` of `rotation_notes.json`) with
  frames `lan/messages/04_*.bin` and `05_*.bin`; `valid` and `invalid` plaintexts (`bad-message`).

## Field merge (2026-12-01)

`field_merge.json` checks the field-level merge of two concurrent edits (contract
`docs/superpowers/specs/2026-12-01-field-merge.md`, F4 and F5). Top level: `description`,
`device_id` (the merging device, A) and `cases`. Each case has:

- `name`, `note`: what it shows.
- `local`, `remote`: one engine state each (`id`, `vv`, `deleted`, `deleted_at`, `item` = the wrapper
  `{{ns, schema, updated_at, record}}`, plus `attachment` for a document). Same id on both sides.
- `base`: the merging device's bases for that id, a list of `{{vv, item}}` (`[]` = field merge on but no
  base stored); `null` only in `bases-none`, which means no base store at all (bases switched off:
  today's rule must come out).
- `accept` (optional, default `true`): what the "would this merged record be accepted" check answers;
  `false` must fall back to a conflict copy (F4 fallback 5).
- `expected`: `upserts`, `deletes` and `copies` (full engine states; a copy id is
  `conflict_copy_id(id, vv)`), `conflicts` (copies made) and `merged` (pairs combined without a copy).

How to run one: `merge({{local.id: local}}, [remote], bases={{id: [(b.vv, b.item) ...]}} or none,
device_id=device_id, accept=...)`, then compare every state by id, `vv`, `deleted`, `deleted_at` and
the canonical JSON of `item`, then the two counts. A merged upsert takes the join of both vectors when
its item is byte-equal to the rank winner, else the join bumped once for `device_id` (F5). Because the
result must not depend on the side that merges, also run each case with `local` and `remote` swapped
and check the merged record (when there is no copy and no bump) is the same.

The first 18 cases are the worked cases of the contract (F8), copied verbatim; the other 11 add a
document (title vs file), a passkey, a shared Wi-Fi item, a desktop binding, membership rows, two bases
at the meet, a history overflow with no clash, identical sides, equal vectors and duplicate custom
field names. A port that disagrees with any case has a bug in the port or in this file: report it,
do not change the contract.

## Regenerating

`python scripts/make_sync_vectors.py` (10 Argon2id evaluations at production cost). Randomness
comes from fixed-label SHA-256 streams injected through the `_rand` / `nonce_source` / `_eph_seed`
hooks; production code never passes them.

`from_ios/` is not produced by this script: the iOS core writes it (`LGK_WRITE_FROM_IOS=1 swift test`
in `ios/LGKCore`) and `tests/test_sync_from_ios.py` checks that the desktop accepts it.
`from_android/` is the same for the Android core (`LGK_WRITE_FROM_ANDROID=1 android/gradlew -p android
:lgk-core:test --tests "*FromAndroidTest*"`), checked by `tests/test_sync_from_android.py`.

`discovery.json` pins the Bonjour TXT tag a host announces (`src/localvault/sync/discovery.py`): the
discovery key for group key epoch 1, host A's tag on fixed UTC days, the today-and-yesterday window a
client accepts, the TXT record and an instance name. Phones and the Mac must compute the same tags.

`mac/` holds the Mac host-side vectors, made by other scripts: `host_offer.json` (the pairing offer
the Mac shows as inviter) and `keyring_write.json` (the keyring writers with their random reads in
Swift order) come from `scripts/gen_mac_sync_vectors.py`; `licence_text.json` (licence paste text
and install links) from `scripts/gen_licence_text_vectors.py` (checked by
`tests/test_licence_text_vectors.py`). `mac/from_mac/` is written by the Mac core
(`LGK_WRITE_FROM_MAC=1 swift test --filter GroupCreateTests` in `ios/LGKCore`) and checked by
`tests/test_sync_from_mac.py`.

`removal/` comes from `python scripts/gen_removal_vectors.py` (no Argon2id, no randomness).

`field_merge.json` comes from `python scripts/make_field_merge_vectors.py` (no randomness; checked
byte for byte by `tests/test_field_merge_vectors.py`).
"""


# --- passkeys ----------------------------------------------------------------------------------


def _pk_key(label: str) -> ec.EllipticCurvePrivateKey:
    scalar = int.from_bytes(hashlib.sha256(b"lgk-sync-vectors|passkey|" + label.encode("ascii")).digest(), "big")
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return ec.derive_private_key(scalar % (n - 1) + 1, ec.SECP256R1())


def _pk_private_b64u(key: ec.EllipticCurvePrivateKey) -> str:
    return passkeys.b64u_encode(key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def _pk_credential_id(label: str) -> bytes:
    digest = hashlib.sha256(b"lgk-sync-vectors|passkey-cred|" + label.encode("ascii")).digest()
    return digest[: passkeys.CREDENTIAL_ID_BYTES]


_PK_SCENARIOS = (
    ("alpha", "example.com", True),
    ("beta", "login.example.org", False),
    ("gamma", "accounts.example.co.uk", True),
)


def passkey_assertion_file() -> bytes:
    rows = []
    for label, rp_id, uv in _PK_SCENARIOS:
        key = _pk_key(label)
        numbers = key.public_key().public_numbers()
        rows.append({
            "rp_id": rp_id,
            "user_verified": uv,
            "private_key_b64u": _pk_private_b64u(key),
            "client_data_hash_hex": hashlib.sha256(b"lgk-sync-vectors|client-data|" + label.encode("ascii")).hexdigest(),
            "authenticator_data_hex": passkeys.authenticator_data(rp_id, user_verified=uv).hex(),
            "public_key_x_hex": numbers.x.to_bytes(32, "big").hex(),
            "public_key_y_hex": numbers.y.to_bytes(32, "big").hex(),
        })
    return dumps(rows)


def passkey_registration_file() -> bytes:
    rows = []
    for label, rp_id, _uv in _PK_SCENARIOS:
        key = _pk_key(label)
        credential_id = _pk_credential_id(label)
        cose = passkeys.cose_es256_public_key(key.public_key())
        auth_data = passkeys.authenticator_data(rp_id, user_verified=True, attested=(credential_id, cose))
        attestation = passkeys.cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
        rows.append({
            "rp_id": rp_id,
            "credential_id_hex": credential_id.hex(),
            "private_key_b64u": _pk_private_b64u(key),
            "authenticator_data_hex": auth_data.hex(),
            "cose_key_hex": cose.hex(),
            "attestation_object_hex": attestation.hex(),
        })
    return dumps(rows)


def passkey_records_file() -> bytes:
    good = {
        "relying_party_id": "example.com",
        "rp_name": "Example",
        "user_handle": passkeys.b64u_encode(b"user-handle-1"),
        "user_name": "ada",
        "user_display_name": "Ada Lovelace",
        "credential_id": passkeys.b64u_encode(_pk_credential_id("alpha")),
        "private_key": _pk_private_b64u(_pk_key("alpha")),
        "algorithm": "ES256",
        "created": "2026-09-21",
        "discoverable": True,
    }
    cases = [
        ("desktop-made", good),
        ("rs256-import", {**good, "algorithm": "RS256", "private_key": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"}),
        ("garbage-key", {**good, "private_key": "bm90LWEta2V5"}),
        ("uppercase-rp-id", {**good, "relying_party_id": "Example.COM"}),
        ("missing-discoverable", {k: v for k, v in good.items() if k != "discoverable"}),
        ("bad-b64url-credential-id", {**good, "credential_id": "not base64url!"}),
    ]
    rows = []
    for name, record in cases:
        row: dict[str, Any] = {"name": name, "input": record}
        try:
            row["normalised"] = validate_passkey_fields(record)
            row["valid"] = True
        except ItemSchemaError:
            row["valid"] = False
        row["usable"] = passkeys.usable_record(record)
        rows.append(row)
    assert [r["valid"] for r in rows] == [True, True, True, True, True, False], rows
    assert [r["usable"] for r in rows] == [True, False, False, True, True, False], rows
    return dumps(rows)


def passkey_files() -> dict[str, bytes]:
    return {
        "passkeys/assertion.json": passkey_assertion_file(),
        "passkeys/registration.json": passkey_registration_file(),
        "passkeys/records.json": passkey_records_file(),
    }


def readme(facts: dict[str, Any]) -> bytes:
    text = README.format(
        **facts, chunk=CHUNK_BYTES, items=FILLER_FIXED + 1, fixed=FILLER_FIXED, pad=FILLER_PAD,
        group=GROUP_ID, existing=EXISTING_GROUP_ID, t0=T0, login=LOGIN_EDITED, note=NOTE, desktop=DESKTOP,
        deleted=LOGIN_DELETED, bookmark=BOOKMARK, unicode=NOTE_UNICODE, tie=LOGIN_TIE,
    )
    return text.encode("utf-8")


# --- driver ------------------------------------------------------------------------------------


def hardening_cases(identities: dict[str, DeviceIdentity], view_a: bytes) -> tuple[bytes, bytes]:
    """``signatures/A.lgksig`` and ``hardening_cases.json`` (audit 2026-10-24 M-6/M-7)."""
    a, b = identities["A"], identities["B"]
    sig = sign_view(view_a, a.signing_key)
    header = json.loads(view_a[len(MAGIC):view_a.index(b"\n", len(MAGIC))])
    doc = json.loads(sig)
    body = {k: v for k, v in doc.items() if k != "sig"}

    def signed(fields: dict, key=a.signing_key) -> str:
        fields = {**fields, "signing_public": b64(key.public_key().public_bytes_raw())}
        return canonical_json({**fields, "sig": b64(key.sign(SIG_LABEL + canonical_json(fields)))}).decode("utf-8")

    sig_cases = [
        ("valid", sig.decode("utf-8")),
        ("signed by another device (valid; the reader checks the key)", signed(body, b.signing_key)),
        ("next counter", signed({**body, "counter": header["counter"] + 1})),
        ("other epoch", signed({**body, "epoch": header["epoch"] + 1})),
        ("other device", signed({**body, "device_id": DEVICE_IDS["B"]})),
        ("other file hash", signed({**body, "view_sha256": "0" * 64})),
        ("signature of other bytes", canonical_json({**doc, "sig": b64(a.signing_key.sign(b"other"))}).decode()),
        ("signing_public swapped", canonical_json({**doc, "signing_public": b64(b.signing_public_key)}).decode()),
        ("extra field", canonical_json({**doc, "x": 1}).decode()),
        ("missing sig", canonical_json(body).decode()),
        ("format 2", signed({**body, "format": 2})),
        ("format true", canonical_json({**doc, "format": True}).decode()),
        ("counter as string", canonical_json({**doc, "counter": str(header["counter"])}).decode()),
        ("uppercase hash", canonical_json({**doc, "view_sha256": body["view_sha256"].upper()}).decode()),
        ("short key", canonical_json({**doc, "signing_public": b64(b"\x01" * 31)}).decode()),
        ("unpadded sig", canonical_json({**doc, "sig": doc["sig"].rstrip("=")}).decode()),
        ("not canonical (space)", json.dumps(doc, sort_keys=True)),
        ("duplicate key", sig.decode("utf-8")[:-1] + ',"format":1}'),
        ("not JSON", "LGKSIG"),
        ("too large", canonical_json({**doc, "pad": "x" * 4096}).decode()),
    ]
    signatures = []
    for name, text in sig_cases:
        try:
            verify_view_signature(text.encode("utf-8"), view_a, header)
            expected = "valid"
        except SyncFormatError as exc:
            expected = exc.reason
        signatures.append({"name": name, "signature": text, "expected": expected})

    big, unknown, step = sync_engine.MAX_VV_COUNTER, sync_engine.MAX_UNKNOWN_VV_COUNTER, sync_engine.MAX_VV_STEP
    known = ["A", "B"]
    vv_inputs = [
        ({"A": 3, "B": 1}, {"A": 2}, known),
        ({"A": big}, None, known),
        ({"A": big + 1}, None, known),
        ({"A": 2**53 - 1, "B": 2**53 - 1}, None, known),
        ({"A": 2**53 - 1}, {"A": 2**53 - 1}, known),
        ({"A": big + 1}, {"A": big}, known),
        ({"A": big + step}, {"A": big}, known),
        ({"A": big + step + 1}, {"A": big}, known),
        ({"Z": unknown}, None, known),
        ({"Z": unknown + 1}, None, known),
        ({"Z": unknown + 1}, {"Z": 1}, known),
        ({"Z": big}, {"Z": 1}, known),
        ({"Z": big + 1}, {"Z": 1}, known),
        ({"A": 1}, {"A": 9}, []),
        ({f"d{i:03}": 1 for i in range(sync_engine.MAX_VV_KEYS)}, None, []),
        ({f"d{i:03}": 1 for i in range(sync_engine.MAX_VV_KEYS + 1)}, None, []),
    ]
    vv = [{"remote": r, "local": loc, "known": k, "expected": implausible_vv(r, loc, set(k))}
          for r, loc, k in vv_inputs]
    counter_inputs = [(1, None), (MAX_FILE_COUNTER, None), (MAX_FILE_COUNTER + 1, None), (2**53 - 1, None),
                      (5, 5), (4, 5), (5 + MAX_COUNTER_JUMP, 5), (6 + MAX_COUNTER_JUMP, 5),
                      (MAX_FILE_COUNTER + 10, MAX_FILE_COUNTER), (2**53 - 1, 7)]
    counters = [{"counter": c, "last": last, "expected": counter_verdict(c, last)} for c, last in counter_inputs]
    cases = {
        "constants": {
            "MAX_VV_COUNTER": big, "MAX_UNKNOWN_VV_COUNTER": unknown, "MAX_VV_STEP": step,
            "MAX_VV_KEYS": sync_engine.MAX_VV_KEYS, "MAX_FILE_COUNTER": MAX_FILE_COUNTER,
            "MAX_COUNTER_JUMP": MAX_COUNTER_JUMP, "SIG_LABEL": SIG_LABEL.decode("ascii"),
        },
        "vv": vv,
        "counters": counters,
        "signatures": signatures,
    }
    return sig, dumps(cases)


CAP_V2_WRITTEN_AT = T0 + 2000


def capability_v2_file(identities: dict[str, DeviceIdentity], gk1: GroupKey, gk2: GroupKey) -> bytes:
    """``attachments/capability_v2.json``: second-kind capability files (``.lgkcap2`` / ``.lgkcol2`` /
    ``.lgkicon2``) and the copy attacks each must refuse, as (file, check, valid) cases; plus the reader rules."""
    from localvault.sync import attachment_flow as af

    a, b = DEVICE_IDS["A"], DEVICE_IDS["B"]
    other_group = GroupKey(EXISTING_GROUP_ID, 1, seed("capability-v2|other-group"))
    files: dict[str, dict[str, str]] = {}

    def add(name: str, gk: GroupKey, device_id: str, counter: int, signer: str = "A", *,
            states: tuple[ItemState, ...] = (), generation: int | None = None) -> None:
        raw = encode_view(gk, device_id, counter, states, CAP_V2_WRITTEN_AT,
                          vault_generation=generation, nonce_source=DetRand(f"capability-v2|{name}"))
        files[name] = {"file_b64": b64(raw), "sig_b64": b64(sign_view(raw, identities[signer].signing_key))}

    for feature, counter in sorted(af.CAP_V2_COUNTERS.items()):
        add(f"A.{feature}.v2", gk1, a, counter)
    for feature, counter in sorted(af.CAP_COUNTERS.items()):
        add(f"A.{feature}.v1", gk1, a, counter)
    add("B.documents.v2", gk1, b, af.CAP_V2_COUNTERS["documents"], "B")
    add("A.heartbeat", gk1, a, 0)
    add("A.view.zero-records", gk1, a, VIEW_HEADERS["A"][0])
    add("A.documents.v2.format2", gk1, a, af.CAP_V2_COUNTERS["documents"], generation=40)
    add("A.documents.v2.other-group", other_group, a, af.CAP_V2_COUNTERS["documents"])
    add("A.documents.v2.epoch2", gk2, a, af.CAP_V2_COUNTERS["documents"])
    add("A.documents.v2.signed-by-B", gk1, a, af.CAP_V2_COUNTERS["documents"], "B")
    add("A.documents.v2.one-record", gk1, a, af.CAP_V2_COUNTERS["documents"],
        states=(ItemState(NOTE, {a: 1}, True, T0, None),))

    cases: list[dict[str, Any]] = []

    def case(name: str, file: str, kind: str, feature: str, valid: bool, device: str = "A", signer: str = "A") -> None:
        cases.append({"name": name, "file": file, "kind": kind, "feature": feature, "device": device,
                      "signer": signer, "valid": valid})

    v2_features = sorted(af.CAP_V2_COUNTERS)
    for f in v2_features:
        case(f"{f} second-kind file", f"A.{f}.v2", "v2", f, True)
        for g in v2_features:
            if g != f:
                case(f"{f} second-kind file copied under the {g} second-kind name", f"A.{f}.v2", "v2", g, False)
        case(f"{f} second-kind file copied under the {f} first-kind name", f"A.{f}.v2", "v1", f, False)
        case(f"{f} first-kind file copied under the {f} second-kind name", f"A.{f}.v1", "v2", f, False)
        case(f"heartbeat copied under the {f} second-kind name", "A.heartbeat", "v2", f, False)
    for f in sorted(af.CAP_COUNTERS):
        case(f"{f} first-kind file (unchanged)", f"A.{f}.v1", "v1", f, True)
    case("documents second-kind file copied under the heir name", "A.documents.v2", "v1", "heir", False)
    case("heir file copied under the documents second-kind name", "A.heir.v1", "v2", "documents", False)
    case("zero-record view copied under the documents second-kind name", "A.view.zero-records", "v2", "documents",
         False)
    case("format-2 view at the documents second-kind counter", "A.documents.v2.format2", "v2", "documents", False)
    case("another group's file", "A.documents.v2.other-group", "v2", "documents", False)
    case("another epoch's file", "A.documents.v2.epoch2", "v2", "documents", False)
    case("signed by another device's key", "A.documents.v2.signed-by-B", "v2", "documents", False)
    case("a file with a record", "A.documents.v2.one-record", "v2", "documents", False)
    case("A's file copied under B's name (B's key)", "A.documents.v2", "v2", "documents", False, "B", "B")
    case("A's file copied under B's name (A's key)", "A.documents.v2", "v2", "documents", False, "B", "A")
    case("B's own file", "B.documents.v2", "v2", "documents", True, "B", "B")
    case("B's file copied under A's name", "B.documents.v2", "v2", "documents", False, "A", "A")

    # A member counts as capable for a feature with a valid second-kind file, or with a valid first-kind one while
    # the feature is not pinned for the group on this device.
    window = [{"v2": v2, "v1": v1, "pinned": pinned, "capable": v2 or (v1 and not pinned)}
              for v2 in (False, True) for v1 in (False, True) for pinned in (False, True)]
    # The pin is set once there is at least one other current member and every one has a valid second-kind file.
    pin = [{"others": others, "pin": bool(others) and all(o == "v2" for o in others)}
           for others in ([], ["v2"], ["v2", "v2"], ["v2", "v1"], ["v1"], ["v2", "none"])]
    doc = {
        "about": "Second-kind capability files: zero-record signed format-1 views with a reserved counter. "
                 "Each case: the file's bytes checked as `kind` (v1: first-kind file, v2: second-kind) for "
                 "`feature`, device `device`, trusted key of `signer`, under `group` (epoch 1).",
        "group_id": gk1.group_id,
        "epoch": gk1.epoch,
        "group_key_hex": gk1.key.hex(),
        "devices": {n: {"device_id": DEVICE_IDS[n], "signer_b64": b64(identities[n].signing_public_key)}
                    for n in ("A", "B")},
        "reserved_counter_min": af.RESERVED_COUNTER_MIN,
        "features": {f: {"v1_suffix": af.CAP_FEATURES[f][0], "v1_sig_suffix": af.CAP_FEATURES[f][1],
                         "v1_counter": af.CAP_COUNTERS[f],
                         "v2_suffix": af.CAP_V2_FEATURES[f][0] if f in af.CAP_V2_FEATURES else None,
                         "v2_sig_suffix": af.CAP_V2_FEATURES[f][1] if f in af.CAP_V2_FEATURES else None,
                         "v2_counter": af.CAP_V2_COUNTERS.get(f)}
                     for f in sorted(af.CAP_FEATURES)},
        "files": files,
        "cases": cases,
        "window": window,
        "pin": pin,
    }
    return dumps(doc)


def generate(out: Path) -> None:
    """Write every vector file under *out* (created if missing)."""
    out = Path(out)
    identities = {name: make_identity(name) for name in DEVICES}
    built = build_keyrings(identities)
    existing = build_existing_keyrings(identities)
    gk1: GroupKey = built["gk"][1]
    states = device_states()
    devices = encode_devices(gk1, states)

    records, carried = removal_records_file(identities)
    notes, note = rotation_notes_file(identities, built["gk"][2])
    lan_session, lan_facts = lan_session_files(identities, gk1, {"gk2": built["gk"][2], "ring2": built["ring2"],
                                                                 "record": carried["lost"], "note": note})
    files: dict[str, bytes] = {
        "README.md": readme(lan_facts),
        "identities.json": identities_json(identities),
        "keyring_epoch1_ab.json": canonical_json(built["ring_ab"]),
        "keyring_epoch1.json": canonical_json(built["ring1"]),
        "keyring_epoch2.json": canonical_json(built["ring2"]),
        "keyring_existing_epoch1.json": canonical_json(existing["ring1"]),
        "keyring_existing_epoch3.json": canonical_json(existing["ring3"]),
        "keyring_v1_epoch1.json": canonical_json(format1_keyring(built["ring1"], gk1)),
        "keyring_attach.json": canonical_json(existing["attach"]),
        "keyring_drop.json": keyring_drop_file(identities, built),
        "removal/records.json": records,
        "removal/rotation_notes.json": notes,
        "expected.json": expected_json(built, existing_expected(existing), unicode_password()),
        "canonical_json.json": canonical_json_file(),
        "license_state.json": license_state_file(),
        "discovery.json": discovery_file(identities, gk1),
        "schema_cases.json": schema_cases_file(),
        "wrapper_schema.json": wrapper_schema_file(),
        "expected_merge.json": expected_merge_json(states),
        "attachments/capability_v2.json": capability_v2_file(identities, gk1, built["gk"][2]),
    }
    for name, raw in devices.items():
        files[f"devices/{name}.lgksync"] = raw
    files["signatures/A.lgksig"], files["hardening_cases.json"] = hardening_cases(identities, devices["A"])
    files.update(witness_files(identities, gk1, devices["A"], states))
    files.update(lan_files(identities, gk1))
    files.update(lan_session)
    files.update(lan_v3_session_files(identities))
    files.update(lan_v3_enroll_files(identities, gk1))
    files.update(lan_v3_names_files(identities))
    files.update(normalise_files())
    files.update(passkey_files())

    assert tuple(sorted(files)) == GENERATED_FILES, sorted(files)
    for rel, data in files.items():
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else DEFAULT_OUT
    generate(out)
    print(f"wrote {len(GENERATED_FILES)} files to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
