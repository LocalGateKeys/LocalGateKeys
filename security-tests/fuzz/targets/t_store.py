"""At-rest formats: phone backup (.lgkm), transfer package (.lgt), vault file, desktop backups (single and full).

Argon2id is replaced by SHA-256 (every parameter check around it still runs): the KDF is not under test and
would cap the run at a few executions per second.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from engine import Target
from localvault import secret_text


def _fast_raw(secret, salt, *, time_cost, memory_cost, parallelism, hash_len):
    return bytearray(hashlib.sha256(b"fz|" + bytes(secret) + b"|" + bytes(salt)).digest()[:hash_len])


def _fast_hsr(secret=None, salt=b"", time_cost=1, memory_cost=8, parallelism=1, hash_len=32, type=None, version=19):
    return hashlib.sha256(b"fz|" + bytes(secret) + b"|" + bytes(salt)).digest()[:hash_len]


secret_text.argon2id_raw = _fast_raw
from localvault import backup, phone_backup, transfer, vault  # noqa: E402
from localvault import vault_crypto  # noqa: E402

vault_crypto.secret_text.argon2id_raw = _fast_raw
backup.argon2id_raw = _fast_raw
backup.hash_secret_raw = _fast_hsr
phone_backup.hash_secret_raw = _fast_hsr
transfer.hash_secret_raw = _fast_hsr

from localvault.sync.attachment_sync import AttachmentRef, blob_id, seal_blob  # noqa: E402
from localvault.sync.engine import ItemState  # noqa: E402
from localvault.sync.vault_bridge_unwrap import check_remote_state  # noqa: E402
from localvault.updates import canonical_json  # noqa: E402

WORK = Path(os.environ["LOCALGATEKEYS_DATA_DIR"]).parent / f"store-{os.getpid()}"
WORK.mkdir(parents=True, exist_ok=True)
MASTER = "fuzz master password 12345"
PW = "fuzz backup password 12345"
TEST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
NOW = int(time.time())


# ------------------------------------------------------------- phone backup
def _states() -> tuple[list[ItemState], dict[str, bytes]]:
    key = b"k" * 32
    aid = str(uuid.UUID(int=7))
    data = b"hello document"
    blob = seal_blob(key, aid, data)
    ref = AttachmentRef(aid, blob_id(blob), len(blob), "report.pdf", "application/pdf", len(data),
                        hashlib.sha256(data).hexdigest(), key)
    web = {"ns": "entry", "record": {"kind": "web", "id": "entry:e1", "origin": "https://example.com", "username": "a",
                                     "password": "p", "title": "Ex"}}
    doc = {"ns": "item", "record": {"kind": "document", "id": "item:d1", "title": "Doc"}, "attachment": ref.to_dict()}
    states = [ItemState("entry:e1", {"dev-a": 3, "dev-b": 1}, False, None, web),
              ItemState("item:d1", {"dev-a": 1}, False, None, doc),
              ItemState("item:gone", {"dev-a": 2}, True, 1700000000, None)]
    return states, {ref.blob: blob}


STATES, FILES = _states()
PB_SALT, PB_NONCE = b"S" * 16, b"N" * 12
PB_KDF = dict(phone_backup.KDF, memory_cost_kib=vault.MIN_KDF_MEMORY_KIB, time_cost=1, parallelism=1)


def _phone_seeds() -> list[bytes]:
    common = dict(password=PW, device_id="phone-1", platform="android", app_version="1.2.3", created_at=NOW,
                  pro_hint=False, kdf=PB_KDF, _salt=PB_SALT, _nonce=PB_NONCE)
    return [phone_backup.write_phone_backup(STATES, **common),
            phone_backup.write_phone_backup(STATES, files=FILES, **common)]


_PHONE_SEED_STATES: list = []


def phone_raw(data: bytes):
    phone_backup.inspect_phone_backup(data)
    b = phone_backup.read_phone_backup(data, PW)
    return b


def _phone_raw_oracle(data: bytes, b) -> str | None:
    if not _PHONE_SEED_STATES:
        for s in _phone_seeds():
            _PHONE_SEED_STATES.append(phone_backup.read_phone_backup(s, PW))
    for ref in _PHONE_SEED_STATES:
        if (b.states, dict(b.files), b.device_id, b.app_version, b.pro_hint) == (
                ref.states, dict(ref.files), ref.device_id, ref.app_version, ref.pro_hint):
            return None
    return "phone backup accepted with content that differs from every signed seed"


def _payload_seeds() -> list[bytes]:
    out = []
    for files in (None, FILES):
        payload = {"app_version": "1.2.3", "device_id": "phone-1", "pro_hint": True,
                   "states": [{"deleted": s.deleted, "deleted_at": s.deleted_at, "id": s.item_id, "item": s.item,
                               "vv": dict(s.vv)} for s in sorted(STATES, key=lambda s: s.item_id)],
                   "version": 2 if files else 1}
        if files:
            payload["files"] = [{"blob": b, "data": base64.b64encode(files[b]).decode()} for b in sorted(files)]
        out.append(canonical_json(payload))
    return out


def phone_payload(data: bytes):
    """Post-decrypt: someone who chose the password (e.g. a file handed over with its password)."""
    try:
        version = json.loads(data).get("version", 1)
    except Exception:
        version = 1
    version = version if version in (1, 2) else 1
    header = {"created_at": NOW, "format": phone_backup.FORMAT, "kdf": PB_KDF,
              "nonce": base64.b64encode(PB_NONCE).decode(), "platform": "ios",
              "salt": base64.b64encode(PB_SALT).decode(), "version": version}
    key = _fast_hsr(PW.encode(), PB_SALT)
    ct = AESGCM(key).encrypt(PB_NONCE, data, canonical_json(header))
    blob = canonical_json({"ciphertext": base64.b64encode(ct).decode(), "header": header})
    b = phone_backup.read_phone_backup(blob, PW)
    for st in b.states:
        check_remote_state(st)
    return b


# ------------------------------------------------------------- vault file, backups, transfer
def _session(name: str):
    d = WORK / name
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    s = vault.create_vault(d / "vault.json", MASTER, kdf_overrides=TEST_KDF)
    s.upsert_web(origin="https://fuzz.example.test", username="alice", password="fuzz-test-password")
    s.items.create_note("Note", "body text")
    return d, s


_VAULT: dict = {}


def _vault_seeds() -> list[bytes]:
    d, s = _session("vault-seed")
    s.lock()
    return [(d / "vault.json").read_bytes()]


def vault_file(data: bytes):
    d = WORK / "vault-run"
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
    p = d / "vault.json"
    p.write_bytes(data)
    s = vault.unlock_vault(p, MASTER)
    n = len(list(s.list_entries())) if hasattr(s, "list_entries") else 0
    s.lock()
    return n


def _transfer_session():
    if "t" not in _VAULT:
        d, s = _session("transfer-dest")
        _VAULT["t"] = s
    return _VAULT["t"]


def _transfer_seeds() -> list[bytes]:
    d, s = _session("transfer-src")
    note = s.items.create_note("Shared note", "secret body")
    pkg = d / "seed.lgt"
    transfer.export_transfer(s, pkg, PW, ids=[note])
    s.lock()
    env = json.loads(pkg.read_bytes())
    payload = transfer._decrypt_payload(env, PW)
    _VAULT["manifest"] = env["manifest"]
    return [transfer._canonical(payload)]


def transfer_payload(data: bytes):
    """Post-decrypt transfer payload: the sender chose the password and hands both over."""
    try:
        payload = json.loads(data)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    try:
        env = transfer._build_envelope(_VAULT["manifest"], payload, PW, kdf_overrides=None)
    except (UnicodeEncodeError, TypeError, ValueError):
        return None  # the harness could not serialise the mutated payload
    p = WORK / "fz.lgt"
    p.write_bytes(transfer._canonical(env))
    transfer.inspect_transfer(p)
    return transfer.preview_transfer(p, _transfer_session(), PW)


def _transfer_raw_seeds() -> list[bytes]:
    d, s = _session("transfer-raw")
    note = s.items.create_note("Shared note", "secret body")
    pkg = d / "seed.lgt"
    transfer.export_transfer(s, pkg, PW, ids=[note])
    s.lock()
    return [pkg.read_bytes()]


def transfer_raw(data: bytes):
    p = WORK / "fzraw.lgt"
    p.write_bytes(data)
    transfer.inspect_transfer(p)
    return transfer.preview_transfer(p, _transfer_session(), PW)


def _backup_seeds() -> list[bytes]:
    d, s = _session("backup-src")
    s.lock()
    out = d / "seed.lgk"
    backup.export_encrypted_backup(out, vault_file=d / "vault.json", settings_file=None, profile_name="Fuzz",
                                   backup_password=PW)
    return [out.read_bytes()]


def backup_single(data: bytes):
    p = WORK / "fz.lgk"
    p.write_bytes(data)
    return backup.verify_encrypted_backup(p, backup_password=PW, vault_password=MASTER)


def _full_seeds() -> list[bytes]:
    from localvault.config import atomic_write_json
    d, s = _session("full-src")
    s.lock()
    atomic_write_json(d / "settings.json", {})
    out = WORK / "seed-full.lgk"
    backup.export_full_backup(out, profile_dir=d, profile_name="Fuzz", backup_password=PW)
    return [out.read_bytes()]


def backup_full(data: bytes):
    p = WORK / "fz-full.lgk"
    p.write_bytes(data)
    dest = WORK / "full-dest"
    dest.mkdir(exist_ok=True)
    return backup.preflight_full_backup(p, backup_password=PW, profile_dir=dest, vault_password=MASTER,
                                        validate_vault_password=True)


TARGETS = {
    "phone_raw": Target("phone_raw", phone_raw, _phone_seeds, (phone_backup.PhoneBackupError,), kind="json",
                        oracle=_phone_raw_oracle),
    "phone_payload": Target("phone_payload", phone_payload, _payload_seeds, (phone_backup.PhoneBackupError,),
                            kind="json"),
    "vault_file": Target("vault_file", vault_file, _vault_seeds, (vault.VaultError,), kind="json"),
    "transfer_payload": Target("transfer_payload", transfer_payload, _transfer_seeds,
                               (transfer.TransferError,), kind="json"),
    "transfer_raw": Target("transfer_raw", transfer_raw, _transfer_raw_seeds, (transfer.TransferError,), kind="json"),
    "backup_single": Target("backup_single", backup_single, _backup_seeds, (backup.BackupError,), kind="json"),
    "backup_full": Target("backup_full", backup_full, _full_seeds, (backup.BackupError,), kind="bytes"),
}
