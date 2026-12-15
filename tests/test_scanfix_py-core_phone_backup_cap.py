"""Phone backup writer stays within the reader's 256 MiB cap (scan finding H1)."""

from __future__ import annotations

import hashlib

import pytest

from localvault import phone_backup
from localvault.phone_backup import PhoneBackupError, read_phone_backup, write_phone_backup
from localvault.sync.attachment_sync import AttachmentRef, blob_id, seal_blob
from localvault.sync.engine import ItemState
from localvault.updates import canonical_json

FAST = {"name": "argon2id", "time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}
PW = "pw"
KEY = bytes(range(32))
ATT = "00000000-0000-4000-8000-0000000000a1"


def _b64_len(n: int) -> int:
    return 4 * ((n + 2) // 3)


def _doc_and_files():
    data = b"hello passport" * 50
    blob = seal_blob(KEY, ATT, data)
    ref = AttachmentRef(ATT, blob_id(blob), len(blob), "passport.pdf", "application/pdf", len(data),
                        hashlib.sha256(data).hexdigest(), KEY)
    state = ItemState("d1", {"phone": 1}, False, None, {
        "ns": "item", "schema": 1, "updated_at": 5, "attachment": ref.to_dict(),
        "record": {"id": "d1", "kind": "document", "title": "Passport",
                   "payload": {"attachment_id": ref.attachment_id}}})
    return [state], {ref.blob: blob}


def _write(states, files):
    return write_phone_backup(states, password=PW, device_id="phone", platform="android", app_version="1.0",
                              created_at=1, pro_hint=False, kdf=FAST, files=files)


def test_budget_is_128_mib_and_read_cap_unchanged():
    assert phone_backup.MAX_BACKUP_FILES_BYTES == 128 * 1024 * 1024
    assert phone_backup.MAX_FILE_BYTES == 256 * 1024 * 1024


def test_maximal_budget_backup_stays_under_read_cap():
    """Upper bound of a container holding a full file budget, worked out without allocating it."""
    budget = phone_backup.MAX_BACKUP_FILES_BYTES
    entry = len(canonical_json({"blob": "0" * 64, "data": ""})) + 1  # + separating comma
    # Each file's base64 is at most 4/3 of its bytes plus one padded group; split over MAX_FILES entries.
    files_json = _b64_len(budget) + phone_backup.MAX_FILES * (entry + 4) + len(',"files":[]')
    header = {"created_at": 2**53 - 1, "format": "LGKMBAK1", "kdf": dict(phone_backup.KDF),
              "nonce": "A" * 16, "platform": "android", "salt": "A" * 24, "version": 2}
    envelope = len(canonical_json({"ciphertext": "", "header": header}))
    container = envelope + _b64_len(files_json + 16)
    # Leave room for the vault states themselves (at least 16 MiB of container).
    assert container + 16 * 1024 * 1024 < phone_backup.MAX_FILE_BYTES
    # The old 160 MiB budget did not fit: this is the bug being fixed.
    assert envelope + _b64_len(_b64_len(160 * 1024 * 1024) + 16) > phone_backup.MAX_FILE_BYTES


def test_writer_refuses_container_over_read_cap(monkeypatch):
    states, files = _doc_and_files()
    data = _write(states, files)
    assert read_phone_backup(data, PW).files == files
    monkeypatch.setattr(phone_backup, "MAX_FILE_BYTES", len(data))
    assert _write(states, files)  # exactly at the cap is fine
    monkeypatch.setattr(phone_backup, "MAX_FILE_BYTES", len(data) - 1)
    with pytest.raises(PhoneBackupError) as info:
        _write(states, files)
    assert info.value.reason == "too-large"


def test_writer_refuses_before_key_derivation(monkeypatch):
    states, files = _doc_and_files()
    monkeypatch.setattr(phone_backup, "MAX_FILE_BYTES", 100)

    def _no_kdf(*_a, **_k):
        raise AssertionError("key derivation ran for an oversized backup")

    monkeypatch.setattr(phone_backup, "_derive", _no_kdf)
    with pytest.raises(PhoneBackupError) as info:
        _write(states, files)
    assert info.value.reason == "too-large"
