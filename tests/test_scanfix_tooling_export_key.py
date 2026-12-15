"""scripts/export_license_key_for_worker.py writes the licence private key only into a pipe."""
from __future__ import annotations

import base64
import importlib.util
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "export_license_key_for_worker.py"


def _load():
    spec = importlib.util.spec_from_file_location("export_license_key_for_worker", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _key_file(tmp_path: Path) -> tuple[Path, str]:
    """A throwaway test key (never a real one), encrypted like issue_license.py keygen writes it."""
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(b"test-password"))
    path = tmp_path / "test-key.pem"
    path.write_bytes(pem)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return path, _load().key_id_for(raw)


def test_pipe_and_file_are_told_apart(tmp_path):
    mod = _load()
    read_fd, write_fd = os.pipe()
    try:
        assert mod.stdout_is_pipe(write_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)
    with open(tmp_path / "out.txt", "wb") as handle:
        assert not mod.stdout_is_pipe(handle.fileno())
    assert not mod.stdout_is_pipe(-1)


def test_redirect_into_a_file_is_refused(tmp_path, monkeypatch):
    mod = _load()
    key, key_id = _key_file(tmp_path)
    monkeypatch.setenv("LGK_TEST_KEY_PASSWORD", "test-password")
    out = tmp_path / "key.txt"
    with open(out, "w", encoding="ascii") as handle:
        monkeypatch.setattr(sys, "stdout", handle)
        code = mod.main([str(key), "--password-env", "LGK_TEST_KEY_PASSWORD", "--expect", key_id])
    assert code == 2
    assert out.read_text(encoding="ascii") == ""


def test_pipe_gets_the_key(tmp_path, monkeypatch):
    mod = _load()
    key, key_id = _key_file(tmp_path)
    monkeypatch.setenv("LGK_TEST_KEY_PASSWORD", "test-password")
    read_fd, write_fd = os.pipe()
    with os.fdopen(write_fd, "w", encoding="ascii") as handle, os.fdopen(read_fd, "rb") as reader:
        monkeypatch.setattr(sys, "stdout", handle)
        code = mod.main([str(key), "--password-env", "LGK_TEST_KEY_PASSWORD", "--expect", key_id])
        monkeypatch.undo()
        handle.close()
        data = reader.read()
    assert code == 0
    der = base64.b64decode(data)
    loaded = serialization.load_der_private_key(der, password=None)
    assert isinstance(loaded, ed25519.Ed25519PrivateKey)
