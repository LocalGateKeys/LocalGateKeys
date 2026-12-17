"""The Mac format-4 ``vault.json`` vectors (``tests/vectors/backup/mac_v4``).

Test only. ``scripts/make_mac_v4_vault_vectors.py`` builds the bytes the Mac ``DesktopVaultFile.seal``
writes with factors (format 4) and without (format 3); the Swift tests seal the same inputs and compare
byte for byte. Here Windows opens both files with its own code, so a Mac full backup made with a key file
and a YubiKey restores on Windows only with them, or with the recovery phrase.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from localvault import vault as vault_module
from localvault.vault import FactorMismatch, FactorRequired, FactorSecrets, unlock_vault, unlock_with_recovery_phrase

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "vectors"
DIR = VECTORS / "backup" / "mac_v4"
SCRIPT = ROOT / "scripts" / "make_mac_v4_vault_vectors.py"
EXPECTED = json.loads((DIR / "expected.json").read_text(encoding="utf-8"))
KEYFILE_BYTES = (VECTORS / EXPECTED["factor_secrets"]["keyfile"]["file"]).read_bytes()
OTHER_KEYFILE = (VECTORS / "composite_key" / "keyfiles" / "xml_v1.key").read_bytes()


@pytest.fixture(autouse=True)
def _fresh_throttle():
    vault_module._reset_unlock_throttle_state_for_tests()
    yield
    vault_module._reset_unlock_throttle_state_for_tests()


def _yubikey(padded: bytes) -> bytes:
    """The vector YubiKey: HMAC-SHA1 over the challenge without its padding (variable-input mode)."""
    yubikey = EXPECTED["factor_secrets"]["yubikey"]
    assert padded.hex() == yubikey["padded_challenge_hex"]
    return hmac.new(yubikey["hmac_secret"].encode("ascii"), padded.rstrip(padded[-1:]), hashlib.sha1).digest()


def _generator():
    spec = importlib.util.spec_from_file_location("make_mac_v4_vault_vectors", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _copy(tmp_path: Path, name: str) -> Path:
    target = tmp_path / name / "vault.json"
    target.parent.mkdir(parents=True)
    shutil.copyfile(DIR / name, target)
    return target


def _records(payload: dict) -> list[dict]:
    return payload["entries"] + payload["items"]


def test_generator_reproduces_the_committed_vectors() -> None:
    built = _generator().build()
    assert sorted(built) == sorted(path.name for path in DIR.iterdir())
    for name, data in built.items():
        assert (DIR / name).read_bytes() == data, name


def test_v4_header_lists_the_factors_and_v3_has_none() -> None:
    v4 = json.loads((DIR / "vault_v4.json").read_bytes())
    v3 = json.loads((DIR / "vault_v3.json").read_bytes())
    assert (v4["version"], v4["format"]) == (4, "localgatekeys-vault-v4")
    assert (v3["version"], v3["format"]) == (3, "localgatekeys-vault-v3")
    assert v4["wrappers"]["password"]["factors"] == EXPECTED["factors"]
    assert "factors" not in v3["wrappers"]["password"]
    # Same random stream: same vault identity, salt and nonces; only the password wrapper and the format differ.
    assert v4["vault_id"] == v3["vault_id"] and v4["kdf"] == v3["kdf"]
    assert v4["wrappers"]["recovery"] == v3["wrappers"]["recovery"]


def test_v4_opens_on_windows_only_with_both_factors(tmp_path: Path) -> None:
    path = _copy(tmp_path, "vault_v4.json")
    password = EXPECTED["password"]
    with pytest.raises(FactorRequired):
        unlock_vault(path, password, upgrade_envelope=False)
    with pytest.raises(FactorRequired):
        unlock_vault(path, password, factors=FactorSecrets(keyfile=KEYFILE_BYTES), upgrade_envelope=False)
    with pytest.raises(FactorMismatch):
        unlock_vault(path, password, factors=FactorSecrets(keyfile=OTHER_KEYFILE, yubikey_response=_yubikey),
                     upgrade_envelope=False)
    with pytest.raises(vault_module.InvalidMasterPassword):
        unlock_vault(path, "not the synthetic master password",
                     factors=FactorSecrets(keyfile=KEYFILE_BYTES, yubikey_response=_yubikey), upgrade_envelope=False)
    vault_module._reset_unlock_throttle_state_for_tests()
    session = unlock_vault(path, password, factors=FactorSecrets(keyfile=KEYFILE_BYTES, yubikey_response=_yubikey),
                           upgrade_envelope=False)
    try:
        payload = session._require_payload()
        assert _records(payload) == _records(EXPECTED["payload"])
        assert payload["trash"] == []
    finally:
        session.lock()


def test_v4_opens_with_the_recovery_phrase_without_factors(tmp_path: Path) -> None:
    session = unlock_with_recovery_phrase(_copy(tmp_path, "vault_v4.json"), EXPECTED["recovery"]["phrase"])
    try:
        assert _records(session._require_payload()) == _records(EXPECTED["payload"])
    finally:
        session.lock()


def test_v3_twin_opens_with_the_password_alone(tmp_path: Path) -> None:
    session = unlock_vault(_copy(tmp_path, "vault_v3.json"), EXPECTED["password"], upgrade_envelope=False)
    try:
        assert _records(session._require_payload()) == _records(EXPECTED["payload"])
    finally:
        session.lock()
