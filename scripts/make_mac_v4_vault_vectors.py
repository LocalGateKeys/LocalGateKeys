"""Generate the Mac format-4 ``vault.json`` vectors in ``tests/vectors/backup/mac_v4``.

Test only: every password, key and secret here is published in the repository.

The Mac writes the ``vault.json`` inside a full backup with ``DesktopVaultFile.seal``. Given factors it
writes format 4 (docs/formats/COMPOSITE_KEY_V1.md section 5); with none it writes format 3. This script
builds the exact bytes that writer gives for a fixed random stream, using the Windows vault code for every
key, AAD and canonical encoding, so that:

* the Swift tests (``MacV4VaultVectorTests``) seal the same inputs with the same random stream and compare
  the result byte for byte, and open these files with and without the factors;
* ``tests/test_mac_v4_vault_vectors.py`` regenerates the files, and opens them with the Windows
  ``unlock_vault`` (password and factors) and ``unlock_with_recovery_phrase``.

The random stream is consumed in the Swift ``sealCore`` order: salt (16), data key (32), vault id (16,
written as lower hex), password-wrapper nonce (12), recovery-wrapper nonce (12), catalog nonce (12).

    python scripts/make_mac_v4_vault_vectors.py [OUT_DIR]      # default: tests/vectors/backup/mac_v4
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from localvault import composite_key, keyfile  # noqa: E402
from localvault import vault_crypto as crypto  # noqa: E402
from localvault.composite_key import FactorSpec  # noqa: E402
from localvault.vault_recovery import _recovery_key, phrase_from_entropy  # noqa: E402

DEFAULT_OUT = ROOT / "tests" / "vectors" / "backup" / "mac_v4"
VECTORS = ROOT / "tests" / "vectors"
COMPOSITE = VECTORS / "composite_key"

PASSWORD = "synthetic mac v4 master password"
KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}
NOW = 1797000000
KEYFILE = "composite_key/keyfiles/xml_v2.keyx"
RECOVERY_KIND = "bip39-english-24"


def _fixed(label: str, size: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{label}|{counter}".encode("ascii")).digest()
        counter += 1
    return out[:size]


RANDOM = _fixed("lgk-mac-v4-vault-random", 100)
RECOVERY_ENTROPY = _fixed("lgk-mac-v4-vault-recovery-entropy", 32)
RECOVERY_SALT = _fixed("lgk-mac-v4-vault-recovery-salt", 16)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def canonical_ascii(value: Any) -> bytes:
    """The Swift ``CanonicalJSON`` ``.ascii`` dialect (``vault._canonical_json``)."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


def canonical_utf8(value: Any) -> bytes:
    """The Swift ``CanonicalJSON`` ``.utf8`` dialect: the header as the file holds it."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _records() -> list[dict[str, Any]]:
    """ASCII-only records from the shared full-backup vectors: a login, a note and a card."""
    records = json.loads((VECTORS / "backup" / "v2" / "expected.json").read_text(encoding="utf-8"))["records"]
    chosen = [records[0], records[2], records[3]]
    for record in chosen:
        canonical_ascii(record).decode("ascii")
        assert canonical_utf8(record) == canonical_ascii(record), "records must be ASCII"
    return chosen


SETTINGS: dict[str, Any] = {"trash": []}


def _payload(items: list[dict[str, Any]]) -> dict[str, Any]:
    """``sealCore``'s catalog: logins (kind web or desktop) in ``entries``, every other record in ``items``."""
    payload: dict[str, Any] = {
        "version": 2, "catalog": "localgatekeys-catalog", "created_at": NOW, "updated_at": NOW,
        "generation": 1,
        "entries": [item for item in items if item.get("kind") in ("web", "desktop")],
        "items": [item for item in items if item.get("kind") not in ("web", "desktop")],
        "collections": [], "templates": [], "events": [], "attachments": [], "reminders": [], "history": [],
        "relationships": [], "smart_views": [], "ocr_derivatives": [],
        "sync_protocol_state": {"next_counter": 1, "item_revisions": {}}, "sync_receipts": [],
    }
    reserved = {"version", "catalog", "generation", "entries", "items", "created_at", "updated_at"}
    payload.update({key: value for key, value in SETTINGS.items() if key not in reserved})
    return payload


def _factor_inputs() -> tuple[list[FactorSpec], list[bytes], dict[str, Any]]:
    cases = json.loads((COMPOSITE / "cases.json").read_text(encoding="utf-8"))
    yubikey = cases["yubikey"]
    keyfile_secret = keyfile.key_from_bytes((VECTORS / KEYFILE).read_bytes())
    padded = composite_key.pad_challenge(bytes.fromhex(yubikey["challenge_hex"]))
    response = hmac.new(yubikey["hmac_secret"].encode("ascii"), padded.rstrip(padded[-1:]), hashlib.sha1).digest()
    assert response.hex() == yubikey["response_hex"]
    yubikey_secret = composite_key.yubikey_secret(response)
    specs = [
        FactorSpec(kind="keyfile", check=composite_key.factor_check(keyfile_secret)),
        FactorSpec(kind="yubikey-hmac", check=composite_key.factor_check(yubikey_secret), slot=yubikey["slot"],
                   challenge=yubikey["challenge_hex"]),
    ]
    composite_key.verify(specs, [keyfile_secret, yubikey_secret])
    described = {
        "keyfile": {"file": KEYFILE, "secret_hex": keyfile_secret.hex(), "check": specs[0].check},
        "yubikey": {"slot": yubikey["slot"], "challenge_hex": yubikey["challenge_hex"],
                    "padded_challenge_hex": padded.hex(), "hmac_secret": yubikey["hmac_secret"],
                    "response_hex": response.hex(), "secret_hex": yubikey_secret.hex(), "check": specs[1].check},
    }
    return specs, [keyfile_secret, yubikey_secret], described


def seal(items: list[dict[str, Any]], specs: list[FactorSpec], secrets: list[bytes]) -> tuple[bytes, dict[str, Any]]:
    """The bytes ``DesktopVaultFile.seal`` writes for these inputs and ``RANDOM``, and the keys used."""
    v4 = bool(specs)
    salt, data_key, vault_id = RANDOM[0:16], RANDOM[16:48], RANDOM[48:64].hex()
    wrapper_nonce, recovery_nonce, catalog_nonce = RANDOM[64:76], RANDOM[76:88], RANDOM[88:100]
    kdf = {"name": "argon2id", **KDF, "hash_len": 32, "salt": b64(salt)}
    header: dict[str, Any] = {
        "version": 4 if v4 else 3, "format": "localgatekeys-vault-v4" if v4 else "localgatekeys-vault-v3",
        "catalog": "localgatekeys-catalog", "catalog_version": 2, "vault_id": vault_id, "generation": 1,
        "key_generation": 1, "kdf": kdf,
    }
    argon_out = bytes(crypto._derive_key(PASSWORD, kdf))
    kek = bytes(composite_key.combine(argon_out, specs, secrets))
    wrapper_aad = crypto._wrapper_aad(header, "password", crypto._password_metadata(header, specs))
    password: dict[str, Any] = {"nonce": b64(wrapper_nonce),
                                "ciphertext": b64(AESGCM(kek).encrypt(wrapper_nonce, data_key, wrapper_aad))}
    if v4:
        password["factors"] = [spec.to_json() for spec in specs]
    recovery_key = bytes(_recovery_key(RECOVERY_ENTROPY, RECOVERY_SALT))
    recovery_metadata = {"kind": RECOVERY_KIND, "salt": b64(RECOVERY_SALT)}
    recovery_aad = crypto._wrapper_aad(header, "recovery", recovery_metadata)
    recovery = {**recovery_metadata, "nonce": b64(recovery_nonce),
                "ciphertext": b64(AESGCM(recovery_key).encrypt(recovery_nonce, data_key, recovery_aad))}
    header["wrappers"] = {"password": password, "recovery": recovery}
    header["cipher"] = {"name": "aes-256-gcm"}
    catalog_aad = crypto._aad(header)
    plaintext = canonical_ascii(_payload(items))
    header["cipher"] = {"name": "aes-256-gcm", "nonce": b64(catalog_nonce),
                        "ciphertext": b64(AESGCM(data_key).encrypt(catalog_nonce, plaintext, catalog_aad))}
    keys = {"argon_out_hex": argon_out.hex(), "kek_hex": kek.hex(), "data_key_hex": data_key.hex(),
            "wrapper_aad_b64": b64(wrapper_aad), "catalog_aad_b64": b64(catalog_aad),
            "recovery_aad_b64": b64(recovery_aad)}
    return canonical_utf8(header), keys


def build() -> dict[str, bytes]:
    items = _records()
    specs, secrets, described = _factor_inputs()
    v4_bytes, v4_keys = seal(items, specs, secrets)
    v3_bytes, v3_keys = seal(items, [], [])
    assert v4_keys["catalog_aad_b64"] == v3_keys["catalog_aad_b64"], "v4 uses the v3 identity in every AAD"
    assert v4_keys["recovery_aad_b64"] == v3_keys["recovery_aad_b64"]
    expected = {
        "note": "TEST ONLY. Every password, key and secret here is public. A Mac format-4 vault.json (inside a "
                "full backup) and the same inputs sealed without factors (format 3). Written by "
                "scripts/make_mac_v4_vault_vectors.py; Swift seals the same inputs with random_hex replayed "
                "and must give vault_v4.json and vault_v3.json byte for byte.",
        "files": {"v4": "vault_v4.json", "v3": "vault_v3.json"},
        "password": PASSWORD,
        "kdf": KDF,
        "now": NOW,
        "random_hex": RANDOM.hex(),
        "random_order": ["salt:16", "data_key:32", "vault_id:16", "password_nonce:12", "recovery_nonce:12",
                         "catalog_nonce:12"],
        "recovery": {"entropy_hex": RECOVERY_ENTROPY.hex(), "salt_hex": RECOVERY_SALT.hex(),
                     "phrase": phrase_from_entropy(RECOVERY_ENTROPY)},
        "factors": [spec.to_json() for spec in specs],
        "factor_secrets": described,
        "items": items,
        "settings": SETTINGS,
        "payload": _payload(items),
        "v4_keys": v4_keys,
        "v3_keys": v3_keys,
    }
    return {
        "vault_v4.json": v4_bytes,
        "vault_v3.json": v3_bytes,
        "expected.json": (json.dumps(expected, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii"),
    }


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else DEFAULT_OUT
    out.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (out / name).write_bytes(data)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
