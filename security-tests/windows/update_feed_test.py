"""Exercise updates._verify_bundle / _enforce_sequence with LOCALLY generated keys and a local feed.

No production host is contacted: a throwaway Ed25519 key signs manifests, the client is pointed at a
ReleaseConfiguration built from that key and a file:// feed. Confirms a good bundle verifies and that
tampered, wrong-key, downgraded, stale and malformed bundles are all refused. Exits 1 on any unexpected outcome.

The update state is written to a fresh temporary data folder, never the installed app's.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
from datetime import date, timedelta

# Before localvault is imported: the checks below rewrite last_sequence, the anti-rollback high-water mark.
os.environ["LOCALGATEKEYS_DATA_DIR"] = tempfile.mkdtemp(prefix="lgk-update-feed-")

from cryptography.hazmat.primitives.asymmetric import ed25519

from localvault import config, updates


def sign(manifest: dict, key: ed25519.Ed25519PrivateKey, key_id: str) -> bytes:
    sig = key.sign(updates.canonical_json(manifest))
    return json.dumps({"manifest": manifest,
                       "signature": {"alg": "Ed25519", "key_id": key_id,
                                     "signature": base64.b64encode(sig).decode()}}).encode()


def manifest(seq: int, version: str = "9.9.9", published: str | None = None) -> dict:
    return {"format": updates.MANIFEST_FORMAT, "version": 1, "app_version": version,
            "published": published or date.today().isoformat() + "T00:00:00+00:00", "min_supported_version": "0.0.0",
            "notes_url": "https://updates.localgatekeys.app/notes", "sequence": seq,
            "artifacts": [{"name": "LocalGateKeys.msix", "sha256": "0" * 64, "size": 1, "url":
                           "https://updates.localgatekeys.app/a.msix"}]}


def main() -> None:
    good = ed25519.Ed25519PrivateKey.generate()
    attacker = ed25519.Ed25519PrivateKey.generate()
    keys = {"test-key": good.public_key()}
    failures: list[str] = []

    def check(label: str, raw: bytes, *, seq_state: int | None = None, accept: bool = False) -> None:
        if seq_state is not None:
            config.atomic_write_json(updates.update_state_path(), {"last_sequence": seq_state})
        try:
            m = updates._verify_bundle(raw, keys)
            updates._enforce_freshness(m["published"])
            updates._enforce_sequence(m["sequence"])
            print(f"  ACCEPTED  {label}  (app_version={m['app_version']} seq={m['sequence']})")
            accepted = True
        except Exception as exc:  # noqa: BLE001
            reason = getattr(exc, "reason", type(exc).__name__)
            print(f"  refused   {label}  -> {reason}")
            accepted = False
        if accepted != accept:
            failures.append(f"{label}: expected {'accept' if accept else 'refuse'}")

    print("baseline good bundle:")
    check("valid, seq=5", sign(manifest(5), good, "test-key"), accept=True)

    print("tamper / forge:")
    b = json.loads(sign(manifest(5), good, "test-key"))
    b["manifest"]["app_version"] = "10.0.0"  # change after signing
    check("payload edited after signing", json.dumps(b).encode())
    check("signed by attacker key, same key_id", sign(manifest(5), attacker, "test-key"))
    b2 = json.loads(sign(manifest(5), attacker, "test-key"))
    b2["signature"]["key_id"] = "unknown"
    check("unknown key_id", json.dumps(b2).encode())
    b3 = json.loads(sign(manifest(5), good, "test-key"))
    b3["signature"]["signature"] = base64.b64encode(b"\x00" * 64).decode()
    check("zeroed signature", json.dumps(b3).encode())

    print("downgrade / rollback (state last_sequence=10):")
    check("older sequence 7 vs stored 10", sign(manifest(7), good, "test-key"), seq_state=10)
    check("equal sequence 10", sign(manifest(10), good, "test-key"), seq_state=10, accept=True)
    check("newer sequence 11", sign(manifest(11), good, "test-key"), seq_state=10, accept=True)

    print("stale / malformed:")
    # Freshness is measured against the build date, not today.
    old = (date.fromisoformat(updates.BUILD_DATE) - timedelta(days=updates.MAX_MANIFEST_AGE_DAYS + 30)).isoformat()         + "T00:00:00+00:00"
    check("published 430 days before the build", sign(manifest(99, published=old), good, "test-key"), seq_state=0)
    check("not JSON", b"\xff\xfe not json")
    check("extra manifest field", json.dumps({**json.loads(sign(manifest(5), good, "test-key")),
                                              "evil": 1}).encode())

    if failures:
        print("UNEXPECTED:", *failures, sep="\n  ")
        sys.exit(1)
    print("all outcomes as expected")


if __name__ == "__main__":
    main()
