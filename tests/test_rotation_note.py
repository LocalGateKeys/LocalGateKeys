"""Rotation note (``removed/epoch-<N>.lgkrot``): the removed ids a rotation to epoch N was made against, signed
by the rotating device (format 2, security re-review R4-I1)."""
from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from localvault.sync.group import GroupKey
from localvault.sync.pairing import DeviceIdentity
from localvault.sync.rotation_note import (
    MAX_NOTE_BYTES,
    MAX_NOTE_REMOVED,
    NOTE_FORMAT,
    NOTE_INFO,
    SIGN_LABEL,
    NoteError,
    make_note,
    note_name,
    signed_by,
    verify_note,
)
from localvault.updates import canonical_json

GK = GroupKey("group-1", 3, bytes(range(32)))
def _fixed(device_id: str, seed: int) -> DeviceIdentity:
    """A fixed identity, so the parametrized note bytes are the same in every xdist worker."""
    return DeviceIdentity(device_id, ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32),
                          x25519.X25519PrivateKey.from_private_bytes(bytes([seed + 1]) * 32))


ME = _fixed("me", 1)
OTHER = _fixed("other", 3)


def _key(identity: DeviceIdentity) -> bytes:
    return identity.signing_public_key


def test_round_trip_sorts_and_dedupes() -> None:
    raw = make_note(GK, ["dev-b", "dev-a", "dev-b"], ME)
    doc = json.loads(raw)
    assert doc["format"] == NOTE_FORMAT == 2 and doc["group_id"] == "group-1" and doc["epoch"] == 3
    assert doc["removed"] == ["dev-a", "dev-b"] and doc["signer"] == ME.device_id
    assert raw == canonical_json(doc)
    note = verify_note(raw, GK)
    assert note.removed == ("dev-a", "dev-b") and note.epoch == 3 and note.raw == raw
    assert note.signer == ME.device_id


def test_empty_removed_is_valid() -> None:
    assert verify_note(make_note(GK, [], ME), GK).removed == ()


def test_name_and_labels() -> None:
    assert note_name(12) == "epoch-12.lgkrot"
    assert NOTE_INFO == b"localgatekeys|sync|rotation-note|v1|"  # the MAC key derivation is unchanged
    assert SIGN_LABEL == b"localgatekeys|sync|rotation-note|v2|"


def _remac(doc: dict) -> bytes:
    """*doc* with a valid MAC under GK (what any holder of G(N) can do), its signature left as is."""
    from localvault.sync.rotation_note import _mac

    body = {k: v for k, v in doc.items() if k not in ("mac", "sig")}
    return canonical_json({**doc, "mac": base64.b64encode(_mac(GK, body)).decode("ascii")})


def test_signature_is_checked_against_the_signers_key() -> None:
    note = verify_note(make_note(GK, ["dev-a"], ME), GK)
    assert signed_by(note, _key(ME))
    assert not signed_by(note, _key(OTHER))
    assert not signed_by(note, b"short")
    # OTHER signs a note claiming ME as its signer: the MAC is valid (any holder of G(N)), the signature is not
    doc = json.loads(make_note(GK, ["dev-a"], OTHER))
    forged = verify_note(_remac({**doc, "signer": ME.device_id}), GK)
    assert forged.signer == ME.device_id and not signed_by(forged, _key(ME))


def test_signature_covers_the_label_and_the_body() -> None:
    raw = make_note(GK, ["dev-a"], ME)
    doc = json.loads(raw)
    body = canonical_json({k: v for k, v in doc.items() if k not in ("mac", "sig")})
    ed25519.Ed25519PublicKey.from_public_bytes(_key(ME)).verify(base64.b64decode(doc["sig"]), SIGN_LABEL + body)


def test_a_note_never_lists_its_signer() -> None:
    with pytest.raises(NoteError) as err:
        make_note(GK, ["dev-a", ME.device_id], ME)
    assert err.value.code == "malformed"
    doc = json.loads(make_note(GK, ["dev-a"], ME))
    with pytest.raises(NoteError):
        verify_note(_remac({**doc, "removed": sorted(["dev-a", ME.device_id])}), GK)


@pytest.mark.parametrize("other,code", [
    (GroupKey("group-1", 3, bytes(32)), "bad-mac"),
    (GroupKey("group-1", 4, bytes(range(32))), "wrong-epoch"),
    (GroupKey("group-2", 3, bytes(range(32))), "wrong-group"),
])
def test_wrong_key_epoch_or_group(other: GroupKey, code: str) -> None:
    with pytest.raises(NoteError) as err:
        verify_note(make_note(GK, ["dev-a"], ME), other)
    assert err.value.code == code


def _tamper(raw: bytes, **changes: object) -> bytes:
    doc = json.loads(raw)
    doc.update(changes)
    return canonical_json(doc)


def _without(raw: bytes, field: str) -> bytes:
    return canonical_json({k: v for k, v in json.loads(raw).items() if k != field})


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"{}", b"not json",
    _tamper(make_note(GK, ["dev-a"], ME), removed=["dev-b"]),          # MAC no longer matches
    _tamper(make_note(GK, ["dev-a"], ME), extra=1),
    _tamper(make_note(GK, ["dev-b", "dev-a"], ME), removed=["dev-b", "dev-a"]),  # not sorted
    _tamper(make_note(GK, ["dev-a"], ME), removed=["dev-a", "dev-a"]),
    _tamper(make_note(GK, ["dev-a"], ME), removed=["bad id!"]),
    _tamper(make_note(GK, ["dev-a"], ME), format=1),
    _tamper(make_note(GK, ["dev-a"], ME), mac="AAAA"),
    _tamper(make_note(GK, ["dev-a"], ME), sig="AAAA"),
    _tamper(make_note(GK, ["dev-a"], ME), signer="bad id!"),
    _without(make_note(GK, ["dev-a"], ME), "sig"),
    _without(make_note(GK, ["dev-a"], ME), "signer"),
    make_note(GK, ["dev-a"], ME).replace(b",", b", ", 1),                 # not canonical
])
def test_malformed_or_tampered_is_refused(raw: bytes) -> None:
    with pytest.raises(NoteError):
        verify_note(raw, GK)


def test_bounds() -> None:
    ids = [f"d{i:04d}" for i in range(MAX_NOTE_REMOVED)]
    assert len(verify_note(make_note(GK, ids, ME), GK).removed) == MAX_NOTE_REMOVED
    with pytest.raises(NoteError) as err:
        make_note(GK, [*ids, "one-more"], ME)
    assert err.value.code == "too-many"
    assert MAX_NOTE_REMOVED == 1024  # re-review N3: every record (512) plus the ids one rotation adds
    longest = ["x" * 124 + f"{i:04d}" for i in range(MAX_NOTE_REMOVED)]  # 128-character ids
    long_signer = DeviceIdentity("y" * 128, ME.signing_key, ME.exchange_key)  # and a 128-character signer
    assert len(make_note(GroupKey("g" * 128, 2**53 - 1, GK.key), longest, long_signer)) <= MAX_NOTE_BYTES
    assert MAX_NOTE_BYTES == 136 * 1024  # unchanged by the signature: the Wi-Fi note limit stays 185688
    with pytest.raises(NoteError):
        verify_note(b"{" + b" " * MAX_NOTE_BYTES + b"}", GK)


def test_mac_is_hkdf_of_the_epoch_key() -> None:
    import hashlib
    import hmac

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    raw = make_note(GK, ["dev-a"], ME)
    doc = json.loads(raw)
    mac_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"group-1", info=NOTE_INFO + b"3").derive(GK.key)
    body = canonical_json({k: v for k, v in doc.items() if k not in ("mac", "sig")})
    assert base64.b64decode(doc["mac"]) == hmac.new(mac_key, body, hashlib.sha256).digest()
