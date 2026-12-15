"""Removal records v2 (``sync/removal_records.py``) and the same-epoch keyring drop (``keyring.drop_members``).

Format: ``docs/formats/REMOVAL_RECORDS_V2.md``.  The keyrings and identities are the shared test vectors
(``tests/vectors/sync``): the epoch-1 keyring of A, B and C opens without Argon2id (MAC only).
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from localvault.sync import keyring as kr
from localvault.sync import removal_records as rr
from localvault.sync.group import GroupKey
from localvault.sync.pairing import DeviceIdentity
from localvault.updates import canonical_json

VECTORS = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "sync"
GROUP = "5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64"
OTHER_GROUP = "e6a1c2d4-7b30-4c58-9f12-0a8d5b3c6e71"
T = 1790000600


def _json(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _identity(name: str) -> DeviceIdentity:
    return DeviceIdentity.from_protected_dict(_json("identities.json")["devices"][name]["private"])


def _gk1() -> GroupKey:
    expected = _json("expected.json")
    return GroupKey(expected["group_id"], 1, bytes.fromhex(expected["epochs"]["1"]["group_key_hex"]))


def _key(name: str) -> ed25519.Ed25519PrivateKey:
    return _identity(name).signing_key


def _ids() -> dict[str, str]:
    return {n: _identity(n).device_id for n in "ABC"}


def _signers(*names: str) -> dict[str, bytes]:
    return {_identity(n).device_id: _identity(n).signing_public_key for n in names}


def _record(signer: str, device: str, *, kind: str = "drop", epoch: int = 1, group: str = GROUP,
            now: int = T) -> bytes:
    ids = _ids()
    return rr.make_record(_key(signer), kind=kind, group_id=group, device_id=ids.get(device, device),
                          epoch=epoch, signer=ids[signer], now=now)


# --- records --------------------------------------------------------------------------------------


def test_make_then_verify_round_trip():
    ids = _ids()
    for kind, epoch in (("drop", 1), ("lost", 2)):
        raw = _record("A", "C", kind=kind, epoch=epoch)
        assert raw == canonical_json(json.loads(raw)) and len(raw) <= rr.MAX_RECORD_BYTES
        rec = rr.verify_record(raw, group_id=GROUP, signers=_signers("A", "B"))
        assert rec == rr.Record(kind, GROUP, ids["C"], epoch, ids["A"], T, raw)
        assert rec.raw == raw
        assert rr.parse_record(raw) == rec


def test_verify_rejects_self_signed():
    ids = _ids()
    body = {"format": 2, "kind": "drop", "group_id": GROUP, "device_id": ids["A"], "epoch": 1,
            "signer": ids["A"], "issued_at": T}
    sig = _key("A").sign(rr.RECORD_LABEL + canonical_json(body))
    raw = canonical_json({**body, "sig": base64.b64encode(sig).decode("ascii")})
    with pytest.raises(rr.RecordError) as err:
        rr.verify_record(raw, group_id=GROUP, signers=_signers("A", "B"))
    assert err.value.code == "self-signed"
    with pytest.raises(rr.RecordError) as err:
        rr.make_record(_key("A"), kind="drop", group_id=GROUP, device_id=ids["A"], epoch=1, signer=ids["A"])
    assert err.value.code == "self-signed"


def test_verify_rejects_unknown_signer():
    with pytest.raises(rr.RecordError) as err:
        rr.verify_record(_record("A", "C"), group_id=GROUP, signers=_signers("B"))
    assert err.value.code == "unknown-signer"


def test_verify_rejects_wrong_group():
    with pytest.raises(rr.RecordError) as err:
        rr.verify_record(_record("A", "C", group=OTHER_GROUP), group_id=GROUP, signers=_signers("A"))
    assert err.value.code == "wrong-group"


def test_verify_rejects_bad_signature():
    doc = json.loads(_record("A", "C"))
    sig = bytearray(base64.b64decode(doc["sig"]))
    sig[0] ^= 1
    raw = canonical_json({**doc, "sig": base64.b64encode(bytes(sig)).decode("ascii")})
    with pytest.raises(rr.RecordError) as err:
        rr.verify_record(raw, group_id=GROUP, signers=_signers("A"))
    assert err.value.code == "bad-signature"
    # signed by B but naming A as the signer
    with pytest.raises(rr.RecordError) as err:
        rr.verify_record(rr.make_record(_key("B"), kind="drop", group_id=GROUP, device_id=_ids()["C"], epoch=1,
                                        signer=_ids()["A"], now=T), group_id=GROUP, signers=_signers("A", "B"))
    assert err.value.code == "bad-signature"


def test_verify_rejects_oversize():
    raw = _record("A", "C")
    big = raw[:-1] + b" " * (rr.MAX_RECORD_BYTES + 1 - len(raw)) + b"}"
    assert len(big) == 4097
    with pytest.raises(rr.RecordError) as err:
        rr.verify_record(big, group_id=GROUP, signers=_signers("A"))
    assert err.value.code == "malformed"


@pytest.mark.parametrize("change", [
    {"format": 1}, {"kind": "gone"}, {"epoch": 0}, {"epoch": 1.0}, {"epoch": True}, {"issued_at": -1},
    {"device_id": "not an id"}, {"extra": 1},
])
def test_parse_rejects_bad_shapes(change):
    doc = {**json.loads(_record("A", "C")), **change}
    with pytest.raises(rr.RecordError) as err:
        rr.parse_record(canonical_json(doc))
    assert err.value.code == "malformed"


def test_parse_rejects_non_canonical_bytes():
    raw = _record("A", "C")
    for bad in (raw + b"\n", json.dumps(json.loads(raw), indent=1).encode("ascii"), raw.decode("ascii"), b"",
                b"[]", raw[:-1] + b',"epoch":1}'):
        with pytest.raises(rr.RecordError) as err:
            rr.parse_record(bad)  # type: ignore[arg-type]
        assert err.value.code == "malformed"


# --- merge ----------------------------------------------------------------------------------------


def test_merge_keeps_one_per_device_whatever_the_order():
    ids = _ids()
    first, second = _record("A", "C"), _record("B", "C", kind="lost", epoch=2)
    kept, new = rr.merge_records([first], [second], group_id=GROUP, signers=_signers("A", "B"))
    assert kept == (first,) and new == ()
    # two new records for one device: the one whose (signer, bytes) sorts first, in any order
    chosen = min((first, second), key=lambda raw: (json.loads(raw)["signer"], raw))
    for batch in ([second, first], [first, second]):
        kept, new = rr.merge_records([], batch, group_id=GROUP, signers=_signers("A", "B"))
        assert kept == (chosen,) and [r.device_id for r in new] == [ids["C"]]
    # replaying a known record changes nothing
    assert rr.merge_records([first], [first], group_id=GROUP, signers=_signers("A")) == ((first,), ())


def test_merge_accepts_the_mirror_of_a_known_record_as_a_conflict():
    # re-review N1: B, removed by A, got "B removes A" to this device first; A's real record still counts
    ids = _ids()
    a_drops_b, b_drops_a = _record("A", "B"), _record("B", "A")
    for known, incoming in (([b_drops_a], a_drops_b), ([a_drops_b], b_drops_a)):
        merged = rr.merge(known, [incoming], group_id=GROUP, signers=_signers("A", "B"))
        assert merged.kept == (*known, incoming) and [r.raw for r in merged.new] == [incoming]
        assert merged.refused == () and merged.conflicts == (tuple(sorted((ids["A"], ids["B"]))),)
    # not a mirror: B's known removal of C does not let C's removal of A in
    c_drops_a = _record("C", "A")
    merged = rr.merge([_record("B", "C")], [c_drops_a], group_id=GROUP, signers=_signers("A", "B", "C"))
    assert merged.new == () and [r.raw for r in merged.refused] == [c_drops_a]


def test_merge_refuses_record_signed_by_removed_device():
    a_drops_b, b_drops_c = _record("A", "B"), _record("B", "C")
    kept, new = rr.merge_records([a_drops_b], [b_drops_c], group_id=GROUP, signers=_signers("A", "B"))
    assert kept == (a_drops_b,) and new == ()


def test_merge_mutual_removal_keeps_both_and_reports_a_conflict():
    ids = _ids()
    a_drops_b, b_drops_a = _record("A", "B"), _record("B", "A")
    for batch in ([a_drops_b, b_drops_a], [b_drops_a, a_drops_b]):
        merged = rr.merge([], batch, group_id=GROUP, signers=_signers("A", "B"))
        assert set(merged.kept) == {a_drops_b, b_drops_a} and len(merged.new) == 2
        assert merged.conflicts == (tuple(sorted((ids["A"], ids["B"]))),)
    # once both are known, nothing is reported again
    again = rr.merge([a_drops_b, b_drops_a], batch, group_id=GROUP, signers=_signers("A", "B"))
    assert again.conflicts == () and again.new == ()


def test_merge_refuses_every_record_of_a_signer_the_note_removed():
    # re-review round 3: a verified rotation note is authoritative; it beats the mirror rule
    ids = _ids()
    a_drops_b, b_drops_a, b_drops_c = _record("A", "B"), _record("B", "A"), _record("B", "C")
    merged = rr.merge([a_drops_b], [b_drops_a, b_drops_c], group_id=GROUP, signers=_signers("A", "B", "C"),
                      note_removed={ids["B"]})
    assert merged.kept == (a_drops_b,) and merged.new == () and merged.conflicts == ()
    assert [r.raw for r in merged.refused] == sorted([b_drops_a, b_drops_c], key=lambda r: json.loads(r)["device_id"])
    # both incoming: the note refuses B's half of the mutual pair, A's is kept without a conflict
    merged = rr.merge([], [b_drops_a, a_drops_b], group_id=GROUP, signers=_signers("A", "B"),
                      note_removed={ids["B"]})
    assert [r.raw for r in merged.new] == [a_drops_b] and merged.conflicts == ()
    assert [r.raw for r in merged.refused] == [b_drops_a]


def test_void_by_note_drops_only_known_records_the_rotation_overrode():
    ids = _ids()
    b_drops_a, a_drops_b, b_drops_c = _record("B", "A"), _record("A", "B"), _record("B", "C")
    b_drops_x = _record("B", "dev-x")  # not in the key file: stays
    c_drops_a = _record("C", "A")  # signer not in the note: stays
    known = [b_drops_a, a_drops_b, b_drops_c, b_drops_x, c_drops_a, b"junk"]
    kept, voided = rr.void_by_note(known, group_id=GROUP, note_removed={ids["B"]}, members={ids["A"], ids["C"]})
    assert [r.raw for r in voided] == [b_drops_a, b_drops_c]
    assert kept == (a_drops_b, b_drops_x, c_drops_a, b"junk")
    # a member the note itself lists is not kept in by the rotation
    kept, voided = rr.void_by_note(known, group_id=GROUP, note_removed={ids["B"], ids["C"]},
                                   members={ids["A"], ids["C"]})
    assert [r.raw for r in voided] == [b_drops_a, c_drops_a]  # C is listed: its records go too
    # another group's record is left to the merge
    other = _record("B", "A", group=OTHER_GROUP)
    assert rr.void_by_note([other], group_id=GROUP, note_removed={ids["B"]}, members={ids["A"]}) == ((other,), ())
    assert rr.void_by_note(known, group_id=GROUP, note_removed=(), members={ids["A"]}) == (tuple(known), ())


def test_merge_refuses_backdated_retaliation():
    # A removed B; B answers with records dated before A's, removing A and C (security review I2 attack 1)
    ids = _ids()
    a_drops_b = _record("A", "B")
    b_drops_a, b_drops_c = _record("B", "A", now=0), _record("B", "C", now=0)
    # a device that already accepted A's record refuses B's removal of C; B's removal of A is A's mirror:
    # a conflict, both out (re-review N1: the same result whatever the order)
    merged = rr.merge([a_drops_b], [b_drops_a, b_drops_c], group_id=GROUP, signers=_signers("A", "B", "C"))
    assert merged.kept == (a_drops_b, b_drops_a) and [r.raw for r in merged.new] == [b_drops_a]
    assert {r.device_id for r in merged.refused} == {ids["C"]}
    assert merged.conflicts == (tuple(sorted((ids["A"], ids["B"]))),)
    # a device that sees all three at once: issued_at decides nothing, C stays, A and B are both out
    batch = [b_drops_c, b_drops_a, a_drops_b]
    results = {rr.merge([], order, group_id=GROUP, signers=_signers("A", "B", "C")).kept
               for order in (batch, batch[::-1], batch[1:] + batch[:1])}
    assert len(results) == 1
    kept = {json.loads(raw)["device_id"] for raw in results.pop()}
    assert kept == {ids["A"], ids["B"]}


def test_merge_refuses_a_record_whose_signer_another_new_record_names():
    ids = _ids()
    a_drops_b, b_drops_c = _record("A", "B"), _record("B", "C")
    for batch in ([b_drops_c, a_drops_b], [a_drops_b, b_drops_c]):
        merged = rr.merge([], batch, group_id=GROUP, signers=_signers("A", "B"))
        assert merged.kept == (a_drops_b,) and [r.device_id for r in merged.refused] == [ids["C"]]


def test_merge_record_for_unknown_device_is_kept():
    raw = _record("A", "lan-only-device-1")
    kept, new = rr.merge_records([], [raw], group_id=GROUP, signers=_signers("A"))
    assert kept == (raw,) and new[0].device_id == "lan-only-device-1"


def test_merge_skips_invalid_records_silently():
    good = _record("A", "C")
    kept, new = rr.merge_records([b"junk"], [_record("A", "B", group=OTHER_GROUP), b"{}", good],
                                 group_id=GROUP, signers=_signers("A"))
    assert kept == (good,) and [r.raw for r in new] == [good]


def test_merge_quota_per_signer_is_reported():
    raws = [_record("A", f"device-{i:03d}") for i in range(rr.MAX_PER_SIGNER + 3)]
    merged = rr.merge(raws[:10], raws[10:][::-1], group_id=GROUP, signers=_signers("A"))
    assert merged.kept == tuple(raws[:rr.MAX_PER_SIGNER])  # 64 garbage records by one signer cannot fill the group
    assert [r.raw for r in merged.full] == raws[rr.MAX_PER_SIGNER:]
    # another signer still has room
    other = rr.merge(merged.kept, [_record("B", "device-x")], group_id=GROUP, signers=_signers("A", "B"))
    assert len(other.new) == 1 and other.full == ()


def test_merge_total_quota_is_reported():
    known = [rr.make_record(ed25519.Ed25519PrivateKey.generate(), kind="drop", group_id=GROUP,
                            device_id=f"device-{i:03d}", epoch=1, signer=f"signer-{i // 16:02d}", now=T)
             for i in range(rr.MAX_RECORDS)]
    merged = rr.merge(known, [_record("A", "device-x")], group_id=GROUP, signers=_signers("A"))
    assert len(merged.kept) == rr.MAX_RECORDS and merged.new == () and len(merged.full) == 1


def test_constants():
    assert (rr.RECORD_FORMAT, rr.RECORD_LABEL, rr.RECORD_SUFFIX, rr.MAX_RECORDS, rr.MAX_PER_SIGNER,
            rr.FEATURE) == (2, b"localgatekeys|sync|removal-record|v2|", ".lgkrec", 512, 64, "removal-v2")


# --- keyring drop ---------------------------------------------------------------------------------


def _ring1() -> dict:
    return kr.parse_keyring((VECTORS / "keyring_epoch1.json").read_bytes())


def test_drop_members_same_epoch_mac_verifies():
    ring, gk, ids = _ring1(), _gk1(), _ids()
    dropped = kr.drop_members(ring, gk, _identity("A"), [ids["C"]])
    assert kr.accept_keyring(dropped, trusted=gk, identity=_identity("B")) == gk
    assert dropped["epoch"] == ring["epoch"] == 1
    assert [m["device_id"] for m in dropped["members"]] == [ids["A"], ids["B"]]
    assert set(dropped["device_wraps"]) == {ids["A"], ids["B"]}
    assert dropped["prev_mac"] == ring["prev_mac"] and dropped["mac"] != ring["mac"]
    assert {k: v for k, v in dropped.items() if k not in ("members", "device_wraps", "mac")} == {
        k: v for k, v in ring.items() if k not in ("members", "device_wraps", "mac")}
    # the removed device still opens nothing new: its old wrap is gone
    with pytest.raises(kr.KeyringError) as err:
        kr.open_with_device_wrap(dropped, _identity("C"))
    assert err.value.reason == "not-member"


def test_drop_members_refuses_self():
    with pytest.raises(kr.KeyringError) as err:
        kr.drop_members(_ring1(), _gk1(), _identity("A"), [_ids()["A"]])
    assert err.value.reason == "cannot-remove-self"


def test_drop_members_refuses_non_member():
    with pytest.raises(kr.KeyringError) as err:
        kr.drop_members(_ring1(), _gk1(), _identity("A"), ["d4444444-0000-4000-8000-00000000000d"])
    assert err.value.reason == "not-member"


def test_drop_members_refuses_stale_trust_and_tampering():
    gk = _gk1()
    with pytest.raises(kr.KeyringError) as err:
        kr.drop_members(_ring1(), GroupKey(gk.group_id, 2, gk.key), _identity("A"), [_ids()["C"]])
    assert err.value.reason == "stale-trust"
    with pytest.raises(kr.KeyringError) as err:
        kr.drop_members(_ring1(), GroupKey(gk.group_id, 1, bytes(32)), _identity("A"), [_ids()["C"]])
    assert err.value.reason == "tampered"


def test_drop_members_refuses_a_share_group():
    cheap = (1024, 1, 1)
    a, b = DeviceIdentity.generate(), DeviceIdentity.generate()
    spec = {"kind": "share", "collection_id": "0b9a6c1e-2f3d-4a5b-8c7d-9e0f1a2b3c4d", "name": "Family",
            "shared_mode": "edit"}
    ring, gk = kr.create_group("correct horse battery staple 7!", a, "A", _kdf_override=cheap, metadata=spec)
    ring, _ = kr.join_with_password(ring, "correct horse battery staple 7!", b, "B", _kdf_override=cheap)
    with pytest.raises(kr.KeyringError) as err:
        kr.drop_members(ring, gk, a, [b.device_id], _kdf_override=cheap)
    assert err.value.reason == "share-group"


def test_merge_keeps_known_record_whose_signer_left_the_signers():
    # A removed C, later B removed A: A is no longer a signer, but C must stay removed
    a_drops_c, b_drops_a = _record("A", "C"), _record("B", "A")
    kept, new = rr.merge_records([a_drops_c, b_drops_a], [], group_id=GROUP, signers=_signers("B"))
    assert kept == (a_drops_c, b_drops_a) and new == ()


def test_merge_known_records_in_any_order_all_stay():
    a_drops_c, b_drops_a = _record("A", "C"), _record("B", "A")
    for known in ([a_drops_c, b_drops_a], [b_drops_a, a_drops_c]):
        kept, _ = rr.merge_records(known, [], group_id=GROUP, signers=_signers("A", "B"))
        assert kept == tuple(known)


def test_merge_known_records_still_need_shape_and_group():
    good = _record("A", "C")
    kept, _ = rr.merge_records([b"junk", _record("A", "B", group=OTHER_GROUP), good], [], group_id=GROUP,
                               signers={})
    assert kept == (good,)


def test_merge_incoming_checked_against_known_removals():
    b_drops_a, a_drops_c = _record("B", "A"), _record("A", "C")
    kept, new = rr.merge_records([b_drops_a], [a_drops_c], group_id=GROUP, signers=_signers("A", "B"))
    assert kept == (b_drops_a,) and new == ()
