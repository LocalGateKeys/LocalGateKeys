"""Removal records in the sync group state (``SyncGroupState.removals``/``rekey_peers``) and the helpers
``removal_records.trusted_signers`` / ``apply_records``.

The keyring and identities are the shared test vectors (``tests/vectors/sync``): the epoch-1 keyring lists
A, B and C with their view-signing keys.  This device is A.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import os
from pathlib import Path

from localvault.sync import removal_records as rr
from localvault.sync import rotation_note as rn
from localvault.sync.group import GroupKey
from localvault.sync.pairing import DeviceIdentity
from localvault.sync.vault_bridge_state import SyncGroupState

VECTORS = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "sync"
GROUP = "5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64"
T = 1790000600


def _json(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _identity(name: str) -> DeviceIdentity:
    return DeviceIdentity.from_protected_dict(_json("identities.json")["devices"][name]["private"])


def _id(name: str) -> str:
    return _identity(name).device_id


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _record(signer: str, device: str, *, signer_key: DeviceIdentity | None = None) -> bytes:
    key = (signer_key or _identity(signer)).signing_key
    return rr.make_record(key, kind="drop", group_id=GROUP, device_id=_id(device) if len(device) == 1 else device,
                          epoch=1, signer=_id(signer) if len(signer) == 1 else signer, now=T)


def _lan_peer(device_id: str, signing_public: bytes, **extra: object) -> dict:
    return {"device_id": device_id, "group_id": GROUP, "name": device_id,
            "signing_public": _b64(signing_public), **extra}


def _state(*, pin: bool = True, **changes: object) -> SyncGroupState:
    """This device A at epoch 1 with the vector keyring; *pin*: the members' keys pinned (a folder run did)."""
    ids = [_id(n) for n in "ABC"]
    values: dict = dict(group_id=GROUP, epoch=1, key=os.urandom(32),
                        device_identity=_identity("A").protected_dict(),
                        keyring=(VECTORS / "keyring_epoch1.json").read_bytes(),
                        members_epoch=1, members=tuple(ids))
    values.update(changes)
    state = SyncGroupState(**values)
    return rr.pin_signers(state) if pin else state


def test_state_round_trip_with_removals_and_rekey_peers() -> None:
    rec = _record("A", "B")
    state = _state(removals=(_b64(rec),), rekey_peers=(_id("C"),))
    stored = state.to_dict()
    assert stored["removals"] == [_b64(rec)]
    assert stored["rekey_peers"] == [_id("C")]
    loaded = SyncGroupState.from_dict(json.loads(json.dumps(stored)))
    assert loaded.removals == (_b64(rec),)
    assert loaded.rekey_peers == (_id("C"),)
    assert loaded == state


def test_old_state_without_fields_loads() -> None:
    stored = _state().to_dict()
    assert "removals" not in stored and "rekey_peers" not in stored  # written only when non-empty
    loaded = SyncGroupState.from_dict(stored)
    assert loaded.removals == ()
    assert loaded.rekey_peers == ()


def test_state_refuses_malformed_removals() -> None:
    import pytest

    from localvault.sync.vault_bridge_types import BridgeError

    for bad in (("not base64!",), (_b64(b"x" * (rr.MAX_RECORD_BYTES + 1)),),
                (_b64(b"r"),) * 2, tuple(_b64(i.to_bytes(2, "big")) for i in range(rr.MAX_RECORDS + 1))):
        with pytest.raises(BridgeError):
            _state(removals=bad)
    with pytest.raises(BridgeError):
        _state(rekey_peers=("bad id with spaces",))
    raw = _state().to_dict()
    with pytest.raises(BridgeError):
        SyncGroupState.from_dict({**raw, "removals": "x"})


def test_apply_records_revokes_peer_without_lan_removed() -> None:
    b, c = _identity("B"), _identity("C")
    state = _state(lan_peers=(_lan_peer(b.device_id, b.signing_public_key),
                              _lan_peer(c.device_id, c.signing_public_key)),
                   rekey_peers=(b.device_id, c.device_id), collection_peers=(b.device_id,),
                   heir_peers=(b.device_id,), unacked_members=(b.device_id,))
    rec = _record("C", "B")
    new_state, accepted = rr.apply_records(state, [rec], self_id=state.device_id)
    assert [r.device_id for r in accepted] == [b.device_id]
    assert new_state.removals == (_b64(rec),)
    by_id = {p["device_id"]: p for p in new_state.lan_peers}
    assert by_id[b.device_id]["revoked"] is True
    assert "revoked" not in by_id[c.device_id]
    assert new_state.lan_removed is False
    assert b.device_id not in new_state.rekey_peers and c.device_id in new_state.rekey_peers
    assert new_state.collection_peers == () and new_state.heir_peers == () and new_state.unacked_members == ()


def test_apply_records_drops_member_so_no_member_dropped() -> None:
    state = _state()
    new_state, _ = rr.apply_records(state, [_record("C", "B")], self_id=state.device_id)
    assert _id("B") not in new_state.members
    assert set(new_state.members) == {_id("A"), _id("C")}


def test_apply_records_drops_attachment_and_witness_peers() -> None:
    b, c = _id("B"), _id("C")
    state = _state(attachment_peers=(b, c), witness_peers=(b, c))
    new_state, _ = rr.apply_records(state, [_record("C", "B")], self_id=state.device_id)
    assert new_state.attachment_peers == (c,) and new_state.witness_peers == (c,)


def test_apply_records_returns_self_record() -> None:
    state = _state()
    rec = _record("B", "A")
    new_state, accepted = rr.apply_records(state, [rec], self_id=state.device_id)
    assert [r.device_id for r in accepted] == [state.device_id]
    assert new_state.removals == (_b64(rec),)
    assert state.device_id in new_state.members  # nothing about self is revoked


def test_apply_records_is_idempotent_and_keeps_known_records() -> None:
    state = _state()
    rec = _record("C", "B")
    once, _ = rr.apply_records(state, [rec], self_id=state.device_id)
    twice, accepted = rr.apply_records(once, [rec], self_id=state.device_id)
    assert accepted == ()
    assert twice == once


def test_apply_records_refuses_unverified_incoming() -> None:
    state = _state()
    forged = _record("C", "B", signer_key=_identity("B"))  # claims C, signed by B's key
    new_state, accepted = rr.apply_records(state, [forged], self_id=state.device_id)
    assert accepted == () and new_state == state
    # a record by a removed signer is refused too (unless it mirrors the record that removed it)
    removed_c, _ = rr.apply_records(state, [_record("B", "C")], self_id=state.device_id)
    after, accepted = rr.apply_records(removed_c, [_record("C", "dev-x")], self_id=state.device_id)
    assert accepted == () and after == removed_c


def test_trusted_signers_excludes_unacked_and_removed() -> None:
    a, b, c = _identity("A"), _identity("B"), _identity("C")
    wifi = DeviceIdentity.generate("wifi-only")
    gone = DeviceIdentity.generate("wifi-revoked")
    state = _state(unacked_members=(c.device_id,),
                   lan_peers=(_lan_peer(wifi.device_id, wifi.signing_public_key),
                              _lan_peer(gone.device_id, gone.signing_public_key, revoked=True)))
    signers = rr.trusted_signers(state)
    assert signers == {a.device_id: a.signing_public_key, b.device_id: b.signing_public_key,
                       wifi.device_id: wifi.signing_public_key}
    removed, _ = rr.apply_records(state, [_record("A", "B")], self_id=a.device_id)
    assert b.device_id not in rr.trusted_signers(removed)


def test_trusted_signers_without_keyring_uses_wifi_peers_and_self() -> None:
    wifi = DeviceIdentity.generate("wifi-only")
    state = _state(keyring=None, members=(), members_epoch=None,
                   lan_peers=(_lan_peer(wifi.device_id, wifi.signing_public_key),))
    assert rr.trusted_signers(state) == {state.device_id: _identity("A").signing_public_key,
                                         wifi.device_id: wifi.signing_public_key}


def test_trusted_signers_drops_id_with_conflicting_keys() -> None:
    b = _identity("B")
    other = DeviceIdentity.generate("other")
    state = _state(lan_peers=(_lan_peer(b.device_id, other.signing_public_key),))
    assert b.device_id not in rr.trusted_signers(state)
    # a peer that claims this device's id never replaces this device's own key
    state = _state(lan_peers=(_lan_peer(_id("A"), other.signing_public_key),))
    assert rr.trusted_signers(state)[_id("A")] == _identity("A").signing_public_key


def test_replace_keeps_validation() -> None:
    state = _state()
    assert dataclasses.replace(state, rekey_peers=(_id("C"), _id("B"))).rekey_peers == tuple(sorted((_id("B"), _id("C"))))


# --- pinned record-signing keys (security review I1, M3) -------------------------------------------


def test_state_round_trip_with_pins_note_and_cloud_lag() -> None:
    state = _state(rotation_note=b'{"note":1}', note_bound=True, cloud_lag_since=T)
    assert set(state.record_signers) == {_id("B"), _id("C")}  # never this device itself
    stored = state.to_dict()
    assert stored["record_signers"] == dict(state.record_signers)
    assert stored["rotation_note"] == _b64(b'{"note":1}') and stored["cloud_lag_since"] == T
    assert stored["note_bound"] is True
    assert SyncGroupState.from_dict(json.loads(json.dumps(stored))) == state
    bare = _state(pin=False).to_dict()
    assert not {"record_signers", "rotation_note", "note_bound", "cloud_lag_since"} & set(bare)  # written only when set


def test_state_refuses_malformed_pins_note_and_cloud_lag() -> None:
    import pytest

    from localvault.sync.rotation_note import MAX_NOTE_BYTES
    from localvault.sync.vault_bridge_types import BridgeError

    key = _b64(_identity("B").signing_public_key)
    for bad in ({"bad id!": key}, {_id("B"): "short"},
                {f"d{i}": key for i in range(rr.MAX_RECORD_SIGNERS + 1)}):
        with pytest.raises(BridgeError):
            _state(pin=False, record_signers=bad)
    for note in (b"", b"x" * (MAX_NOTE_BYTES + 1), "text"):
        with pytest.raises(BridgeError):
            _state(rotation_note=note)
    for since in (-1, True, 2**60):
        with pytest.raises(BridgeError):
            _state(cloud_lag_since=since)
    for bound in (1, "true", None):
        with pytest.raises(BridgeError):
            _state(note_bound=bound)


def test_member_is_trusted_only_with_a_matching_pin() -> None:
    b, c = _identity("B"), _identity("C")
    assert rr.trusted_signers(_state(pin=False)) == {_id("A"): _identity("A").signing_public_key}
    other = DeviceIdentity.generate("other")
    swapped = _state(pin=False, record_signers={b.device_id: _b64(other.signing_public_key),
                                                c.device_id: _b64(c.signing_public_key)})
    # B's key in the keyring is no longer the first one seen: a key file rewrite at the same epoch
    assert set(rr.trusted_signers(swapped)) == {_id("A"), c.device_id}
    assert rr.changed_signers(swapped, {b.device_id: _b64(b.signing_public_key)}) == {b.device_id}
    new_state, accepted = rr.apply_records(swapped, [_record("B", "C")], self_id=_id("A"))
    assert accepted == () and new_state == swapped


def test_pins_keep_the_first_key_and_confirming_repins() -> None:
    b = _identity("B")
    other = DeviceIdentity.generate("other")
    state = _state(pin=False, record_signers={b.device_id: _b64(other.signing_public_key)})
    pinned = rr.pin_signers(state)
    assert pinned.record_signers[b.device_id] == _b64(other.signing_public_key)  # never replaced
    assert pinned.record_signers[_id("C")] == _b64(_identity("C").signing_public_key)  # missing one added
    repinned = rr.repin_signers(pinned, [b.device_id])
    assert repinned.record_signers[b.device_id] == _b64(b.signing_public_key)
    assert b.device_id in rr.trusted_signers(repinned)


def test_legacy_state_members_are_not_record_signers() -> None:
    wifi = DeviceIdentity.generate("wifi-only")
    state = _state(members_epoch=None, members=(),
                   lan_peers=(_lan_peer(wifi.device_id, wifi.signing_public_key),))
    assert set(rr.trusted_signers(state)) == {_id("A"), wifi.device_id}


# --- reports of apply (security review I2, M2) -----------------------------------------------------


def test_apply_reports_a_refused_record_naming_this_device() -> None:
    # B removed C; C (removed) then signs a removal of A: refused on A, but reported
    state = _state()
    removed_c, _ = rr.apply_records(state, [_record("B", "C")], self_id=_id("A"))
    result = rr.apply(removed_c, [_record("C", "A")], self_id=_id("A"))
    assert result.new == () and result.state == removed_c
    assert result.issues == (("removal-refused", _id("C")),)


def _note(state: SyncGroupState, removed: list[str], signer: str | DeviceIdentity = "A") -> bytes:
    identity = _identity(signer) if isinstance(signer, str) else signer
    return rn.make_note(GroupKey(state.group_id, state.epoch, state.key), removed, identity)


def test_apply_with_a_held_note_refuses_the_lost_devices_mirror() -> None:
    # re-review round 3: A's lost rotation listed B; B's "B removes A" mirrors A's record but is refused
    state = _state()
    state, _ = rr.apply_records(state, [_record("A", "B")], self_id=_id("A"))
    state = dataclasses.replace(state, rotation_note=_note(state, [_id("B")]), note_bound=True)
    result = rr.apply(state, [_record("B", "A")], self_id=_id("A"))
    assert result.new == () and rr.removed_device_ids(result.state) == {_id("B")}
    assert result.issues == (("removal-refused", _id("B")),)


def test_apply_ignores_a_note_not_bound_to_its_epoch() -> None:
    # re-review R3-C1: a note found later at the epoch this device already holds (anyone with the key can
    # write one) refuses nothing; the round 2 mirror rule applies
    state = _state()
    state, _ = rr.apply_records(state, [_record("A", "B")], self_id=_id("A"))
    state = dataclasses.replace(state, rotation_note=_note(state, [_id("B")]))
    result = rr.apply(state, [_record("B", "A")], self_id=_id("A"))
    assert [r.device_id for r in result.new] == [_id("A")]
    assert result.issues == (("removal-conflict", ": ".join(sorted((_id("A"), _id("B"))))),)


def test_apply_ignores_a_note_that_lists_this_device() -> None:
    state = _state()
    state, _ = rr.apply_records(state, [_record("B", "C")], self_id=_id("A"))
    note = rn.verify_note(_note(state, [_id("A"), _id("B")], "C"), GroupKey(GROUP, 1, state.key))
    result = rr.apply(state, [_record("B", "dev-y")], self_id=_id("A"), note=note, members={_id("C")})
    assert result.voided == () and rr.removed_device_ids(result.state) == {_id("C"), "dev-y"}  # nothing refused
    bound = dataclasses.replace(state, rotation_note=note.raw, note_bound=True)
    assert rr.apply(bound, [_record("C", "dev-y")], self_id=_id("A")).issues == ()  # C is removed anyway
    assert rr.apply(bound, [], self_id=_id("A")).state == bound


def test_apply_voids_only_with_the_note_of_the_epoch_being_adopted() -> None:
    # on A, the lost B's record removing C was accepted before A took the key of a rotation that kept C in
    state = _state(lan_peers=(_lan_peer(_id("C"), _identity("C").signing_public_key),))
    early, _ = rr.apply_records(state, [_record("B", "C"), _record("A", "dev-x")], self_id=_id("A"))
    assert rr.removed_device_ids(early) == {_id("C"), "dev-x"}
    assert [p.get("revoked") for p in early.lan_peers] == [True]
    note = rn.verify_note(_note(early, [_id("B")]), GroupKey(GROUP, 1, early.key))
    result = rr.apply(early, [], self_id=_id("A"), note=note, members={_id("A"), _id("C")})
    assert rr.removed_device_ids(result.state) == {"dev-x"}  # only the overridden record goes
    assert [r.device_id for r in result.voided] == [_id("C")]
    assert result.issues == (("removal-voided", f"{_id('B')}: {_id('C')}"),)  # reported (R3-C1 fix 4)
    assert [p.get("revoked", False) for p in result.state.lan_peers] == [False]  # C is a member again
    bound = dataclasses.replace(result.state, rotation_note=note.raw, note_bound=True)
    assert rr.apply(bound, [_record("B", "C")], self_id=_id("A")).new == ()  # and stays one
    assert rr.apply(early, [], self_id=_id("A"), note=note, members={_id("A")}).voided == ()  # C not kept in
    # a held note, bound or not, never voids: only the run that takes the key with the note does
    for held in (dataclasses.replace(early, rotation_note=note.raw),
                 dataclasses.replace(early, rotation_note=note.raw, note_bound=True)):
        assert rr.apply(held, [], self_id=_id("A")).voided == ()


def test_apply_mirror_of_a_known_record_removes_both() -> None:
    # re-review N1: on D, the removed B's "B removes A" arrived before A's "A removes B"; both end up out
    state = _state(lan_peers=(_lan_peer(_id("B"), _identity("B").signing_public_key),))
    early, _ = rr.apply_records(state, [_record("B", "A")], self_id=_id("C"))
    assert rr.removed_device_ids(early) == {_id("A")}
    result = rr.apply(early, [_record("A", "B")], self_id=_id("C"))
    assert rr.removed_device_ids(result.state) == {_id("A"), _id("B")}
    assert [p.get("revoked") for p in result.state.lan_peers] == [True]
    assert result.issues == (("removal-conflict", ": ".join(sorted((_id("A"), _id("B"))))),)


def test_apply_reports_mutual_removal_once() -> None:
    state = _state(lan_peers=(_lan_peer(_id("B"), _identity("B").signing_public_key),))
    result = rr.apply(state, [_record("B", "C"), _record("C", "B")], self_id=_id("A"))
    assert {r.device_id for r in result.new} == {_id("B"), _id("C")}
    pair = ": ".join(sorted((_id("B"), _id("C"))))
    assert result.issues == (("removal-conflict", pair),)
    again = rr.apply(result.state, [_record("B", "C"), _record("C", "B")], self_id=_id("A"))
    assert again.issues == () and again.new == ()


def test_apply_reports_records_over_quota() -> None:
    state = _state()
    raws = [_record("B", f"dev-{i:03d}") for i in range(rr.MAX_PER_SIGNER + 2)]
    result = rr.apply(state, raws, self_id=_id("A"))
    assert len(result.new) == rr.MAX_PER_SIGNER
    assert [kind for kind, _ in result.issues] == ["removal-records-full"] * 2
    assert all(detail.startswith(_id("B") + ": ") for _, detail in result.issues)


# --- round 5: the note is signed; it has authority only from a trusted signer (security re-review R4-I1) ---


def _voids(state: SyncGroupState, note_raw: bytes, incoming: tuple[bytes, ...] = ()) -> rr.Applied:
    """apply() taking the key with *note_raw* (listing B), the new key file keeping A, C and dev-v."""
    note = rn.verify_note(note_raw, GroupKey(GROUP, 1, state.key))
    return rr.apply(state, incoming, self_id=_id("A"), note=note, members={_id("A"), _id("C"), "dev-v"})


def _lost_b_removed_dev_v() -> SyncGroupState:
    state, _ = rr.apply_records(_state(), [_record("B", "dev-v")], self_id=_id("A"))
    assert rr.removed_device_ids(state) == {"dev-v"}
    return state


def test_a_note_from_a_trusted_signer_has_authority() -> None:
    state = _lost_b_removed_dev_v()
    for signer in ("A", "C"):  # this device's own rotation; a pinned, confirmed member's
        result = _voids(state, _note(state, [_id("B")], signer))
        assert result.bound and [r.device_id for r in result.voided] == ["dev-v"], signer
        assert rr.apply(result.state, [_record("B", "dev-y")], self_id=_id("A"),
                        note=rn.verify_note(_note(state, [_id("B")], signer), GroupKey(GROUP, 1, state.key)),
                        members={_id("A")}).new == ()  # and B's records are refused


def test_a_note_from_an_untrusted_signer_has_no_authority() -> None:
    state = _lost_b_removed_dev_v()
    stranger = DeviceIdentity.generate()
    impostor = DeviceIdentity(_id("C"), stranger.signing_key, stranger.exchange_key)  # C's id, another key
    cases = {
        "unknown signer": (state, _note(state, [_id("B")], stranger)),
        "bad signature": (state, _note(state, [_id("B")], impostor)),
        "unconfirmed member": (dataclasses.replace(state, unacked_members=(_id("C"),)),
                               _note(state, [_id("B")], "C")),
        "no members recorded": (dataclasses.replace(state, members_epoch=None, members=()),
                                _note(state, [_id("B")], "C")),
    }
    for name, (st, raw) in cases.items():
        result = _voids(st, raw, (_record("B", "dev-y"),))
        assert not result.bound and result.voided == (), name
        assert "removal-voided" not in [k for k, _ in result.issues], name
        if name != "no members recorded":  # (there B is no trusted signer either)
            assert rr.removed_device_ids(result.state) == {"dev-v", "dev-y"}, name  # B's record is not refused


def test_a_note_from_a_removed_signer_has_no_authority() -> None:
    """The reviewer's V1 at the record level: A removed C (plain); C mints the next key with a note listing A.
    A's removal of C was accepted before the key: the note has no authority, nothing is voided."""
    state, _ = rr.apply_records(_state(), [_record("A", "C"), _record("B", "dev-v")], self_id=_id("A"))
    note = rn.verify_note(_note(state, [_id("B")], "C"), GroupKey(GROUP, 1, state.key))
    result = rr.apply(state, [_record("B", "dev-y")], self_id=_id("A"), note=note,
                      members={_id("A"), _id("C"), "dev-v"})
    assert not result.bound and result.voided == ()
    assert rr.removed_device_ids(result.state) == {_id("C"), "dev-v", "dev-y"}


def test_a_note_whose_signer_a_record_in_the_same_call_removes_has_no_authority() -> None:
    # simultaneous: which came first is unknown, so the note gets no say (round 2: fail closed)
    state = _lost_b_removed_dev_v()
    result = _voids(state, _note(state, [_id("B")], "C"), (_record("A", "C"),))
    assert not result.bound and result.voided == () and _id("C") in rr.removed_device_ids(result.state)
    # a record of a signer that is itself removed does not count
    gone, _ = rr.apply_records(state, [_record("A", "B")], self_id=_id("A"))
    result = _voids(gone, _note(gone, [_id("B")], "C"), (_record("B", "C"),))
    assert result.bound and _id("C") not in rr.removed_device_ids(result.state)


def test_a_refused_record_naming_a_member_is_reported_once_per_signer() -> None:
    # re-review R4-M2: a bound note refuses B's records; one naming a current member is no longer silent
    peer = _lan_peer("dev-w", _identity("C").signing_public_key)
    state = _state(lan_peers=(peer,))
    state = dataclasses.replace(state, rotation_note=_note(state, [_id("B")]), note_bound=True)
    result = rr.apply(state, [_record("B", "C"), _record("B", "dev-w"), _record("B", "dev-nobody")],
                      self_id=_id("A"))
    assert result.new == ()
    # re-review R5-M2: B is refused only because the note lists it, so it gets its own text
    assert result.issues == (("removal-refused-note", _id("B")),)
    # a signer a kept record removes is a removed device (listed in the note or not)
    gone, _ = rr.apply_records(_state(lan_peers=(peer,)), [_record("C", "B")], self_id=_id("A"))
    for st in (gone, dataclasses.replace(gone, rotation_note=_note(gone, [_id("B")]), note_bound=True)):
        result = rr.apply(st, [_record("B", "dev-w"), _record("B", "A")], self_id=_id("A"))
        assert result.issues == (("removal-refused", _id("B")), ("removal-refused-member", _id("B")))


def _bound_by(signer: str, removed: list[str]) -> SyncGroupState:
    """This device A holding a bound note of its epoch, signed by *signer*, listing *removed*."""
    state = _state()
    return dataclasses.replace(state, rotation_note=_note(state, [_id(n) for n in removed], signer),
                               note_bound=True)


def test_a_bound_note_loses_its_authority_when_a_trusted_record_names_its_signer() -> None:
    """Security re-review R5-M1: B suppressed "C removes B" and minted the key with a note listing C, which A
    bound. C republishes its record: A accepts it (C is listed, but pinned and confirmed), drops the binding
    for good (saved), reports it once, and accepts C's other records from then on."""
    state = _bound_by("B", ["C"])
    assert rr.apply(state, [_record("C", "dev-v")], self_id=_id("A")).new == ()  # refused while bound
    result = rr.apply(state, [_record("C", "B")], self_id=_id("A"))
    assert [r.device_id for r in result.new] == [_id("B")] and not result.bound
    assert not result.state.note_bound and result.state.rotation_note == state.rotation_note  # still gates
    assert ("removal-note-dropped", _id("B")) in result.issues
    assert rr.bound_note(result.state) is None
    again = rr.apply(result.state, [_record("C", "B"), _record("C", "dev-v")], self_id=_id("A"))
    assert [r.device_id for r in again.new] == ["dev-v"]  # refused before, accepted now
    assert "removal-note-dropped" not in [k for k, _ in again.issues]  # reported once
    assert rr.removed_device_ids(again.state) == {_id("B"), "dev-v"}


def test_a_dropped_binding_is_saved_even_when_nothing_is_accepted() -> None:
    # C's record naming B is over C's quota, so it is not kept; the binding still goes
    state = _bound_by("B", ["C"])
    own = tuple(_b64(_record("C", f"old-{i:02d}")) for i in range(rr.MAX_PER_SIGNER))
    state = dataclasses.replace(state, removals=own)
    result = rr.apply(state, [_record("C", "B")], self_id=_id("A"))
    assert result.new == () and not result.state.note_bound
    assert ("removal-note-dropped", _id("B")) in result.issues


def test_only_a_trusted_record_naming_the_signer_drops_the_binding() -> None:
    stranger = DeviceIdentity.generate()
    state = _bound_by("B", ["C"])
    cases = {
        "unknown signer": rr.make_record(stranger.signing_key, kind="drop", group_id=GROUP, device_id=_id("B"),
                                         epoch=1, signer=stranger.device_id, now=T),
        "bad signature": _record("C", "B", signer_key=stranger),
        "names another device": _record("C", "dev-v"),
    }
    for name, raw in cases.items():
        result = rr.apply(state, [raw], self_id=_id("A"))
        assert result.state.note_bound and "removal-note-dropped" not in [k for k, _ in result.issues], name
    # a device a kept record removes is no trusted signer: the lost device cannot drop its remover's note
    lost = _bound_by("A", ["B"])
    lost, _ = rr.apply_records(lost, [_record("A", "B")], self_id=_id("A"))
    assert lost.note_bound
    result = rr.apply(lost, [_record("B", "A")], self_id=_id("A"))
    assert result.state.note_bound and result.new == ()
    assert result.issues == (("removal-refused", _id("B")),)
    on_c = _bound_by("C", ["B"])  # another device's rotation, B removed by C's record on this device
    on_c, _ = rr.apply_records(on_c, [_record("C", "B")], self_id=_id("A"))
    result = rr.apply(on_c, [_record("B", "C")], self_id=_id("A"))
    assert result.state.note_bound and rr.removed_device_ids(result.state) == {_id("B")}


def test_a_listed_device_outside_the_key_file_cannot_end_a_binding() -> None:
    """Security re-review R6-M1: a lost Wi-Fi-only device L (still a trusted Wi-Fi peer here, its removal
    record suppressed) cannot end the binding of C's genuine note listing it; a listed member of the note's
    key file still can (rule 1)."""
    lost = DeviceIdentity.generate()
    state = _state(lan_peers=(_lan_peer(lost.device_id, lost.signing_public_key),))
    state = dataclasses.replace(state, rotation_note=_note(state, [lost.device_id], "C"), note_bound=True)
    assert lost.device_id in rr.trusted_signers(state)
    retaliation = rr.make_record(lost.signing_key, kind="drop", group_id=GROUP, device_id=_id("C"), epoch=1,
                                 signer=lost.device_id, now=T)
    result = rr.apply(state, [retaliation], self_id=_id("A"))
    assert result.state.note_bound and result.new == ()
    assert result.issues == (("removal-refused-note", lost.device_id),)
    listed = dataclasses.replace(state, rotation_note=_note(state, [_id("B")], "C"))
    result = rr.apply(listed, [_record("B", "C")], self_id=_id("A"))  # B is in the key file of epoch 1
    assert not result.state.note_bound and ("removal-note-dropped", _id("C")) in result.issues


def test_a_note_listing_a_member_of_its_key_file_has_no_authority() -> None:
    """Rule 2: a genuine rotation never lists a device its new key file keeps."""
    state = _lost_b_removed_dev_v()
    note = rn.verify_note(_note(state, [_id("B")], "C"), GroupKey(GROUP, 1, state.key))
    assert not rr.note_authority(state, note, members={_id("A"), _id("B"), _id("C")})
    assert rr.note_authority(state, note, members={_id("A"), _id("C")})
    assert rr.note_authority(state, note)  # no key file (a Wi-Fi-only group): nothing to compare
    result = rr.apply(state, [_record("B", "dev-y")], self_id=_id("A"), note=note,
                      members={_id("A"), _id("B"), _id("C"), "dev-v"})
    assert not result.bound and result.voided == ()
    assert rr.removed_device_ids(result.state) == {"dev-v", "dev-y"}  # B's record not refused
