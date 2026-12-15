"""Folder side of the removal fix wave (2026-11-26 security review C1, I1-I3, M1-M4): rotation notes, pinned
record signers, records that are hard to suppress, order-independent merge with quotas, cloud lag.

Formats: ``docs/formats/REMOVAL_RECORDS_V2.md``.
"""
from __future__ import annotations

import base64
import dataclasses
from pathlib import Path

import pytest
import test_sync_folder_transport as ftt
from cryptography.hazmat.primitives.asymmetric import ed25519
from test_sync_folder_transport import CHEAP, NOW, PW2, _group, _ring_path, kinds

from localvault.sync import folder_transport as ft
from localvault.sync import keyring as kr
from localvault.sync import removal
from localvault.sync import removal_records as rr
from localvault.sync import rotation_note as rn
from localvault.sync.group import GroupKey
from localvault.sync.pairing import DeviceIdentity
from localvault.sync.vault_bridge import epoch_reset_fields, save_sync_state
from localvault.sync.vault_bridge_state import MAX_LAN_PEERS

root = ftt.root  # the fixture
DAY = 86400


def _removed_dir(root: Path) -> Path:
    return root / ft.SYNC_DIR_NAME / removal.REMOVED_DIR_NAME


def _record_of(dev, device_id: str, *, kind: str = "drop", now: int = NOW) -> bytes:
    st = dev.state
    return rr.make_record(st.identity().signing_key, kind=kind, group_id=st.group_id, device_id=device_id,
                          epoch=st.epoch, signer=st.device_id, now=now)


def _pairs(report) -> list[tuple[str, str]]:
    return [(i.kind, i.detail) for i in report.issues]


def _removed(dev) -> set[str]:
    return rr.removed_device_ids(dev.state)


def _drop(dev, *ids: str, run: bool = True, now: int = NOW):
    return ft.drop_folder_members(dev.root, dev.session, dev.lease, list(ids), install_id=dev.install, now=now,
                                  run=run, _kdf_override=CHEAP)


def _rotate(dev, remove=(), password: str = PW2, run: bool = True):
    return ft.rotate_folder_group(dev.root, dev.session, dev.lease, password, remove=list(remove),
                                  install_id=dev.install, now=NOW, run=run, _kdf_override=CHEAP)


def _note_path(root: Path, epoch: int) -> Path:
    return _removed_dir(root) / rn.note_name(epoch)


# --- R1: rotation note --------------------------------------------------------------------------


def test_rotation_writes_the_note_before_the_key_file(tmp_path: Path, root: Path, monkeypatch) -> None:
    a, b, c = _group(tmp_path, root)
    _drop(a, b.device_id)
    seen: list[bool] = []
    real = ft.FolderSync.write_keyring

    def spy(self, ring, *, expected):
        seen.append(_note_path(root, 2).exists())
        return real(self, ring, expected=expected)

    monkeypatch.setattr(ft.FolderSync, "write_keyring", spy)
    _rotate(a, remove=[c.device_id])
    assert seen == [True]
    note = rn.verify_note(_note_path(root, 2).read_bytes(), a.gk())
    assert set(note.removed) == {b.device_id, c.device_id}  # earlier removals and this rotation's
    assert a.state.rotation_note == note.raw


def test_password_change_writes_a_note(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    _rotate(a)  # Change sync password: no removal, still a note
    assert rn.verify_note(_note_path(root, 2).read_bytes(), a.gk()).removed == ()


def test_note_write_failure_leaves_the_key_file_alone(tmp_path: Path, root: Path, monkeypatch) -> None:
    a, b = _group(tmp_path, root, 2)
    before = _ring_path(root).read_bytes()
    monkeypatch.setattr(ft.FolderSync, "write_rotation_note", lambda self, epoch, note: False)
    with pytest.raises(ft.FolderSyncError) as info:
        _rotate(a)
    assert info.value.reason == "write-failed"
    assert _ring_path(root).read_bytes() == before and a.state.epoch == 1


def test_adopting_device_stores_the_note_and_looks_again_without_one(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    _rotate(a, remove=[c.device_id])
    note = _note_path(root, 2)
    saved = note.read_bytes()
    note.unlink()
    b.sync()
    assert b.state.epoch == 2 and b.state.rotation_note is None
    note.write_bytes(b"{garbage}")
    b.sync()
    assert b.state.rotation_note is None  # a bad note is never stored
    note.write_bytes(saved)
    b.sync()
    assert b.state.rotation_note == saved


def test_rotator_writes_its_note_back_when_the_folder_lost_it(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    _rotate(a)
    saved = _note_path(root, 2).read_bytes()
    _note_path(root, 2).write_bytes(b"overwritten")
    a.sync()
    assert _note_path(root, 2).read_bytes() == saved


def test_the_note_bound_never_blocks_a_rotation(tmp_path: Path, root: Path) -> None:
    # re-review N3: every record slot used, every Wi-Fi slot a revoked peer; a password change still works
    a, b = _group(tmp_path, root, 2)
    known = tuple(base64.b64encode(rr.make_record(ed25519.Ed25519PrivateKey.generate(), kind="drop",
                                                  group_id=a.state.group_id, device_id=f"gone-{i:03d}", epoch=1,
                                                  signer=f"signer-{i // 16:02d}", now=NOW)).decode()
                  for i in range(rr.MAX_RECORDS))
    peers = tuple({"device_id": f"wifi-{i:02d}", "revoked": True} for i in range(MAX_LAN_PEERS))
    save_sync_state(a.session, dataclasses.replace(a.state, removals=known, lan_peers=peers))
    _rotate(a, remove=[b.device_id])
    note = rn.verify_note(_note_path(root, 2).read_bytes(), GroupKey(a.state.group_id, 2, a.state.key))
    assert len(note.removed) == rr.MAX_RECORDS + MAX_LAN_PEERS + 1 <= rn.MAX_NOTE_REMOVED


# --- R2: pinned record signers --------------------------------------------------------------------


def _swap_member_key(root: Path, gk: GroupKey, device_id: str) -> ed25519.Ed25519PrivateKey:
    """Someone holding G rewrites the key file at the same epoch with a new signing key for *device_id*."""
    new = ed25519.Ed25519PrivateKey.generate()
    new_b64 = base64.b64encode(new.public_key().public_bytes_raw()).decode()
    path = _ring_path(root)
    ring = kr.parse_keyring(path.read_bytes())
    for m in ring["members"]:
        if m["device_id"] == device_id:
            m["signing_public"] = new_b64
            m["signing_proof"] = base64.b64encode(new.sign(kr._proof_message(
                ring["group_id"], m["device_id"], m["exchange_public"], new_b64))).decode()
    path.write_bytes(kr.canonical_json(kr._finish(ring, gk, None, ring["prev_mac"])))
    return new


def test_key_file_swap_of_a_member_signing_key_is_not_trusted(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    forged_key = _swap_member_key(root, a.gk(), b.device_id)
    report = a.sync(NOW + 1)
    assert "signer-changed" in kinds(report)
    assert b.device_id in a.state.unacked_members  # unconfirmed until "These are my devices"
    forged = rr.make_record(forged_key, kind="drop", group_id=a.state.group_id, device_id=c.device_id, epoch=1,
                            signer=b.device_id, now=NOW)
    _removed_dir(root).mkdir(parents=True, exist_ok=True)
    (_removed_dir(root) / f"{c.device_id}{rr.RECORD_SUFFIX}").write_bytes(forged)
    a.sync(NOW + 2)
    assert c.device_id not in _removed(a) and c.device_id in a.state.members
    # confirming B re-pins its record-signing key to the one in the key file
    ft.acknowledge_members(a.session, a.lease, [b.device_id], install_id=a.install)
    assert a.state.record_signers[b.device_id] == base64.b64encode(
        forged_key.public_key().public_bytes_raw()).decode()
    a.sync(NOW + 3)
    assert c.device_id in _removed(a)


def test_legacy_state_trusts_no_member_until_its_first_run(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    save_sync_state(a.session, dataclasses.replace(a.state, members_epoch=None, members=()))
    assert set(rr.trusted_signers(a.state)) == {a.device_id}
    a.sync()
    assert {b.device_id, c.device_id} <= set(rr.trusted_signers(a.state))


# --- R3: folder records are hard to suppress -------------------------------------------------------


def test_64_garbage_files_cannot_hide_a_record(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    folder = _removed_dir(root)
    folder.mkdir(parents=True, exist_ok=True)
    for i in range(70):  # valid-id names that sort before every uuid
        (folder / f"0000-{i:03d}{rr.RECORD_SUFFIX}").write_bytes(b"{}")
    (folder / f"{c.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, c.device_id))
    report = b.sync()
    assert c.device_id in _removed(b)
    assert ("removal-records-unreadable" in kinds(report)) and "member-dropped" not in kinds(report)


def test_record_under_another_devices_name_is_not_read(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    folder = _removed_dir(root)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{a.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, c.device_id))
    (folder / f"not an id{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, c.device_id))
    report = b.sync()
    assert c.device_id not in _removed(b)
    assert "removal-records-unreadable" in kinds(report)


def test_folder_read_is_bounded(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    folder = _removed_dir(root)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"big{rr.RECORD_SUFFIX}").write_bytes(b"x" * (rr.MAX_RECORD_BYTES + 1))
    fs = ft.FolderSync(root, install_id=b.install, _kdf_override=CHEAP)
    records, unreadable = fs.read_removal_records()
    assert records == [] and unreadable == 1
    for i in range(ft.MAX_RECORD_FILES + 5):
        (folder / f"n{i:04d}{rr.RECORD_SUFFIX}").write_bytes(b"{}")
    records, unreadable = fs.read_removal_records()
    assert records == [] and unreadable == 1 + ft.MAX_RECORD_FILES + 5  # past the bound: counted, not read


def test_garbage_under_a_records_own_name_is_repaired_by_the_remover(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    _drop(a, c.device_id, run=False)
    path = _removed_dir(root) / f"{c.device_id}{rr.RECORD_SUFFIX}"
    expected = path.read_bytes()
    path.write_bytes(b'{"format":2}')
    report = b.sync()
    assert ("member-dropped", c.device_id) in _pairs(report) and "removal-records-unreadable" in kinds(report)
    a.sync()
    assert path.read_bytes() == expected
    assert "member-dropped" not in kinds(b.sync())


def test_two_honest_records_for_one_device_do_not_ping_pong(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    _drop(a, c.device_id, run=False)
    path = _removed_dir(root) / f"{c.device_id}{rr.RECORD_SUFFIX}"
    b_record = _record_of(b, c.device_id)
    path.write_bytes(b_record)  # B removed C at the same time; its record replaced A's file
    a.sync()
    assert path.read_bytes() == b_record  # a valid record of a trusted signer stays


# --- R4: order-independent merge, quotas, reports --------------------------------------------------


def test_backdated_retaliation_in_the_folder(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    _drop(a, b.device_id, run=False)
    folder = _removed_dir(root)
    (folder / f"{a.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(b, a.device_id, now=0))
    (folder / f"{c.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(b, c.device_id, now=0))
    report = c.sync()
    assert "removed-by-device" not in kinds(report)  # B's record naming C is refused
    assert {a.device_id, b.device_id} <= _removed(c)  # A and B removed each other: both out
    assert ("removal-conflict", ": ".join(sorted((a.device_id, b.device_id)))) in _pairs(report)
    report = a.sync()
    # On A as well: B's removal of A mirrors A's own record, so both are out (re-review N1); B's removal of
    # C is refused.
    assert ("removed-by-device", b.device_id) in _pairs(report)
    assert c.device_id not in _removed(a)


def test_a_lost_rotation_overrides_the_lost_devices_removal_of_a_third_device(tmp_path: Path, root: Path) -> None:
    """Re-review rounds 3 and 5: the lost B removed C, and only C got it (C stopped syncing); A's lost rotation
    (its note, signed by A, lists B; its key file keeps A and C) is authoritative on C: A is a trusted
    signer there that no record removes."""
    a, b, c = _group(tmp_path, root)
    lost = _record_of(b, c.device_id, now=0)
    early, _ = rr.apply_records(c.state, [lost], self_id=c.device_id)
    save_sync_state(c.session, early)
    assert ("removed-by-device", b.device_id) in _pairs(c.sync())
    _rotate(a, remove=[b.device_id])  # lost removal: new key, note listing B, record A removes B
    (_removed_dir(root) / f"{c.device_id}{rr.RECORD_SUFFIX}").write_bytes(lost)  # B's, also in the folder
    report = c.sync()
    assert c.state.epoch == 2 and "removed-by-device" not in kinds(report)
    assert _removed(c) == {b.device_id} and c.device_id in c.state.members
    assert ("removal-voided", f"{b.device_id}: {c.device_id}") in _pairs(report)
    assert a.state.note_bound and c.state.note_bound  # own rotation; adopted with the key, signer trusted
    assert "removed-by-device" not in kinds(c.sync()) and _removed(c) == {b.device_id}


def test_a_lost_rotation_after_the_retaliation_leaves_both_out(tmp_path: Path, root: Path) -> None:
    """Round 5 consequence: D accepted the lost B's "B removes A" before A's rotation, so A is removed on D
    and A's note has no authority there: the round 2 result, both out (fail closed)."""
    a, b, d = _group(tmp_path, root)
    retaliation = _record_of(b, a.device_id, now=0)
    early, _ = rr.apply_records(d.state, [retaliation], self_id=d.device_id)  # D got it while offline
    save_sync_state(d.session, early)
    _rotate(a, remove=[b.device_id])
    (_removed_dir(root) / f"{a.device_id}{rr.RECORD_SUFFIX}").write_bytes(retaliation)  # B, still in the folder
    report = d.sync()
    assert d.state.epoch == 2 and "removal-voided" not in kinds(report) and not d.state.note_bound
    assert {a.device_id, b.device_id} <= _removed(d)
    report = a.sync()  # on A (its own note is bound), B's mirror of A's record is refused; A keeps syncing
    assert ("removal-refused", b.device_id) in _pairs(report) and "removed-by-device" not in kinds(report)
    assert _removed(a) == {b.device_id} and a.state.epoch == 2 and a.state.note_bound


def test_a_note_that_arrives_after_the_key_is_kept_for_handover_only(tmp_path: Path, root: Path) -> None:
    a, b, d = _group(tmp_path, root)
    early, _ = rr.apply_records(d.state, [_record_of(b, a.device_id, now=0)], self_id=d.device_id)
    save_sync_state(d.session, early)
    _rotate(a, remove=[b.device_id])
    saved = _note_path(root, 2).read_bytes()
    _note_path(root, 2).unlink()
    d.sync()  # the key without its note
    assert d.state.epoch == 2 and d.state.rotation_note is None
    _note_path(root, 2).write_bytes(saved)
    report = d.sync()
    assert d.state.rotation_note == saved and not d.state.note_bound
    assert "removal-voided" not in kinds(report) and a.device_id in _removed(d)  # round 2: both out


def test_a_note_planted_at_the_current_epoch_changes_nothing(tmp_path: Path, root: Path) -> None:
    """Re-review R3-C1: B, removed by A without a new password, keeps the key: it adds itself back to the key
    file at the same epoch and plants a note listing A. A's removal of B stays everywhere, no record of A
    is refused, nothing is un-revoked.  (A mirror record "B removes A" is the round 2 trade-off: both out.)"""
    a, b, c = _group(tmp_path, root)
    peer_b = {"device_id": b.device_id, "group_id": c.state.group_id, "name": "b",
              "signing_public": base64.b64encode(b.state.identity().signing_public_key).decode("ascii")}
    save_sync_state(c.session, dataclasses.replace(c.state, lan_peers=(peer_b,)))
    _drop(a, b.device_id)
    c.sync()
    assert b.device_id in _removed(c) and c.state.lan_peers[0].get("revoked") is True
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    ring, _ = kr.join_with_password(ring, ftt.PW, b.state.identity(), "b", _kdf_override=CHEAP)
    _ring_path(root).write_bytes(kr.canonical_json(ring))
    gk = b.gk()
    _note_path(root, gk.epoch).write_bytes(rn.make_note(gk, [a.device_id], b.state.identity()))
    for dev in (c, a):
        report = dev.sync()
        assert "removed-by-device" not in kinds(report) and "removal-voided" not in kinds(report)
        assert b.device_id in _removed(dev) and a.device_id not in _removed(dev)
        assert not dev.state.note_bound
    assert c.state.lan_peers[0].get("revoked") is True
    (_removed_dir(root) / f"dev-x{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, "dev-x"))
    c.sync()
    assert "dev-x" in _removed(c)  # A's records are still accepted
    _drop(a, c.device_id)  # and A can still remove
    assert c.device_id in _removed(a)


def test_a_key_change_minted_by_a_removed_device_cannot_undo_its_removal(tmp_path: Path, root: Path) -> None:
    """Security re-review R4-I1 (V1): A removes B without a new password. B, which keeps the key, adds itself
    back, mints the next key file and writes the note for it, signed by B and listing A. C adopts the key
    (the accepted residual) but B's note has no authority there: B is removed on C. A's removal of B stays,
    A's records are still accepted, B's Wi-Fi entry stays revoked, B's mirror leaves both out."""
    a, b, c = _group(tmp_path, root)
    peer_b = {"device_id": b.device_id, "group_id": c.state.group_id, "name": "b",
              "signing_public": base64.b64encode(b.state.identity().signing_public_key).decode("ascii")}
    save_sync_state(c.session, dataclasses.replace(c.state, lan_peers=(peer_b,)))
    _drop(a, b.device_id)
    c.sync()
    assert b.device_id in _removed(c)
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    ring, _ = kr.join_with_password(ring, ftt.PW, b.state.identity(), "b", _kdf_override=CHEAP)
    new_ring, new_gk = kr.rotate(ring, b.gk(), b.state.identity(), PW2, _kdf_override=CHEAP)
    _note_path(root, new_gk.epoch).write_bytes(rn.make_note(new_gk, [a.device_id], b.state.identity()))
    _ring_path(root).write_bytes(kr.canonical_json(new_ring))
    report = c.sync()
    assert c.state.epoch == new_gk.epoch  # the forged key change itself is the accepted residual
    assert "removal-voided" not in kinds(report) and not c.state.note_bound
    assert b.device_id in _removed(c) and a.device_id not in _removed(c)
    assert c.state.lan_peers[0].get("revoked") is True
    (_removed_dir(root) / f"dev-x{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, "dev-x"))
    report = c.sync()
    assert "dev-x" in _removed(c) and "removal-refused-member" not in kinds(report)  # A's records count
    (_removed_dir(root) / f"{a.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(b, a.device_id))
    c.sync()
    assert {a.device_id, b.device_id} <= _removed(c)  # B's mirror: round 2, both out, never "A out, B in"
    assert c.state.lan_peers[0].get("revoked") is True


def test_a_suppressed_removal_cannot_keep_a_forged_key_change_in_force(tmp_path: Path, root: Path) -> None:
    """Security re-review R5-M1 and R6-M1 rule 2: A removes B without a new password; B deletes A's record from
    the folder before C reads it, mints the next key file (keeping A in, to stay unnoticed) and writes its own
    signed note listing A. A genuine rotation never lists a device its key file keeps, so the note has no
    authority on C: A's records count, and once A writes its record back B is out."""
    a, b, c = _group(tmp_path, root)
    _drop(a, b.device_id, run=False)
    (_removed_dir(root) / f"{b.device_id}{rr.RECORD_SUFFIX}").unlink()  # B suppresses A's record
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    ring, _ = kr.join_with_password(ring, ftt.PW, b.state.identity(), "b", _kdf_override=CHEAP)
    new_ring, new_gk = kr.rotate(ring, b.gk(), b.state.identity(), PW2, _kdf_override=CHEAP)
    assert a.device_id in {m["device_id"] for m in new_ring["members"]}
    _note_path(root, new_gk.epoch).write_bytes(rn.make_note(new_gk, [a.device_id], b.state.identity()))
    _ring_path(root).write_bytes(kr.canonical_json(new_ring))
    c.sync()
    assert c.state.epoch == new_gk.epoch and not c.state.note_bound and b.device_id not in _removed(c)
    assert c.state.rotation_note is not None  # kept: it still gates the Wi-Fi handover
    (_removed_dir(root) / f"dev-x{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, "dev-x"))
    report = c.sync()
    assert "dev-x" in _removed(c) and "removal-refused-note" not in kinds(report)  # A's records count
    a.sync()  # A writes its record back
    assert (_removed_dir(root) / f"{b.device_id}{rr.RECORD_SUFFIX}").exists()
    c.sync()
    assert b.device_id in _removed(c) and a.device_id not in _removed(c)


def _wifi_only(dev, identity) -> None:
    """Pin *identity* as a Wi-Fi peer of *dev* (a device paired only over Wi-Fi, never in the key file)."""
    peer = {"device_id": identity.device_id, "group_id": dev.state.group_id, "name": "phone",
            "signing_public": base64.b64encode(identity.signing_public_key).decode("ascii")}
    save_sync_state(dev.session, dataclasses.replace(dev.state, lan_peers=(*dev.state.lan_peers, peer)))


def test_a_lost_wifi_only_device_cannot_end_its_removers_binding(tmp_path: Path, root: Path) -> None:
    """Security re-review R6-M1: A's genuine lost rotation removes the Wi-Fi-only phone L (note signed by A
    listing L). L deletes A's record for it before C reads it, so L is still a trusted Wi-Fi peer on C, and
    posts "L removes A". L is not in the key file of the note's epoch: C keeps A's binding, refuses L's
    record, A stays in; when A writes its record back L is out."""
    a, b, c = _group(tmp_path, root)
    lost = DeviceIdentity.generate()
    _wifi_only(a, lost)
    _wifi_only(c, lost)
    _rotate(a, remove=[lost.device_id], run=False)
    assert lost.device_id in rn.verify_note(_note_path(root, 2).read_bytes(), a.gk()).removed
    (_removed_dir(root) / f"{lost.device_id}{rr.RECORD_SUFFIX}").unlink()  # L suppresses A's record
    c.sync()
    assert c.state.epoch == 2 and c.state.note_bound and lost.device_id in rr.trusted_signers(c.state)
    retaliation = rr.make_record(lost.signing_key, kind="drop", group_id=c.state.group_id,
                                 device_id=a.device_id, epoch=2, signer=lost.device_id, now=NOW)
    (_removed_dir(root) / f"{a.device_id}{rr.RECORD_SUFFIX}").write_bytes(retaliation)
    report = c.sync()
    assert c.state.note_bound and a.device_id not in _removed(c)
    assert ("removal-refused-note", lost.device_id) in _pairs(report)
    a.sync()  # A writes its record for L back (L's record is in A's file, L's own file was deleted)
    c.sync()
    assert lost.device_id in _removed(c) and a.device_id not in _removed(c) and c.state.note_bound


def test_every_honest_rotation_writes_a_note_with_authority(tmp_path: Path, root: Path) -> None:
    """R6-M1 rule 2 regression: a lost removal and Change sync password (also with a folder member revoked only
    over Wi-Fi, which the new key file keeps) write notes that list no kept member, so they bind on the
    rotator and on the device that adopts them."""
    a, b, c = _group(tmp_path, root)
    entry = {"device_id": b.device_id, "group_id": a.state.group_id, "name": "b", "revoked": True,
             "signing_public": base64.b64encode(b.state.identity().signing_public_key).decode("ascii")}
    save_sync_state(a.session, dataclasses.replace(a.state, lan_peers=(entry,)))  # revoked over Wi-Fi only
    _rotate(a)  # Change sync password
    members = {m["device_id"] for m in kr.parse_keyring(_ring_path(root).read_bytes())["members"]}
    assert b.device_id in members
    assert b.device_id not in rn.verify_note(_note_path(root, 2).read_bytes(), a.gk()).removed
    assert a.state.note_bound
    c.sync()
    assert c.state.epoch == 2 and c.state.note_bound
    _rotate(a, remove=[b.device_id], password="third sync password")  # lost removal
    note = rn.verify_note(_note_path(root, 3).read_bytes(), a.gk())
    assert note.removed == (b.device_id,) and a.state.note_bound
    c.sync()
    assert c.state.epoch == 3 and c.state.note_bound and _removed(c) == {b.device_id}


def test_plain_removal_over_quota_fails_before_any_write(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    own = tuple(base64.b64encode(_record_of(a, f"old-{i:02d}")).decode() for i in range(rr.MAX_PER_SIGNER))
    save_sync_state(a.session, dataclasses.replace(a.state, removals=own))
    before = _ring_path(root).read_bytes()
    with pytest.raises(ft.FolderSyncError) as info:
        _drop(a, c.device_id)
    assert info.value.reason == "removal-records-full"
    assert _ring_path(root).read_bytes() == before
    assert not (_removed_dir(root) / f"{c.device_id}{rr.RECORD_SUFFIX}").exists()


def test_lost_rotation_over_quota_still_rotates_and_reports(tmp_path: Path, root: Path) -> None:
    """The new key already cuts the lost device off: its record not kept is reported, never written."""
    a, b, c = _group(tmp_path, root)
    own = tuple(base64.b64encode(_record_of(a, f"old-{i:02d}")).decode() for i in range(rr.MAX_PER_SIGNER))
    save_sync_state(a.session, dataclasses.replace(a.state, removals=own))
    report = _rotate(a, [c.device_id])
    assert a.state.epoch == 2 and c.device_id not in a.state.members
    assert ("removal-records-full", f"{a.device_id}: {c.device_id}") in _pairs(report)
    assert not (_removed_dir(root) / f"{c.device_id}{rr.RECORD_SUFFIX}").exists()


def test_key_file_refused_after_the_records_still_removes(tmp_path: Path, root: Path, monkeypatch) -> None:
    a, b, c = _group(tmp_path, root)

    def changed(self, ring, *, expected):
        raise ft.FolderSyncError("keyring-changed", "another device changed the keyring; try again")

    monkeypatch.setattr(ft.FolderSync, "write_keyring", changed)
    _drop(a, c.device_id, run=False)  # no error: the records are out, so the removal took effect
    monkeypatch.undo()
    assert c.device_id in _removed(a) and c.device_id not in a.state.members
    assert "member-dropped" not in kinds(b.sync())


# --- R5: cloud lag never writes back --------------------------------------------------------------


def _lagging_b(tmp_path: Path, root: Path):
    a, b = _group(tmp_path, root, 2)
    old = _ring_path(root).read_bytes()
    _rotate(a)
    new = _ring_path(root).read_bytes()
    save_sync_state(b.session, dataclasses.replace(b.state, epoch=2, key=a.state.key, keyring=new, members_epoch=2,
                                                   **epoch_reset_fields(b.state)))
    _ring_path(root).write_bytes(old)  # the folder still shows epoch 1 on B's side
    return a, b, old, new


def test_cloud_lag_writes_nothing_and_waits(tmp_path: Path, root: Path) -> None:
    a, b, old, new = _lagging_b(tmp_path, root)
    own = b.own_file.read_bytes() if b.own_file.exists() else None
    report = b.sync()
    assert kinds(report) == [] and report.wrote is False
    assert _ring_path(root).read_bytes() == old and b.state.epoch == 2 and b.state.cloud_lag_since == NOW
    assert (b.own_file.read_bytes() if b.own_file.exists() else None) == own
    b.sync(NOW + DAY - 1)
    assert _ring_path(root).read_bytes() == old and b.state.cloud_lag_since == NOW
    _ring_path(root).write_bytes(new)  # the cloud client caught up
    assert kinds(b.sync(NOW + DAY)) == [] and b.state.cloud_lag_since == 0


def test_cloud_lag_falls_back_to_restore_after_a_day(tmp_path: Path, root: Path) -> None:
    a, b, old, new = _lagging_b(tmp_path, root)
    b.sync()
    report = b.sync(NOW + DAY + 1)
    assert kinds(report)[0] == "keyring-restored"
    assert _ring_path(root).read_bytes() == new and b.state.cloud_lag_since == 0
