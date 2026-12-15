"""Plain removal of a folder member: no key change, a removal record, no false warnings (2026-11-26).

Spec: ``docs/superpowers/specs/2026-11-26-remove-device-without-password-design.md`` sections B and D;
records: ``docs/formats/REMOVAL_RECORDS_V2.md``.
"""
from __future__ import annotations

import base64
import dataclasses
from pathlib import Path

import pytest
import test_sync_folder_transport as ftt
from test_sync_folder_transport import CHEAP, NOW, PW, PW2, _device, _group, _ring_path, _web, kinds

from localvault.sync import folder_transport as ft
from localvault.sync import keyring as kr
from localvault.sync import removal
from localvault.sync import removal_records as rr
from localvault.sync.vault_bridge import load_kept_identity, save_sync_state

root = ftt.root  # the fixture


def _drop(dev, *ids: str, run: bool = True, now: int = NOW):
    return ft.drop_folder_members(dev.root, dev.session, dev.lease, list(ids), install_id=dev.install, now=now,
                                  run=run, _kdf_override=CHEAP)


def _removed_dir(root: Path) -> Path:
    return root / ft.SYNC_DIR_NAME / removal.REMOVED_DIR_NAME


def _members(root: Path) -> set[str]:
    return {m["device_id"] for m in kr.parse_keyring(_ring_path(root).read_bytes())["members"]}


def _pairs(report) -> list[tuple[str, str]]:
    return [(i.kind, i.detail) for i in report.issues]


def _record_of(dev, device_id: str, *, kind: str = "drop", now: int = NOW) -> bytes:
    st = dev.state
    return rr.make_record(st.identity().signing_key, kind=kind, group_id=st.group_id, device_id=device_id,
                          epoch=st.epoch, signer=st.device_id, now=now)


def test_drop_keeps_password_and_epoch(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    epoch, key = a.state.epoch, a.state.key
    c_id = c.device_id
    _drop(a, c_id)
    assert a.state.epoch == epoch and a.state.key == key
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    assert ring["epoch"] == epoch and c_id not in _members(root)
    assert not c.own_file.exists()
    assert c_id not in a.state.members
    # A new device still joins with the old sync password.
    d = _device(tmp_path, "d", root)
    ft.join_folder_group(root, d.session, d.lease, PW, "PC D", install_id=d.install, now=NOW, _kdf_override=CHEAP)
    assert d.state.epoch == epoch and d.device_id in _members(root)


def test_drop_other_device_sees_no_member_dropped(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    c_id = c.device_id
    _drop(a, c_id)
    report = b.sync()
    assert "member-dropped" not in kinds(report) and "member-added" not in kinds(report)
    assert c_id not in b.state.members
    assert rr.parse_record(base64.b64decode(b.state.removals[0])).device_id == c_id
    assert "member-dropped" not in kinds(b.sync())  # and not later either
    assert "member-dropped" not in kinds(a.sync())


def test_drop_without_record_still_warns(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    path = _ring_path(root)
    ring = kr.parse_keyring(path.read_bytes())
    trusted = a.gk()
    path.write_bytes(kr.canonical_json(kr.drop_members(ring, trusted, a.state.identity(), [c.device_id],
                                                       _kdf_override=CHEAP)))
    assert ("member-dropped", c.device_id) in _pairs(b.sync())
    assert ("member-dropped", c.device_id) in _pairs(b.sync())


def test_dropped_device_reports_removed_by_device_and_is_not_erased(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    _web(c, "kept-on-c")
    c.sync()
    c_id, a_id = c.device_id, a.device_id
    _drop(a, c_id)
    assert not c.own_file.exists()
    before = sorted(p.name for p in (root / ft.SYNC_DIR_NAME).rglob("*"))
    report = c.sync()
    assert ("removed-by-device", a_id) in _pairs(report)
    assert "member-dropped" not in kinds(report)
    assert not c.own_file.exists()  # wrote no device file
    assert sorted(p.name for p in (root / ft.SYNC_DIR_NAME).rglob("*")) == before
    assert removal.check_file(removal.watch_path(c.session.path), install_id=c.install) is None
    assert not any(_removed_dir(root).glob("*" + removal.NOTICE_SUFFIX))
    assert c.labels() == ["kept-on-c"]  # its vault is kept
    assert ("removed-by-device", a_id) in _pairs(c.sync())  # stays stopped


def test_drop_several_members_one_record_each(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    ids = sorted([b.device_id, c.device_id])
    _drop(a, *ids)
    names = sorted(p.name for p in _removed_dir(root).iterdir())
    assert names == sorted(f"{d}{rr.RECORD_SUFFIX}" for d in ids)
    for dev_id in ids:
        rec = rr.verify_record((_removed_dir(root) / f"{dev_id}{rr.RECORD_SUFFIX}").read_bytes(),
                               group_id=a.state.group_id, signers=rr.trusted_signers(a.state))
        assert (rec.kind, rec.device_id, rec.signer, rec.epoch) == ("drop", dev_id, a.device_id, a.state.epoch)
    assert _members(root) == {a.device_id}
    assert len(a.state.removals) == 2 and set(a.state.members) == {a.device_id}


def test_drop_refuses_self_and_unknown(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    with pytest.raises(ft.FolderSyncError) as info:
        _drop(a, a.device_id)
    assert info.value.reason == "cannot-remove-self"
    with pytest.raises(ft.FolderSyncError) as info:
        _drop(a, "nobody-here")
    assert info.value.reason == "not-member"
    assert not _removed_dir(root).exists()


def test_lost_rotation_writes_v1_notice_and_lost_record(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    c_id = c.device_id
    ft.rotate_folder_group(root, a.session, a.lease, PW2, remove=[c_id], install_id=a.install, now=NOW,
                           _kdf_override=CHEAP)
    assert (_removed_dir(root) / removal.notice_name(c_id)).exists()
    raw = (_removed_dir(root) / f"{c_id}{rr.RECORD_SUFFIX}").read_bytes()
    rec = rr.verify_record(raw, group_id=a.state.group_id, signers=rr.trusted_signers(a.state))
    assert (rec.kind, rec.epoch, rec.signer) == ("lost", a.state.epoch, a.device_id)
    assert a.state.removals == (base64.b64encode(raw).decode("ascii"),)
    assert kinds(c.sync()) == ["rejoin-required", "removal-notice"]  # today's notice still works
    report = b.sync()
    assert "member-dropped" not in kinds(report)
    assert len(b.state.removals) == 1


def test_join_with_password_after_drop_uses_new_id(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    old = c.device_id
    _drop(a, old)
    c.sync()
    ft.join_folder_group(root, c.session, c.lease, PW, "PC C again", install_id=c.install, now=NOW,
                         _kdf_override=CHEAP)
    assert c.device_id != old and c.device_id in _members(root)
    assert "removed-by-device" not in kinds(c.sync())


def test_kept_id_with_a_record_in_the_folder_joins_under_a_new_id(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    old = c.device_id
    assert ft.leave_folder_group(c.session, c.lease, install_id=c.install) is True
    assert load_kept_identity(c.session) is not None
    # The keyring still lists the kept id; only the record in removed/ says it was removed.
    _removed_dir(root).mkdir(parents=True, exist_ok=True)
    (_removed_dir(root) / f"{old}{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, old))
    assert old in _members(root)
    ft.join_folder_group(root, c.session, c.lease, PW, "PC C again", install_id=c.install, now=NOW, run=False,
                         _kdf_override=CHEAP)
    assert c.device_id != old


def test_record_learned_before_the_key_file_is_not_member_added(tmp_path: Path, root: Path) -> None:
    """A device that accepted a record (e.g. over Wi-Fi) before its cloud client downloaded the rewritten
    key file: the stale key file still lists the removed id, which is neither added nor dropped."""
    a, b, c = _group(tmp_path, root)
    c_id = c.device_id
    raw = _record_of(a, c_id)
    st, new = rr.apply_records(b.state, [raw], self_id=b.device_id)
    assert new
    save_sync_state(b.session, st)
    assert c_id in _members(root)  # key file not rewritten yet
    report = b.sync()
    assert "member-added" not in kinds(report) and "member-dropped" not in kinds(report)
    assert c_id not in b.state.members and c_id not in b.state.unacked_members
    # Now the rewritten key file arrives: still no warning.
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    _ring_path(root).write_bytes(kr.canonical_json(kr.drop_members(ring, a.gk(), a.state.identity(), [c_id],
                                                                   _kdf_override=CHEAP)))
    assert "member-dropped" not in kinds(b.sync())


def test_unacked_members_skips_removed_ids(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    c_id = c.device_id
    st = dataclasses.replace(b.state, members=tuple(d for d in b.state.members if d != c_id))
    st, _new = rr.apply_records(st, [_record_of(a, c_id)], self_id=st.device_id)
    assert ft._unacked_members(st, {a.device_id, b.device_id, c_id}) == ()


def test_mutual_folder_records_resolve_the_same_way_everywhere(tmp_path: Path, root: Path) -> None:
    """A removes B and B removes A (both offline): every other device keeps both (fail closed), whatever
    the file names or issue times, and reports the conflict once."""
    a, b, c = _group(tmp_path, root)
    _removed_dir(root).mkdir(parents=True, exist_ok=True)
    (_removed_dir(root) / f"{a.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(b, a.device_id, now=NOW + 5))
    (_removed_dir(root) / f"{b.device_id}{rr.RECORD_SUFFIX}").write_bytes(_record_of(a, b.device_id, now=NOW))
    report = c.sync()
    kept = {(r.device_id, r.signer) for r in (rr.parse_record(base64.b64decode(x)) for x in c.state.removals)}
    assert kept == {(b.device_id, a.device_id), (a.device_id, b.device_id)}
    assert ("removal-conflict", ": ".join(sorted((a.device_id, b.device_id)))) in _pairs(report)
    assert "removal-conflict" not in kinds(c.sync())


def test_keyring_rewritten_without_record_is_repaired_by_the_remover(tmp_path: Path, root: Path) -> None:
    """A stop between the keyring write and the record (or a record deleted from the folder): the
    remover's next run writes its record back and the other devices then stop warning."""
    a, b, c = _group(tmp_path, root)
    c_id = c.device_id
    _drop(a, c_id, run=False)
    record = _removed_dir(root) / f"{c_id}{rr.RECORD_SUFFIX}"
    expected = record.read_bytes()
    record.unlink()
    assert ("member-dropped", c_id) in _pairs(b.sync())  # what a lost record looks like
    a.sync()
    assert record.read_bytes() == expected
    assert "member-dropped" not in kinds(b.sync())
    assert c_id not in b.state.members


def test_record_write_failure_leaves_the_keyring_alone(tmp_path: Path, root: Path, monkeypatch) -> None:
    a, b, c = _group(tmp_path, root)
    before = _ring_path(root).read_bytes()
    state_before = a.state
    monkeypatch.setattr(ft.FolderSync, "write_removal_record", lambda self, device_id, record: False)
    with pytest.raises(ft.FolderSyncError) as info:
        _drop(a, c.device_id)
    assert info.value.reason == "write-failed"
    assert _ring_path(root).read_bytes() == before
    assert a.state.removals == state_before.removals == ()
    assert c.device_id in a.state.members and c.own_file.exists()
