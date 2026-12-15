"""Code scan 2026-11-19 (py-sync-1): a rotation merges the files of the devices it drops before deleting them."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_sync_folder_transport import CHEAP, NOW, PW2, _group, _web, kinds

from localvault.app.sync_view import error_text
from localvault.i18n import t
from localvault.sync import folder_transport as ft


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "OneDrive"
    path.mkdir()
    return path


def test_removed_device_edits_written_before_removal_reach_the_group(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    entry_id = _web(b, "only-on-b")
    b.sync(NOW + 10)  # B's file is the only copy of the new item; A has not run since
    b_file = b.own_file
    ft.rotate_folder_group(root, a.session, a.lease, PW2, remove=[b.device_id], install_id=a.install,
                           now=NOW + 20, run=False, _kdf_override=CHEAP)
    assert not b_file.exists()  # the removed device's file is still deleted
    assert any(e["id"] == entry_id for e in a.session._payload["entries"])
    a.sync(NOW + 30)
    report = c.sync(NOW + 40)
    assert "rejoin-required" not in kinds(report), report.issues
    assert c.state.epoch == 2
    assert any(e["id"] == entry_id for e in c.session._payload["entries"])


def test_unconfirmed_device_dropped_by_a_password_change_is_merged_first(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    entry_id = _web(c, "only-on-c")
    c.sync(NOW + 10)
    # The user confirmed only B: C (say, reinstalled and not confirmed again) loses the key.
    ft.rotate_folder_group(root, a.session, a.lease, PW2, keep=[b.device_id], install_id=a.install,
                           now=NOW + 20, run=False, _kdf_override=CHEAP)
    assert c.device_id not in a.state.members
    a.sync(NOW + 30)
    b.sync(NOW + 40)
    assert any(e["id"] == entry_id for e in b.session._payload["entries"])


def test_rotation_aborts_when_the_merge_before_it_adopted_another_rotation(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    ft.rotate_folder_group(root, b.session, b.lease, PW2, install_id=b.install, now=NOW + 5, run=False,
                           _kdf_override=CHEAP)
    with pytest.raises(ft.FolderSyncError) as info:
        ft.rotate_folder_group(root, a.session, a.lease, "a third long sync phrase 77#", remove=[c.device_id],
                               install_id=a.install, now=NOW + 10, run=False, _kdf_override=CHEAP)
    assert info.value.reason == "stale-trust"  # as before the merge was added
    assert c.own_file.exists()  # nothing was dropped on a group the user did not see


def _folder_snapshot(root: Path) -> dict[str, tuple[bytes, int]]:
    return {str(f.relative_to(root)): (f.read_bytes(), f.stat().st_mtime_ns) for f in root.rglob("*") if f.is_file()}


@pytest.mark.parametrize(("password", "remove_self", "reason"), [
    ("short", False, "weak-password"),
    (PW2, True, "cannot-remove-self"),
], ids=["weak-password", "remove-self"])
def test_refusals_the_user_can_fix_come_before_the_merge(tmp_path: Path, root: Path, password: str,
                                                         remove_self: bool, reason: str) -> None:
    a, b, c = _group(tmp_path, root)
    _web(b, "only-on-b")
    b.sync(NOW + 10)  # a run on A would merge this item and rewrite A's file
    folder = _folder_snapshot(root)
    payload = repr(a.session._payload)
    remove = [a.device_id] if remove_self else [c.device_id]
    with pytest.raises(ft.FolderSyncError) as info:
        ft.rotate_folder_group(root, a.session, a.lease, password, remove=remove, install_id=a.install,
                               now=NOW + 20, run=False, _kdf_override=CHEAP)
    assert info.value.reason == reason
    assert _folder_snapshot(root) == folder  # no run happened: A's own file is untouched too
    assert repr(a.session._payload) == payload


def test_stale_trust_has_its_own_message() -> None:
    text = error_text(ft.FolderSyncError("stale-trust", "adopt the current keyring before rotating"))
    assert text == t("sync.anotherDeviceChangedTheGroup")
    assert "Another device changed the sync password or the device list" in text
