"""Folder sync: views of a member whose keyring key changed, and LAN-paired devices without a signature."""
from __future__ import annotations

import base64
import dataclasses
from pathlib import Path

import pytest
import test_sync_folder_transport as ftt
from test_removal_fixwave_folder import _swap_member_key
from test_secfix_sync_views import _sig_file, b64key
from test_sync_folder_transport import NOW, _group, _older_app_members, _web, kinds

from localvault.sync import folder_transport as ft
from localvault.sync.group import sign_view
from localvault.sync.vault_bridge import save_sync_state

root = ftt.root  # the fixture


def test_views_signed_by_a_swapped_keyring_key_wait_for_the_user(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    old_pin = a.state.view_signers[b.device_id]
    eid = _web(b, "forged")
    b.sync(NOW + 1)
    # someone holding the group key lists a key of their own for b and signs b's view with it
    forged = _swap_member_key(root, a.gk(), b.device_id)
    _sig_file(root, b).write_bytes(sign_view(b.own_file.read_bytes(), forged))
    report = a.sync(NOW + 2)
    assert "signer-changed" in kinds(report) and "member-added" in kinds(report)
    assert "forged" not in a.labels()  # not merged until the user confirms the new key
    assert a.state.view_signers[b.device_id] == old_pin
    assert b.device_id in a.state.unacked_members
    a.sync(NOW + 3)
    assert "forged" not in a.labels()  # still held on later runs
    ft.acknowledge_members(a.session, a.lease, [b.device_id], install_id=a.install)
    a.sync(NOW + 4)
    assert a.entry(eid)["label"] == "forged"
    assert a.state.view_signers[b.device_id] == base64.b64encode(forged.public_key().public_bytes_raw()).decode()


def test_licence_round_skips_a_member_with_a_swapped_key(tmp_path: Path, root: Path, monkeypatch) -> None:
    from localvault.sync import folder_transport_sync as fts

    a, b = _group(tmp_path, root, 2)
    b.sync(NOW + 1)
    forged = _swap_member_key(root, a.gk(), b.device_id)
    _sig_file(root, b).write_bytes(sign_view(b.own_file.read_bytes(), forged))
    seen: list[str] = []
    monkeypatch.setattr(fts, "licenses_in_views", lambda views: seen.extend(v.header["device_id"] for v in views)
                        or ())
    fs = ft.FolderSync(root, install_id=a.install, _kdf_override=ftt.CHEAP)
    fs.licence_round(a.session, a.lease, now=NOW + 2)
    assert seen == []


def test_unsigned_view_of_a_lan_paired_device_is_refused(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    _older_app_members(root, a, b)  # the keyring lists no key for b
    st = a.state
    entry = {"device_id": b.device_id, "group_id": st.group_id, "signing_public": b64key(b),
             "exchange_public": b64key(b), "fingerprint": "0" * 64, "endpoint": None}
    save_sync_state(a.session, dataclasses.replace(
        st, lan_peers=(entry,), view_signers={k: v for k, v in st.view_signers.items() if k == st.device_id}))
    _web(b, "unsigned")
    b.sync(NOW + 1)
    _sig_file(root, b).unlink()
    report = a.sync(NOW + 2)
    assert "view-unsigned" in kinds(report)
    assert "unsigned" not in a.labels()


def _failing_create(tmp_path: Path, root: Path, monkeypatch, between=None) -> None:
    a = ftt._device(tmp_path, "a", root)

    def fail(session, state):
        if between is not None:
            between()
        raise OSError("vault save failed")

    monkeypatch.setattr(ft, "save_sync_state", fail)
    with pytest.raises(ft.FolderSyncError):
        ft.create_folder_group(root, a.session, a.lease, ftt.PW, "PC A", install_id=a.install, now=NOW,
                               _kdf_override=ftt.CHEAP)


def test_failed_create_removes_its_own_keyring(tmp_path: Path, root: Path, monkeypatch) -> None:
    _failing_create(tmp_path, root, monkeypatch)
    assert not ft.FolderSync(root, install_id="x").keyring_path.exists()


def test_failed_create_leaves_a_keyring_another_device_wrote(tmp_path: Path, root: Path, monkeypatch) -> None:
    fs = ft.FolderSync(root, install_id="x")
    _failing_create(tmp_path, root, monkeypatch, between=lambda: fs.keyring_path.write_bytes(b'{"other": 1}'))
    assert fs.keyring_path.read_bytes() == b'{"other": 1}'
