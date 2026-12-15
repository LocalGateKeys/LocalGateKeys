"""Custom item icon gating (contract 2026-11-30 I4): icon states go only to peers that read them.

A folder member counts only with its signed ``.lgkicon`` file; a Wi-Fi peer only once its ``features`` list named
``icons`` (``icon_peers``).  Otherwise icon states are neither published nor merged, and incoming ones are dropped
without an issue.  Share views and phone backup restores never carry them.  Harnesses as in
tests/test_collections_sync_e2e.py.
"""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import test_sync_folder_transport as folder_tests
from test_attachment_sync_e2e import devs, root  # noqa: F401 - fixtures
from test_sync_folder_transport import kinds
from test_sync_lan import _group_ab
from test_sync_lan import kinds as lan_kinds

from localvault.item_icon_choice import read_map, write_choice
from localvault.item_service import ItemService
from localvault.sync import attachment_sync as asy
from localvault.sync import folder_transport as ft
from localvault.sync import lan_sync as lan
from localvault.sync import lan_sync_removal
from localvault.sync.attachment_flow import icons_capable
from localvault.sync.group import decode_view
from localvault.sync.vault_bridge import SyncGroupState, is_icon_state_id


def _note(dev, title: str = "Router") -> str:
    return ItemService(dev.session).create_note(title, "body")


def _icons(dev) -> dict[str, dict]:
    return {k: {kk: vv for kk, vv in v.items() if kk != "updated_at"} for k, v in read_map(dev.session._payload).items()}


def _view_has_icons(dev, viewer) -> bool:
    view = decode_view(viewer.gk(), dev.own_file.read_bytes(), expected_device_id=dev.device_id)
    return any(is_icon_state_id(s.item_id) or (s.item or {}).get("ns") == "icon" for s in view.states)


def _icon_files(root: Path, dev) -> list[Path]:
    return list((root / ft.SYNC_DIR_NAME / asy.BLOBS_DIR_NAME).glob(f"{dev.device_id}.lgkicon*"))


def _icon_meta(dev) -> list[str]:
    return [k for k in dev.session._payload.get("sync_meta", {}).get("items", {}) if is_icon_state_id(k)]


# --- folder -----------------------------------------------------------------------------------


def test_folder_icons_sync_between_new_members(tmp_path, root) -> None:  # noqa: F811
    a, b = folder_tests._group(tmp_path, root, n=2)
    for d in (a, b):
        d.sync()
    assert len(_icon_files(root, a)) == 4 and len(_icon_files(root, b)) == 4  # both kinds, each signed
    nid = _note(a)
    write_choice(a.session, nid, {"glyph": "key"})
    for _ in range(2):
        for d in (a, b):
            assert kinds(d.sync()) == []
    assert _view_has_icons(a, b) and _icons(b) == {nid: {"glyph": "key"}}
    write_choice(b.session, nid, None)
    for _ in range(2):
        for d in (b, a):
            d.sync()
    assert _icons(a) == {}


def test_folder_member_without_icon_file_never_gets_icon_states(tmp_path, root, monkeypatch) -> None:  # noqa: F811
    a, b = folder_tests._group(tmp_path, root, n=2)
    real = ft.write_capability
    older = b.device_id
    monkeypatch.setattr(ft, "write_capability",
                        lambda sync_dir, gk, device_id, *args, feature="documents", **kw:
                        False if device_id == older and feature == "icons"
                        else real(sync_dir, gk, device_id, *args, feature=feature, **kw))
    for path in _icon_files(root, b):  # written while _group set up the folder
        path.unlink()
    nid = _note(a)
    write_choice(a.session, nid, {"glyph": "key"})
    for _ in range(2):
        for d in (a, b):
            assert kinds(d.sync()) == []
    assert not _view_has_icons(a, b), "a member without the icon file never reads an icon state"
    assert _icons(b) == {}
    # B (a newer build without its file, or a copy of an older file) publishes one: A ignores it, unreported.
    # One second after A's choice: in the same second the larger content hash would win (engine._rank), which
    # depends on the random item id, so "newest wins" below needs a strictly newer time.
    later = read_map(a.session._payload)[nid]["updated_at"] + 1
    write_choice(b.session, nid, {"glyph": "bank"}, now=later)
    for _ in range(2):
        for d in (b, a):
            assert kinds(d.sync()) == []
    assert _icons(a) == {nid: {"glyph": "key"}}
    monkeypatch.setattr(ft, "write_capability", real)  # B updated: icons flow both ways, newest wins
    for _ in range(3):
        for d in (b, a):
            d.sync()
    assert _icons(a) == _icons(b) == {nid: {"glyph": "bank"}}


def test_folder_collections_file_does_not_count_for_icons(tmp_path, root) -> None:  # noqa: F811
    a, b = folder_tests._group(tmp_path, root, n=2)
    for d in (a, b):
        d.sync()
    blobs = root / ft.SYNC_DIR_NAME / asy.BLOBS_DIR_NAME
    for suffix in (".lgkicon", ".lgkicon.lgksig", ".lgkicon2", ".lgkicon2.lgksig"):
        (blobs / f"{b.device_id}{suffix}").unlink()
    (blobs / f"{b.device_id}.lgkicon").write_bytes((blobs / f"{b.device_id}.lgkcol").read_bytes())
    (blobs / f"{b.device_id}.lgkicon.lgksig").write_bytes((blobs / f"{b.device_id}.lgkcol.lgksig").read_bytes())
    signer = a.state.view_signers.get(b.device_id)
    assert not icons_capable(blobs.parent, a.gk(), b.device_id, signer)
    write_choice(a.session, _note(a), {"glyph": "key"})
    a.sync()
    assert not _view_has_icons(a, b)
    b.sync()  # B (this version) replaces the copy with a real one
    a.sync()
    assert _view_has_icons(a, b)


# --- Wi-Fi ------------------------------------------------------------------------------------


def test_lan_icons_sync_and_both_sides_record_the_feature(devs) -> None:  # noqa: F811
    a, b = _group_ab(devs)
    nid = _note(a)
    write_choice(a.session, nid, {"glyph": "wifi"})
    assert lan_kinds(b.sync_with(a)) == []
    assert a.device_id in b.state.icon_peers and b.device_id in a.state.icon_peers
    b.sync_with(a)
    assert _icons(b) == {nid: {"glyph": "wifi"}}
    write_choice(b.session, nid, {"glyph": "key"})
    a.sync_with(b)  # A as initiator
    assert _icons(a) == {nid: {"glyph": "key"}}
    write_choice(a.session, nid, None)
    a.sync_with(b)  # A as initiator: the tombstone goes out in its view
    assert _icons(b) == {}


class _Features:
    """Rewrites a responder's ``features`` traffic: *strip_reply* answers like a build without ``icons``;
    *strip_request* makes the responder believe the initiator is such a build."""

    def __init__(self, dev, *, strip_reply: bool = False, strip_request: bool = False) -> None:
        self.inner, self.strip_reply, self.strip_request = dev.responder, strip_reply, strip_request
        dev.transport.set_peer_request_handler(self)

    def __call__(self, peer, request: bytes) -> bytes:
        msg = json.loads(request)
        if msg.get("type") == "features":
            if self.strip_reply:
                self.inner(peer, request)  # the responder records the initiator as usual
                return lan.encode_message({"type": "features", "features": ["collections", "removal-v2"]})
            if self.strip_request:
                msg["features"] = [f for f in msg["features"] if f != "icons"]
                request = lan.encode_message(msg)
        return self.inner(peer, request)


def test_lan_initiator_never_sends_icons_to_an_older_responder(devs, monkeypatch) -> None:  # noqa: F811
    a, b = _group_ab(devs)
    _Features(a, strip_reply=True)
    seen: list[bool] = []
    real = lan.local_view

    def spy(*args, **kw):
        seen.append(kw.get("icons", False))
        return real(*args, **kw)

    monkeypatch.setattr(lan, "local_view", spy)
    nid = _note(b)
    write_choice(b.session, nid, {"glyph": "key"})
    for _ in range(3):
        assert lan_kinds(b.sync_with(a)) == []
    assert a.device_id not in b.state.icon_peers and b.device_id in a.state.icon_peers
    assert seen and not any(seen), "no view with icon states goes to the older peer"
    assert _icons(a) == {} and not _icon_meta(a)


def test_lan_responder_never_sends_icons_to_an_older_initiator(devs) -> None:  # noqa: F811
    a, b = _group_ab(devs)
    _Features(a, strip_request=True)
    nid = _note(a)
    write_choice(a.session, nid, {"glyph": "key"})
    for _ in range(3):
        assert lan_kinds(b.sync_with(a)) == []
    assert b.device_id not in a.state.icon_peers and a.device_id in b.state.icon_peers
    assert nid in {i["id"] for i in b.session._payload["items"]}
    assert _icons(b) == {} and not _icon_meta(b)
    # And what B (which would publish icons to A) sends A is dropped there without an issue.
    write_choice(b.session, nid, {"glyph": "bank"})
    assert lan_kinds(b.sync_with(a)) == []
    assert _icons(a) == {nid: {"glyph": "key"}} and kinds(a.responder.last_report) == []


def test_features_are_asked_again_once_per_process_until_icons_are_known(devs) -> None:  # noqa: F811
    a, b = _group_ab(devs)
    b.sync_with(a)
    state = b.state
    assert a.device_id in state.collection_peers and a.device_id in state.rekey_peers
    assert a.device_id in state.icon_peers and not lan_sync_removal.features_due(state, a.device_id)
    paired_before = dataclasses.replace(state, icon_peers=())  # learned before this release
    with lan_sync_removal._asked_lock:
        lan_sync_removal._asked.discard((state.group_id, state.device_id, a.device_id))
    assert lan_sync_removal.features_due(paired_before, a.device_id)
    lan_sync_removal.note_features_asked(paired_before, a.device_id)
    assert not lan_sync_removal.features_due(paired_before, a.device_id)


def test_icon_peers_round_trip_and_stay_absent_when_empty(devs) -> None:  # noqa: F811
    a, b = _group_ab(devs)
    b.sync_with(a)
    raw = b.state.to_dict()
    assert raw["icon_peers"] == [a.device_id]
    assert SyncGroupState.from_dict(raw).icon_peers == (a.device_id,)
    assert "icon_peers" not in dataclasses.replace(b.state, icon_peers=()).to_dict()


# --- phone backup restore ---------------------------------------------------------------------


def test_phone_backup_restore_never_applies_or_counts_icon_states(tmp_path) -> None:
    from test_sync_phone_restore import FAST_KDF, PASSWORD
    from test_sync_vault_bridge import NOW, FakeLease, _vault

    from localvault.phone_backup import read_phone_backup, write_phone_backup
    from localvault.sync.phone_restore import plan_restore, restore
    from localvault.sync.vault_bridge import local_view

    lease = FakeLease()
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    nid = phone.item_service.create_note("Note", "body")
    write_choice(phone, nid, {"glyph": "key"}, now=NOW)
    states = list(local_view(phone, lease, device_id="phone", now=NOW, collections=True, icons=True).values())
    assert any(is_icon_state_id(s.item_id) for s in states), "a newer phone could put one in its backup"
    data = write_phone_backup(states, password=PASSWORD, device_id="phone", platform="android", app_version="1.0",
                              created_at=NOW, pro_hint=False, kdf=FAST_KDF)
    plan = plan_restore(desk, lease, read_phone_backup(data, PASSWORD), now=NOW)
    assert (plan.new, plan.updated, plan.skipped, plan.deleted) == (1, 0, 0, 0)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and report.new == 1
    assert read_map(desk._payload) == {}
    assert not [k for k in desk._payload.get("sync_meta", {}).get("items", {}) if is_icon_state_id(k)]
