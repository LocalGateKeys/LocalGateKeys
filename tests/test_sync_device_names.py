"""Device names (2026-11-27): this PC's "Device name" setting, the keyring rename port, and local nicknames."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from test_sync_folder_transport import CHEAP, NOW, _group, _ring_path, kinds

from localvault.sync import folder_transport as ft
from localvault.sync import keyring as kr
from localvault.sync import pairing
from localvault.sync.group import GroupKey
from localvault.sync.vault_bridge import BridgeError, load_sync_state, save_sync_state
from localvault.sync.vault_bridge_state import SyncGroupState, set_peer_nickname


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "OneDrive"
    path.mkdir()
    return path


def _fs(dev) -> ft.FolderSync:
    return ft.FolderSync(dev.root, install_id=dev.install, _kdf_override=CHEAP)


# --- keyring.renamed / folder_transport.rename_self ------------------------------------------------------


def test_renamed_changes_only_own_name_ct(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    new = kr.renamed(ring, a.gk(), a.device_id, "Study PC")
    assert new is not None
    assert kr.member_names(new, a.gk())[a.device_id] == "Study PC"
    old_members = {m["device_id"]: m for m in ring["members"]}
    for m in new["members"]:
        before = old_members[m["device_id"]]
        changed = {k for k in m if m[k] != before.get(k)}
        assert changed == ({"name_ct"} if m["device_id"] == a.device_id else set())
    assert {k for k in new if new[k] != ring.get(k)} == {"members", "mac"}
    assert new["prev_mac"] == ring["prev_mac"]
    assert kr.accept_keyring(new, b.gk(), b.state.identity(), _kdf_override=CHEAP) == b.gk()


def test_renamed_same_name_or_unknown_device_is_none(tmp_path: Path, root: Path) -> None:
    a, _b, _c = _group(tmp_path, root)
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    assert kr.renamed(ring, a.gk(), a.device_id, "PC A") is None
    assert kr.renamed(ring, a.gk(), "not-a-member", "X") is None
    with pytest.raises(kr.KeyringError):
        kr.renamed(ring, a.gk(), a.device_id, "x" * 65)


def test_renamed_refuses_wrong_epoch_and_bad_mac(tmp_path: Path, root: Path) -> None:
    a, _b, _c = _group(tmp_path, root)
    ring = kr.parse_keyring(_ring_path(root).read_bytes())
    gk = a.gk()
    with pytest.raises(kr.KeyringError) as exc:
        kr.renamed(ring, GroupKey(gk.group_id, gk.epoch + 1, gk.key), a.device_id, "New")
    assert exc.value.reason == "stale-trust"
    with pytest.raises(kr.KeyringError) as exc:
        kr.renamed(ring, GroupKey(gk.group_id, gk.epoch, bytes(32)), a.device_id, "New")
    assert exc.value.reason == "tampered"


def test_rename_self_writes_once_and_others_accept_quietly(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    assert ft.rename_self(_fs(a), a.session, a.lease, "Study PC", install_id=a.install)
    written = _ring_path(root).read_bytes()
    assert a.state.keyring == written
    # Unchanged name: no second write.
    assert not ft.rename_self(_fs(a), a.session, a.lease, "Study PC", install_id=a.install)
    assert _ring_path(root).read_bytes() == written
    for dev in (b, c):
        assert kinds(dev.sync()) == []
        names = kr.member_names(kr.parse_keyring(dev.state.keyring), dev.gk())
        assert names[a.device_id] == "Study PC" and names[b.device_id] == "PC B"
    assert kinds(a.sync()) == []


def test_rename_self_skips_a_tampered_or_other_epoch_keyring(tmp_path: Path, root: Path) -> None:
    a, _b, _c = _group(tmp_path, root)
    path = _ring_path(root)
    ring = kr.parse_keyring(path.read_bytes())
    ring["mac"] = kr._b64e(bytes(32))
    path.write_bytes(kr.canonical_json(ring))
    before = path.read_bytes()
    assert not ft.rename_self(_fs(a), a.session, a.lease, "Study PC", install_id=a.install)
    assert path.read_bytes() == before
    # Another epoch in the stored state: no write either.
    state = a.state
    save_sync_state(a.session, dataclasses.replace(state, epoch=state.epoch + 1))
    assert not ft.rename_self(_fs(a), a.session, a.lease, "Study PC", install_id=a.install)
    assert path.read_bytes() == before


def test_rename_self_undoes_the_write_when_the_vault_cannot_save(tmp_path: Path, root: Path, monkeypatch) -> None:
    a, _b, _c = _group(tmp_path, root)
    before = _ring_path(root).read_bytes()

    def fail(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(ft, "save_sync_state", fail)
    assert ft.rename_self(_fs(a), a.session, a.lease, "Study PC", install_id=a.install) is False
    assert _ring_path(root).read_bytes() == before


def test_folder_adapter_renames_only_with_a_stored_name(tmp_path: Path, root: Path, monkeypatch) -> None:
    import contextlib

    from localvault.sync import service
    from localvault.sync.service_adapters import FolderAdapter

    a, _b, _c = _group(tmp_path, root)
    gate = type("Gate", (), {"ui_released": staticmethod(contextlib.nullcontext)})()
    adapter = FolderAdapter(install_id=a.install, _kdf_override=CHEAP)
    import localvault.sync.service_adapters as sa

    monkeypatch.setattr(sa, "_release_folder_io", lambda *args, **kwargs: None)
    before = _ring_path(root).read_bytes()
    monkeypatch.setattr(service, "stored_device_name", lambda: "")
    adapter.run(a.session, a.lease, now=NOW, gate=gate)
    assert _ring_path(root).read_bytes() == before
    monkeypatch.setattr(service, "stored_device_name", lambda: "Study PC")
    adapter.run(a.session, a.lease, now=NOW, gate=gate)
    assert kr.member_names(kr.parse_keyring(_ring_path(root).read_bytes()), a.gk())[a.device_id] == "Study PC"


# --- the "Device name" setting ----------------------------------------------------------------------------


def test_effective_device_name_uses_the_stored_setting(monkeypatch) -> None:
    from localvault.settings import AppSettings

    monkeypatch.setenv("COMPUTERNAME", "SAM-PC")
    AppSettings().save()
    assert pairing.stored_device_name() == ""
    assert pairing.effective_device_name() == "SAM-PC"
    AppSettings(device_name="  Study PC ").save()
    assert AppSettings.load().device_name == "Study PC"
    assert pairing.effective_device_name() == "Study PC"
    AppSettings(device_name="bad\nname").save()
    assert AppSettings.load().device_name == ""


def test_device_name_setting_is_validated_and_never_in_a_backup() -> None:
    from localvault.backup_full_format import DEVICE_ONLY_SETTINGS
    from localvault.settings import AppSettings
    from localvault.settings_ui import settings_candidate

    assert "device_name" in DEVICE_ONLY_SETTINGS
    assert settings_candidate(AppSettings(), {"device_name": " Study PC "}).device_name == "Study PC"
    assert settings_candidate(AppSettings(), {"device_name": ""}).device_name == ""
    for bad in ("x" * 65, "tab\there", 5):
        with pytest.raises(ValueError):
            settings_candidate(AppSettings(), {"device_name": bad})


def test_default_device_name_for_new_setups(monkeypatch) -> None:
    from localvault.app import sync_view as ui
    from localvault.settings import AppSettings

    monkeypatch.setenv("COMPUTERNAME", "SAM-PC")
    AppSettings().save()
    assert ui.default_device_name() == "SAM-PC"
    AppSettings(device_name="Study PC").save()
    assert ui.default_device_name() == "Study PC"


# --- nicknames for the other devices (local only) ---------------------------------------------------------


def test_nickname_is_stored_locally_and_validated(tmp_path: Path, root: Path) -> None:
    a, b, _c = _group(tmp_path, root)
    ring_before = _ring_path(root).read_bytes()
    assert set_peer_nickname(a.session, a.lease, b.device_id, "  Work laptop ")
    assert a.state.peer_nicknames == {b.device_id: "Work laptop"}
    assert not set_peer_nickname(a.session, a.lease, b.device_id, "Work laptop")
    assert SyncGroupState.from_dict(a.state.to_dict()).peer_nicknames == {b.device_id: "Work laptop"}
    for bad_id in (a.device_id, "nobody"):
        with pytest.raises(BridgeError):
            set_peer_nickname(a.session, a.lease, bad_id, "X")
    with pytest.raises(BridgeError):
        set_peer_nickname(a.session, a.lease, b.device_id, "x" * 65)
    # Never written to the cloud folder or sent: a run leaves the key file alone and the other devices
    # never see it.
    a.sync()
    assert _ring_path(root).read_bytes() == ring_before
    assert b"Work laptop" not in b"".join(p.read_bytes() for p in root.rglob("*") if p.is_file())
    b.sync()
    assert b.state.peer_nicknames == {}
    assert set_peer_nickname(a.session, a.lease, b.device_id, "")
    assert a.state.peer_nicknames == {}


def test_nickname_wins_in_the_sync_screen_and_remove_question(tmp_path: Path, root: Path) -> None:
    import contextlib

    from localvault.app import sync_view as ui

    a, b, _c = _group(tmp_path, root)
    set_peer_nickname(a.session, a.lease, b.device_id, "Work laptop")

    class Gate:
        @staticmethod
        @contextlib.contextmanager
        def ui_released():
            yield

    group, corrupt = ui.snapshot_job(a.install)(a.session, a.lease, Gate())
    assert not corrupt and group.nicknames == {b.device_id: "Work laptop"}
    view = ui.sync_view(None, group, lan_endpoint="", now=NOW)
    rows = {m.device_id: m for m in view.folder.members}
    assert rows[b.device_id].name == "Work laptop" and rows[b.device_id].nickname == "Work laptop"
    assert rows[a.device_id].name == "PC A" and rows[a.device_id].nickname == ""
    assert group.names()[b.device_id] == "Work laptop"


def test_nickname_is_dropped_when_the_device_is_removed(tmp_path: Path, root: Path) -> None:
    a, b, c = _group(tmp_path, root)
    set_peer_nickname(a.session, a.lease, b.device_id, "Work laptop")
    set_peer_nickname(a.session, a.lease, c.device_id, "Old tablet")
    ft.drop_folder_members(root, a.session, a.lease, [c.device_id], install_id=a.install, now=NOW,
                           _kdf_override=CHEAP)
    assert load_sync_state(a.session).peer_nicknames == {b.device_id: "Work laptop"}


def test_malformed_stored_nicknames_are_refused() -> None:
    from localvault.sync.pairing import DeviceIdentity

    ident = DeviceIdentity.generate().protected_dict()
    base = SyncGroupState("g", 1, bytes(32), ident)
    raw = base.to_dict()
    assert "peer_nicknames" not in raw  # written only when non-empty
    for bad in ({"dev": "a\nb"}, {"dev": ""}, {"bad id!": "X"}, {"dev": " padded "}):
        with pytest.raises(BridgeError):
            SyncGroupState.from_dict({**raw, "peer_nicknames": bad})


# --- shared collections: the name other people see ------------------------------------------------------


def test_shared_collection_name_never_uses_the_computer_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Typed name, else the stored Device name, else "Windows PC"; never the computer's own name."""
    from localvault.app import collection_share as cs

    monkeypatch.setattr(pairing, "computer_device_name", lambda: "DESKTOP-SECRET1")
    monkeypatch.setattr(pairing, "stored_device_name", lambda: "")
    assert cs._member_name("") == kr.DEFAULT_DEVICE_NAME_PC
    assert cs._member_name(None) == kr.DEFAULT_DEVICE_NAME_PC
    monkeypatch.setattr(pairing, "stored_device_name", lambda: "Study PC")
    assert cs._member_name("   ") == "Study PC"
    assert cs._member_name(" Anna's laptop ") == "Anna's laptop"
