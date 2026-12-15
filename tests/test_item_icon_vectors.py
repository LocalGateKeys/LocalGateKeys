"""The custom item icon vectors (tests/vectors/item_icons) are what the desktop code says today.

Regenerates them with scripts/make_item_icon_vectors.py into a temporary folder and compares the bytes, then
checks every case against the desktop's own record checks, so Swift and Kotlin can treat the files as the referee.
"""
from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

from localvault.sync import attachment_flow, lan_sync, vault_bridge
from localvault.sync.engine import ItemState
from localvault.sync.group import GroupKey

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests/vectors/item_icons"
VV = {"a1111111-0000-4000-8000-00000000000a": 1}


def _generator():
    spec = importlib.util.spec_from_file_location("make_item_icon_vectors", ROOT / "scripts/make_item_icon_vectors.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _doc(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def test_item_icon_vectors_are_current(tmp_path: Path) -> None:
    written = _generator().generate(tmp_path)
    assert sorted(p.name for p in written) == sorted(p.name for p in VECTORS.glob("*.json"))
    for path in written:
        assert path.read_bytes() == (VECTORS / path.name).read_bytes(), f"{path.name} is stale: rerun the script"
    assert all(b"\r\n" not in p.read_bytes() for p in written)


@pytest.mark.parametrize("case", _doc("states.json")["valid"], ids=lambda c: c["name"])
def test_valid_states(case: dict) -> None:
    state = ItemState(case["id"], VV, False, None, case["wrapper"])
    assert vault_bridge.check_remote_state(state) is None
    assert vault_bridge._unwrap(state, is_copy=False) == ("icon", case["wrapper"]["record"])
    assert vault_bridge.wrapper_digest(case["wrapper"]) == case["digest"]


@pytest.mark.parametrize("case", _doc("states.json")["malformed"], ids=lambda c: c["name"])
def test_malformed_states(case: dict) -> None:
    state = ItemState(case["id"], VV, False, None, case["wrapper"])
    assert vault_bridge.check_remote_state(state) == case["reason"]


def test_ids_and_copy() -> None:
    doc = _doc("states.json")
    for case in doc["ids"]:
        assert vault_bridge.is_icon_state_id(case["id"]) is case["icon_state_id"], case
        assert vault_bridge._is_reserved_id(case["id"]) is case["reserved"], case
    cc = doc["conflict_copy"]
    state = ItemState(cc["id"], VV, False, None, cc["wrapper"])
    assert vault_bridge._unwrap(state, is_copy=True)[0] == "icon"
    assert doc["tombstone"]["deleted"] is True and doc["tombstone"]["item"] is None


@pytest.mark.parametrize("case", _doc("picture.json")["cases"], ids=lambda c: c["name"])
def test_picture_headers(case: dict) -> None:
    raw = base64.b64decode(case["b64"])
    assert len(raw) == case["bytes"]
    assert vault_bridge.png_bytes_ok(raw) is case["accept"]
    assert vault_bridge.png_text_ok(case["b64"]) is case["accept"]


def test_capability_file_and_features(tmp_path: Path) -> None:
    doc = _doc("capability.json")
    gk = GroupKey(doc["group_id"], doc["epoch"], bytes.fromhex(doc["group_key_hex"]))
    folder = tmp_path / attachment_flow.BLOBS_DIR_NAME
    folder.mkdir()
    dev = json.loads((ROOT / "tests/vectors/sync/identities.json").read_text(encoding="utf-8"))["devices"]["A"]
    device_id = dev["device_id"]
    for key, capable in (("lgkcol_copied_as_lgkicon", False), ("lgkicon", True)):
        (folder / f"{device_id}{doc['suffixes']['icons']}").write_bytes(base64.b64decode(doc[key]["file_b64"]))
        (folder / f"{device_id}{doc['suffixes']['icons_sig']}").write_bytes(base64.b64decode(doc[key]["sig_b64"]))
        assert attachment_flow.icons_capable(tmp_path, gk, device_id, doc["signer_b64"]) is capable
    assert doc["features"] == list(lan_sync.FEATURES) and "icons" in doc["features"]
    for msg in doc["messages"]:
        try:
            parsed = lan_sync.parse_message(msg["raw"].encode("utf-8"))
            verdict, peer = "ok", "icons" in parsed["features"]
        except lan_sync.LanSyncError as exc:
            verdict, peer = exc.reason, False
        assert (verdict, peer) == (msg["verdict"], msg["icon_peer"]), msg["name"]
