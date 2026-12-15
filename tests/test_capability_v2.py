"""Second-kind capability files (``.lgkcap2`` / ``.lgkcol2`` / ``.lgkicon2``) and the per-group pin.

A first-kind capability file is a zero-record signed view told apart only by its counter (0, 1, 2), so anyone who
can write to the folder can copy a heartbeat or an early view under a capability name. Second-kind files carry a
counter from the reserved top of the range that no other signed file is written with. Both kinds are written;
first-kind files count until this device pinned the feature for the group (every other member had a valid
second-kind file). Shared vector: tests/vectors/sync/attachments/capability_v2.json.
"""
from __future__ import annotations

import base64
import dataclasses
import json
from pathlib import Path

import pytest
import test_sync_folder_transport as folder_tests
from cryptography.hazmat.primitives.asymmetric import ed25519
from test_attachment_sync_e2e import (  # noqa: F401
    _add_document,
    _own_folders,
    _view_has_documents,
    root,
)
from test_collections_sync_e2e import _tagged_note, _view_has_collections
from test_sync_folder_transport import kinds

from localvault.config import data_dir
from localvault.sync import attachment_flow as af
from localvault.sync import attachment_sync as asy
from localvault.sync import capability_pins, seen
from localvault.sync import folder_transport as ft
from localvault.sync.engine import ItemState
from localvault.sync.group import GroupKey, decode_view, encode_view, sign_view
from localvault.sync.vault_bridge import load_sync_state, save_sync_state

NOW = folder_tests.NOW
VECTOR = Path(__file__).resolve().parent / "vectors" / "sync" / "attachments" / "capability_v2.json"
V2 = ("documents", "collections", "icons")
GK = GroupKey("group-1", 1, bytes(range(32)))


@pytest.fixture(autouse=True)
def _pins_on(monkeypatch):
    """Pins are switched off in the shipped code for now (capability_pins.ENABLED); these tests run them on."""
    monkeypatch.setattr(capability_pins, "ENABLED", True)


def _key() -> tuple[ed25519.Ed25519PrivateKey, str]:
    key = ed25519.Ed25519PrivateKey.generate()
    return key, base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def _place(sync_dir: Path, device_id: str, feature: str, v2: bool, raw: bytes, sig: bytes) -> None:
    cap, sig_path = af._cap_paths(sync_dir, device_id, feature, v2=v2)
    cap.parent.mkdir(parents=True, exist_ok=True)
    cap.write_bytes(raw)
    sig_path.write_bytes(sig)


def _signed(gk: GroupKey, device_id: str, counter: int, key, **kw) -> tuple[bytes, bytes]:
    raw = encode_view(gk, device_id, counter, kw.pop("states", ()), NOW, **kw)
    return raw, sign_view(raw, key)


# --------------------------------------------------------------------------------------------- vector
def test_shared_vector_cases(tmp_path: Path) -> None:
    doc = json.loads(VECTOR.read_text(encoding="utf-8"))
    assert doc["reserved_counter_min"] == af.RESERVED_COUNTER_MIN == 2**53 - 16
    for feature, row in doc["features"].items():
        assert (row["v1_suffix"], row["v1_sig_suffix"]) == af.CAP_FEATURES[feature]
        assert row["v1_counter"] == af.CAP_COUNTERS[feature]
        if feature in af.CAP_V2_FEATURES:
            assert (row["v2_suffix"], row["v2_sig_suffix"]) == af.CAP_V2_FEATURES[feature]
            assert row["v2_counter"] == af.CAP_V2_COUNTERS[feature] >= af.RESERVED_COUNTER_MIN
        else:
            assert row["v2_suffix"] is None and feature == "heir"
    gk = GroupKey(doc["group_id"], doc["epoch"], bytes.fromhex(doc["group_key_hex"]))
    devices = doc["devices"]
    assert len(doc["cases"]) == 34
    for n, case in enumerate(doc["cases"]):
        sync_dir = tmp_path / str(n)
        device_id = devices[case["device"]]["device_id"]
        file = doc["files"][case["file"]]
        v2 = case["kind"] == "v2"
        _place(sync_dir, device_id, case["feature"], v2, base64.b64decode(file["file_b64"]),
               base64.b64decode(file["sig_b64"]))
        got = af.folder_capable(sync_dir, gk, device_id, devices[case["signer"]]["signer_b64"],
                                feature=case["feature"], v2=v2)
        assert got is case["valid"], case["name"]
    for row in doc["window"]:
        sync_dir = tmp_path / f"w{row['v2']}{row['v1']}{row['pinned']}"
        key, signer = _key()
        if row["v1"]:
            af.write_capability(sync_dir, gk, "dev-1", key, signer, now=NOW, feature="icons")
        if row["v2"]:
            af.write_capability(sync_dir, gk, "dev-1", key, signer, now=NOW, feature="icons", v2=True)
        pinned = {"icons"} if row["pinned"] else set()
        assert af.group_capable(sync_dir, gk, ["dev-1"], {"dev-1": signer}, "icons", pinned)[0] is row["capable"]
    for row in doc["pin"]:
        assert row["pin"] is (bool(row["others"]) and all(o == "v2" for o in row["others"]))


# ------------------------------------------------------------------------------------------ copy attacks
def test_written_files_verify_as_their_own_kind_and_feature_only(tmp_path: Path) -> None:
    key, signer = _key()
    for feature in V2:
        assert af.write_capability(tmp_path, GK, "dev-a", key, signer, now=NOW, feature=feature, v2=True)
        assert not af.write_capability(tmp_path, GK, "dev-a", key, signer, now=NOW, feature=feature, v2=True)
        assert af.folder_capable(tmp_path, GK, "dev-a", signer, feature=feature, v2=True)
        assert not af.folder_capable(tmp_path, GK, "dev-a", signer, feature=feature), "no first-kind file yet"
        raw = af._cap_paths(tmp_path, "dev-a", feature, v2=True)[0].read_bytes()
        assert decode_view(GK, raw).header["counter"] == af.CAP_V2_COUNTERS[feature]


def test_second_kind_file_under_another_features_or_kinds_name_does_not_count(tmp_path: Path) -> None:
    key, signer = _key()
    for feature in V2:
        src = tmp_path / feature
        af.write_capability(src, GK, "dev-a", key, signer, now=NOW, feature=feature, v2=True)
        raw, sig = (p.read_bytes() for p in af._cap_paths(src, "dev-a", feature, v2=True))
        for other in V2:
            dst = tmp_path / f"{feature}-as-{other}"
            if other != feature:
                _place(dst, "dev-a", other, True, raw, sig)
                assert not af.folder_capable(dst, GK, "dev-a", signer, feature=other, v2=True)
            _place(dst, "dev-a", other, False, raw, sig)
            assert not af.folder_capable(dst, GK, "dev-a", signer, feature=other)
        heir = tmp_path / f"{feature}-as-heir"
        _place(heir, "dev-a", "heir", False, raw, sig)
        assert not af.folder_capable(heir, GK, "dev-a", signer, feature="heir")


def test_first_kind_heartbeat_and_views_never_pass_as_second_kind(tmp_path: Path) -> None:
    key, signer = _key()
    copies: list[tuple[str, bytes, bytes]] = []
    for feature in (*V2, "heir"):
        src = tmp_path / f"v1-{feature}"
        af.write_capability(src, GK, "dev-a", key, signer, now=NOW, feature=feature)
        raw, sig = (p.read_bytes() for p in af._cap_paths(src, "dev-a", feature))
        copies.append((f"v1 {feature}", raw, sig))
    hb = tmp_path / "hb"
    assert seen.write_heartbeat(hb, GK, "dev-a", key, now=NOW)
    hb_raw = (hb / seen.SEEN_DIR_NAME / "dev-a.lgksync").read_bytes()
    assert decode_view(GK, hb_raw).header["counter"] == 0
    copies.append(("heartbeat", hb_raw, (hb / seen.SEEN_DIR_NAME / "dev-a.lgksig").read_bytes()))
    for counter in (0, 1, 2, 3, af.RESERVED_COUNTER_MIN - 1):
        copies.append((f"view {counter}", *_signed(GK, "dev-a", counter, key)))
    # A format-2 zero-record file at a reserved counter (no writer makes one): refused for its format.
    copies.append(("format 2", *_signed(GK, "dev-a", af.CAP_V2_COUNTERS["documents"], key, vault_generation=4,
                                        witness={})))
    for name, raw, sig in copies:
        for feature in V2:
            dst = tmp_path / "dst" / name.replace(" ", "-") / feature
            _place(dst, "dev-a", feature, True, raw, sig)
            assert not af.folder_capable(dst, GK, "dev-a", signer, feature=feature, v2=True), (name, feature)


def test_second_kind_file_is_bound_to_device_group_epoch_signer_and_no_records(tmp_path: Path) -> None:
    key_a, signer_a = _key()
    key_b, signer_b = _key()
    counter = af.CAP_V2_COUNTERS["documents"]
    raw, sig = _signed(GK, "dev-a", counter, key_a)
    cases = [
        ("another device's name, its key", "dev-b", signer_b, raw, sig),
        ("another device's name, the writer's key", "dev-b", signer_a, raw, sig),
        ("another group", "dev-a", signer_a, *_signed(GroupKey("group-2", 1, bytes(range(32))), "dev-a", counter,
                                                      key_a)),
        ("another epoch", "dev-a", signer_a, *_signed(GroupKey("group-1", 2, bytes(range(32))), "dev-a", counter,
                                                      key_a)),
        ("signed by another key", "dev-a", signer_a, *_signed(GK, "dev-a", counter, key_b)),
        ("with a record", "dev-a", signer_a, *_signed(GK, "dev-a", counter, key_a,
                                                      states=(ItemState("x-1", {"dev-a": 1}, True, NOW, None),))),
    ]
    for n, (name, device_id, signer, r, s) in enumerate(cases):
        _place(tmp_path / str(n), device_id, "documents", True, r, s)
        assert not af.folder_capable(tmp_path / str(n), GK, device_id, signer, feature="documents", v2=True), name
    _place(tmp_path / "ok", "dev-a", "documents", True, raw, sig)
    assert af.folder_capable(tmp_path / "ok", GK, "dev-a", signer_a, feature="documents", v2=True)


# ------------------------------------------------------------------------------------- window and pin
def test_group_capable_window_and_pin_per_feature(tmp_path: Path) -> None:
    key, signer = _key()
    for feature in V2:  # an older app: first-kind files only
        af.write_capability(tmp_path, GK, "old", key, signer, now=NOW, feature=feature)
    signers = {"old": signer}
    for feature in V2:
        assert af.group_capable(tmp_path, GK, ["old"], signers, feature, ()) == (True, False), "window open"
    pinned = {"documents"}
    assert af.group_capable(tmp_path, GK, ["old"], signers, "documents", pinned) == (False, False)
    assert af.group_capable(tmp_path, GK, ["old"], signers, "collections", pinned) == (True, False)
    assert af.group_capable(tmp_path, GK, ["old"], signers, "icons", pinned) == (True, False)
    af.write_capability(tmp_path, GK, "old", key, signer, now=NOW, feature="documents", v2=True)
    assert af.group_capable(tmp_path, GK, ["old"], signers, "documents", pinned) == (True, True)
    assert af.group_capable(tmp_path, GK, [], signers, "documents", pinned) == (True, True)


def test_pins_are_kept_per_group_and_device_and_fail_soft(tmp_path: Path, monkeypatch) -> None:
    assert capability_pins.load("g-1", "d-1") == frozenset()
    assert capability_pins.add("g-1", "d-1", ["documents", "heir", "unknown"])
    assert capability_pins.add("g-1", "d-1", ["icons"])
    assert capability_pins.load("g-1", "d-1") == {"documents", "icons"}
    assert capability_pins.load("g-1", "d-2") == frozenset() and capability_pins.load("g-2", "d-1") == frozenset()
    path = data_dir() / capability_pins.FILENAME
    assert json.loads(path.read_text("utf-8")) == {"version": 1, "pins": {"g-1": {"d-1": ["documents", "icons"]}}}
    for damaged in (b"{", b"[]", b'{"version": 2, "pins": {}}', b'{"version": 1, "pins": {"g-1": {"d-1": 7}}}',
                    b"\xff\xfe", b" " * (capability_pins.MAX_BYTES + 1)):
        path.write_bytes(damaged)
        assert capability_pins.load("g-1", "d-1") == frozenset(), damaged
    path.unlink()
    assert capability_pins.load("g-1", "d-1") == frozenset()

    def refuse(*_a, **_k):
        raise OSError("read-only")

    monkeypatch.setattr(capability_pins, "atomic_write_json", refuse)
    assert capability_pins.add("g-1", "d-1", ["documents"]) is False
    assert capability_pins.load("g-1", "d-1") == frozenset()


# ------------------------------------------------------------------------------------------ writers
def test_view_and_witness_writers_refuse_the_reserved_counters(tmp_path: Path, root: Path) -> None:  # noqa: F811
    a, _b = folder_tests._group(tmp_path, root, n=2)
    fs = ft.FolderSync(root, install_id=a.install, _kdf_override=folder_tests.CHEAP)
    key = a.state.identity().signing_key
    for counter in (af.RESERVED_COUNTER_MIN, *af.CAP_V2_COUNTERS.values(), af.CAP_COUNTERS["heir"]):
        with pytest.raises(ValueError, match="reserved"):
            fs.write_own(a.gk(), a.device_id, (), counter, now=NOW, signing_key=key)
        with pytest.raises(ValueError, match="reserved"):
            fs.write_witness(a.gk(), a.device_id, counter, now=NOW, signing_key=key, vault_generation=1, witness={})
    fs.write_own(a.gk(), a.device_id, (), af.RESERVED_COUNTER_MIN - 1, now=NOW, signing_key=key)


def test_a_run_never_reserves_a_counter_in_the_reserved_range(tmp_path: Path, root: Path) -> None:  # noqa: F811
    a, _b = folder_tests._group(tmp_path, root, n=2)
    save_sync_state(a.session, dataclasses.replace(a.state, own_counter=af.RESERVED_COUNTER_MIN - 1))
    folder_tests._web(a, "new")
    report = a.sync(NOW + 1)
    assert "counter-exhausted" in kinds(report) and not report.wrote
    assert load_sync_state(a.session).own_counter == af.RESERVED_COUNTER_MIN - 1


# ------------------------------------------------------------------------------------------ end to end
def _block_v2(monkeypatch, device_ids: set[str]):
    """These devices run an app from before the second kind: they write first-kind files only. Returns the real
    writer (put it back to update them)."""
    real = ft.write_capability
    monkeypatch.setattr(ft, "write_capability", lambda sync_dir, gk, device_id, *args, **kw: False
                        if device_id in device_ids and kw.get("v2") else real(sync_dir, gk, device_id, *args, **kw))
    return real


def _v2_files(root: Path, device_id: str) -> list[Path]:
    return sorted((root / ft.SYNC_DIR_NAME / asy.BLOBS_DIR_NAME).glob(f"{device_id}.*2*"))


def test_every_run_writes_both_kinds_and_pins_once_all_others_have_the_second(tmp_path, root) -> None:  # noqa: F811
    a, b = folder_tests._group(tmp_path, root, n=2)
    for d in (a, b):
        d.sync()
    blobs = root / ft.SYNC_DIR_NAME / asy.BLOBS_DIR_NAME
    for d in (a, b):
        names = sorted(p.name for p in blobs.iterdir() if p.name.startswith(d.device_id))
        assert names == sorted(f"{d.device_id}{s}" for pair in (*af.CAP_FEATURES.values(),
                                                                 *af.CAP_V2_FEATURES.values()) for s in pair)
        assert capability_pins.load(d.state.group_id, d.device_id) == set(V2)
    payload_keys = set(a.session._payload)
    a.sync()
    assert set(a.session._payload) == payload_keys, "the pin lives outside the vault"
    assert (data_dir() / capability_pins.FILENAME).is_file()


def test_a_group_with_one_older_member_never_pins_and_keeps_todays_behaviour(tmp_path, root,
                                                                              monkeypatch) -> None:  # noqa: F811
    devs = folder_tests._group(tmp_path, root, n=3)
    a, b, c = devs
    for path in _v2_files(root, c.device_id):  # C runs an older app: as if it never wrote the second kind
        path.unlink()
    _block_v2(monkeypatch, {c.device_id})
    (data_dir() / capability_pins.FILENAME).unlink()  # and nobody pinned while it was set up
    _tagged_note(a)
    _add_document(a)
    for _ in range(2):
        for d in devs:
            assert kinds(d.sync()) == []
    for d in (a, b):
        assert capability_pins.load(d.state.group_id, d.device_id) == frozenset(), "an older member: no pin"
    assert _view_has_documents(a, c) and _view_has_collections(a, c), "the older member still gets both"


def test_pinned_feature_drops_a_member_with_only_a_first_kind_file(tmp_path, root, monkeypatch) -> None:  # noqa: F811
    a, b = folder_tests._group(tmp_path, root, n=2)
    real = _block_v2(monkeypatch, {b.device_id})
    for path in _v2_files(root, b.device_id):
        path.unlink()
    pins = data_dir() / capability_pins.FILENAME
    pins.unlink(missing_ok=True)
    assert capability_pins.add(a.state.group_id, a.device_id, ["documents"])  # pinned for documents only
    _add_document(a)
    _tagged_note(a)
    for _ in range(2):
        for d in (a, b):
            d.sync()
    assert capability_pins.load(a.state.group_id, a.device_id) == {"documents"}, "B has no second kind: no more"
    assert not _view_has_documents(a, b), "pinned: B's first-kind file no longer counts for documents"
    assert _view_has_collections(a, b), "collections are not pinned: B's first-kind file counts"
    # The pin survives a restart (a new FolderSync, a fresh read of the file).
    assert json.loads(pins.read_text("utf-8"))["pins"][a.state.group_id][a.device_id] == ["documents"]
    a.sync()
    assert not _view_has_documents(a, b)
    # A damaged pin file: the window is open again (today's behaviour), B gets documents.
    pins.write_bytes(b"\x00 damaged")
    _add_document(a, title="Second")
    a.sync()
    assert _view_has_documents(a, b)
    # B updates: it writes the second kind, A pins documents again and keeps sending them.
    monkeypatch.setattr(ft, "write_capability", real)
    for _ in range(2):
        for d in (b, a):
            d.sync()
    assert capability_pins.load(a.state.group_id, a.device_id) == set(V2)
    assert _view_has_documents(a, b) and _view_has_collections(a, b)


def test_removing_a_member_deletes_its_second_kind_files(tmp_path, root) -> None:  # noqa: F811
    a, b, c = folder_tests._group(tmp_path, root, n=3)
    c_id = c.device_id
    assert len(_v2_files(root, c_id)) == 6
    blobs = root / ft.SYNC_DIR_NAME / asy.BLOBS_DIR_NAME
    first_kind = [blobs / f"{c_id}{s}" for pair in af.CAP_FEATURES.values() for s in pair]
    ft.rotate_folder_group(root, a.session, a.lease, folder_tests.PW2, remove=[c_id], install_id=a.install, now=NOW,
                           _kdf_override=folder_tests.CHEAP)
    assert _v2_files(root, c_id) == []
    assert first_kind and all(p.exists() for p in first_kind), "first-kind files are left as before"
    assert len(_v2_files(root, b.device_id)) == 6


def test_pins_are_off_in_the_shipped_code(tmp_path, root, monkeypatch) -> None:  # noqa: F811
    """While ``ENABLED`` is False a fully updated group pins nothing and first-kind files keep counting."""
    monkeypatch.setattr(capability_pins, "ENABLED", False)
    assert capability_pins.add("g-1", "d-1", ["documents"]) is False
    assert capability_pins.load("g-1", "d-1") == frozenset()
    a, b = folder_tests._group(tmp_path, root, n=2)
    for _ in range(2):
        for d in (a, b):
            d.sync()
    for d in (a, b):
        assert capability_pins.load(d.state.group_id, d.device_id) == frozenset()
    monkeypatch.setattr(capability_pins, "ENABLED", True)
    for d in (a, b):
        assert capability_pins.load(d.state.group_id, d.device_id) == frozenset(), "nothing was stored while off"
