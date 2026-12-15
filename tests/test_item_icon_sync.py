"""Custom item icons sync between one person's own devices (contract 2026-11-30, docs/superpowers/specs).

Icons travel as ``ic:<item id>`` states of the ``icon`` namespace in the personal group, only in runs whose
peers all read them (``icons=True``).  Fixtures follow tests/test_vault_bridge_collections.py.
"""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest

from localvault import licensing
from localvault.item_icon_choice import read_map, write_choice
from localvault.item_service import ItemService
from localvault.sync.engine import ItemState
from localvault.sync.group import View
from localvault.sync.runner import run_merge
from localvault.sync.vault_bridge import (
    _local_view,
    _Scope,
    icon_wrapper,
    is_icon_state_id,
    local_view,
    wrapper_digest,
)
from localvault.vault import create_vault

TEST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "synthetic master"
NOW = int(time.time())
VECTORS = Path(__file__).resolve().parent / "vectors/item_icons"
PNG = json.loads((VECTORS / "states.json").read_text(encoding="utf-8"))["valid"][0]["wrapper"]["record"]["png"]


class FakeLease:
    def check(self) -> None:
        pass


LEASE = FakeLease()


@pytest.fixture(autouse=True)
def pro(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)


class Dev:
    def __init__(self, tmp_path, name):
        self.s = create_vault(tmp_path / f"{name}.json", MASTER, kdf_overrides=TEST_KDF)
        self.id = f"dev-{name}"

    def view(self, icons=True, now=NOW):
        return local_view(self.s, LEASE, device_id=self.id, now=now, collections=True, icons=icons)

    def icons(self):
        return {k: {kk: vv for kk, vv in v.items() if kk != "updated_at"} for k, v in read_map(self.s._payload).items()}

    def meta(self):
        return self.s._payload.get("sync_meta", {}).get("items", {})

    def set(self, item_id, choice, now=NOW):
        write_choice(self.s, item_id, choice, now=now)


def pull(dst, src, *, icons=True, src_icons=None, keep=lambda s: True, now=NOW):
    theirs = src.view(icons if src_icons is None else src_icons, now=now)
    states = tuple(theirs[k] for k in sorted(theirs) if keep(theirs[k]))
    return run_merge(dst.s, LEASE, device_id=dst.id, views=[View({"device_id": src.id}, states)], now=now,
                     collections=True, icons=icons)


def sync(a, b, rounds=2, **kw):
    for _ in range(rounds):
        pull(b, a, **kw)
        pull(a, b, **kw)


def note(dev, title="Router"):
    return ItemService(dev.s).create_note(title, "body")


def ic(view):
    return {k: s for k, s in view.items() if is_icon_state_id(k)}


def test_set_clear_and_change_travel(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    a.set(nid, {"png": PNG})
    report = pull(b, a)
    assert not report.issues and b.icons() == {nid: {"png": PNG}}
    assert read_map(b.s._payload)[nid]["updated_at"] == NOW
    b.set(nid, {"glyph": "wifi"})  # newer: max(now, previous + 1)
    assert read_map(b.s._payload)[nid]["updated_at"] == NOW + 1
    pull(a, b)
    assert a.icons() == {nid: {"glyph": "wifi"}}
    a.set(nid, None)
    pull(b, a)
    assert b.icons() == {}
    assert ic(b.view())["ic:" + nid].deleted
    # Settled: another round changes nothing.
    before_a, before_b = a.view(), b.view()
    sync(a, b)
    assert a.view() == before_a and b.view() == before_b
    # The item records never changed for an icon.
    assert ItemService(b.s).get_item(nid)["revision"] == ItemService(a.s).get_item(nid)["revision"]


def test_newest_wins_without_a_copy_or_issue(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    sync(a, b)
    a.set(nid, {"glyph": "key"}, now=NOW + 10)
    b.set(nid, {"logo": "github"}, now=NOW + 20)
    reports = [pull(b, a), pull(a, b), pull(b, a)]
    assert all(not r.issues for r in reports)
    assert a.icons() == b.icons() == {nid: {"logo": "github"}}
    assert all(not i["title"].endswith(" (sync conflict)") for i in a.s._payload["items"])
    assert len(a.s._payload["items"]) == len(b.s._payload["items"]) == 1


def test_icon_before_its_item_waits_then_applies(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    a.set(nid, {"glyph": "bank"})
    report = pull(b, a, keep=lambda s: is_icon_state_id(s.item_id))
    assert not report.issues and b.icons() == {} and "ic:" + nid not in b.meta()
    pull(b, a)
    assert b.icons() == {nid: {"glyph": "bank"}}
    assert b.meta()["ic:" + nid]["deleted"] is False


def test_trashed_item_tombstones_its_icon_and_restore_is_automatic(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    a.set(nid, {"glyph": "doc"})
    sync(a, b)
    assert b.icons() == {nid: {"glyph": "doc"}}
    ItemService(a.s).delete_item(nid)
    assert a.icons() == {}  # moving an item to Recently deleted drops its icon
    assert ic(a.view())["ic:" + nid].deleted
    sync(a, b)
    assert b.icons() == {} and nid not in {i["id"] for i in b.s._payload["items"]}
    ItemService(a.s).restore_item(nid)
    sync(a, b)
    assert a.icons() == b.icons() == {}


def test_icon_of_a_non_live_item_counts_as_absent(tmp_path):
    a = Dev(tmp_path, "a")
    nid, other = note(a), note(a, "Other")
    a.set(nid, {"glyph": "doc"})
    sync_state = ic(a.view())["ic:" + nid]
    assert not sync_state.deleted
    # An icon left behind for an item no longer in the vault (written by an older build, say).
    row = next(i for i in a.s._payload["items"] if i["id"] == nid)
    a.s._payload["items"].remove(row)
    a.s._payload.setdefault("trash", []).append({"entry": row, "deleted_at": NOW})
    assert ic(a.view())["ic:" + nid].deleted
    a.set(other, {"glyph": "key"})  # the next icon write prunes it
    assert a.icons() == {other: {"glyph": "key"}}


def test_unknown_logo_is_kept_and_republished_unchanged(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    sync(a, b)
    record = {"kind": "icon", "item_id": nid, "updated_at": NOW + 5, "logo": "zzlogo2099"}
    wrapper = icon_wrapper(record)
    future = ItemState("ic:" + nid, {"dev-future": 1}, False, None, wrapper)
    report = run_merge(b.s, LEASE, device_id=b.id, views=[View({"device_id": "dev-future"}, (future,))], now=NOW,
                       collections=True, icons=True)
    assert not report.issues and b.icons() == {nid: {"logo": "zzlogo2099"}}
    again = ic(b.view())["ic:" + nid]
    assert again.item == wrapper and dict(again.vv) == {"dev-future": 1}
    assert wrapper_digest(again.item) == wrapper_digest(wrapper)
    pull(a, b)
    assert a.icons() == {nid: {"logo": "zzlogo2099"}}


def test_gating_off_never_publishes_and_ignores_incoming(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    a.set(nid, {"glyph": "key"})
    assert ic(a.view(icons=False)) == {}
    # B runs with icons off; A publishes them anyway (a buggy or newer peer): ignored, untouched, unreported.
    report = pull(b, a, icons=False, src_icons=True)
    assert not report.issues and b.icons() == {} and not any(is_icon_state_id(k) for k in b.meta())
    assert report.applied == 1  # the note only
    # A run with icons off keeps A's own icon meta (no tombstone for it).
    meta = dict(a.meta()["ic:" + nid])
    pull(a, b, icons=False)
    assert a.meta()["ic:" + nid] == meta
    # Later, with the feature on both ways, the icon arrives.
    pull(b, a)
    assert b.icons() == {nid: {"glyph": "key"}}


def test_share_view_never_carries_icon_states(tmp_path):
    a = Dev(tmp_path, "a")
    from localvault.collections import CollectionService

    cid = CollectionService(a.s).create("Family")
    nid = ItemService(a.s).create_note("Shared", "x", collection_ids=[cid])
    a.set(nid, {"glyph": "key"})
    view = _local_view(a.s, LEASE, device_id=a.id, now=NOW, scope=_Scope(cid, False), icons=True)
    assert nid in view and not ic(view)


def test_bad_remote_icon_is_quarantined_alone(tmp_path):
    b = Dev(tmp_path, "b")
    nid = note(b)
    bad = ItemState("ic:" + nid, {"dev-x": 1}, False, None,
                    {"ns": "icon", "schema": 1, "updated_at": NOW, "record": {"kind": "icon", "item_id": nid,
                                                                           "updated_at": NOW, "png": "AAAA"}})
    report = run_merge(b.s, LEASE, device_id=b.id, views=[View({"device_id": "dev-x"}, (bad,))], now=NOW,
                       collections=True, icons=True)
    assert [i.kind for i in report.issues] == ["bad-peer-record"] and b.icons() == {}


def test_picture_text_is_never_reencoded(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    nid = note(a)
    a.set(nid, {"png": PNG})
    sync(a, b)
    assert read_map(b.s._payload)[nid]["png"] == PNG
    assert base64.b64decode(PNG).startswith(b"\x89PNG")
