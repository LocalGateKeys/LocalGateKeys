"""Every item kind may be in collections (contract 2026-11-18): logins and documents too.

A login's membership is a local ``collection_ids`` list on its entry; it syncs between one person's
devices as the ``cm:<id>`` state (as a typed item's does) and is never part of the entry record, so a
peer never sees a new field on a login.  Shared collections do not change: a login in one stays on
its owner's devices.
"""
from __future__ import annotations

import json
import time

import pytest

from localvault import licensing, travel
from localvault.attachments import AttachmentStore
from localvault.collections import CollectionService, TravelHiddenCollection
from localvault.item_schema import ItemSchemaError, new_item
from localvault.item_service import ItemService, ReadOnlyCollection
from localvault.sync import share_group as sg
from localvault.sync.engine import ItemState, MergeOutcome
from localvault.sync.group import View
from localvault.sync.runner import run_merge
from localvault.sync.vault_bridge import apply, local_view
from localvault.vault import VaultError, create_vault, unlock_vault

TEST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
CHEAP = (1024, 1, 1)
MASTER = "synthetic master"
PW = "correct horse battery staple 7!"
PW2 = "another very long passphrase 42?"
NOW = int(time.time())


class FakeLease:
    def check(self) -> None:
        pass


LEASE = FakeLease()


@pytest.fixture(autouse=True)
def pro(monkeypatch):
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)


def vault(tmp_path, name="v"):
    return create_vault(tmp_path / f"{name}.json", MASTER, kdf_overrides=TEST_KDF)


def login(session, site="https://bank.example", user="me", password="bank-password-1"):
    return session.upsert_web(origin=site, username=user, password=password)


def entry(session, entry_id):
    return next(e for e in session._payload["entries"] if e["id"] == entry_id)


def trashed(session, record_id):
    return next(r["entry"] for r in session._payload.get("trash", []) if r["entry"]["id"] == record_id)


# --- assigning a login ---------------------------------------------------------------------------------------

def test_a_login_joins_and_leaves_collections_without_changing_its_content(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    work = CollectionService(s).create("Work")
    eid = login(s)
    before = json.dumps(entry(s, eid), sort_keys=True)
    token = s.login_edit_token(eid)
    assert CollectionService(s).set_membership(eid, [work, family, work]) is True
    assert entry(s, eid)["collection_ids"] == [work, family], "deduplicated as an item's list"
    assert s.login_edit_token(eid) == token, "a move never invalidates an open editor"
    assert {k: v for k, v in entry(s, eid).items() if k != "collection_ids"} == json.loads(before)
    assert CollectionService(s).set_membership(eid, [work, family]) is False, "unchanged"
    # Listed, filtered and counted with the typed items.
    summary = next(x for x in s.items.all_metadata_summaries() if x.id == eid)
    assert set(summary.collection_ids) == {work, family}
    assert [x.id for x in CollectionService(s).members(family)] == [eid]
    assert [x.id for x in s.items.search_metadata("", collection_id=work)] == [eid]
    # Leaving every collection removes the key.
    assert CollectionService(s).set_membership(eid, []) is True
    assert "collection_ids" not in entry(s, eid)
    assert json.dumps(entry(s, eid), sort_keys=True) == before
    # And it survives a save and a fresh unlock.
    CollectionService(s).set_membership(eid, [family])
    reopened = unlock_vault(s.path, MASTER)
    assert entry(reopened, eid)["collection_ids"] == [family]


def test_a_login_takes_at_most_20_known_collections(tmp_path):
    s = vault(tmp_path)
    cids = [CollectionService(s).create(f"C{n}") for n in range(21)]
    eid = login(s)
    assert CollectionService(s).set_membership(eid, cids[:20])
    with pytest.raises(ItemSchemaError):
        CollectionService(s).set_membership(eid, cids)
    with pytest.raises(ItemSchemaError):
        CollectionService(s).set_membership(eid, [cids[0], "00000000-0000-4000-8000-00000000dead"])
    with pytest.raises(ItemSchemaError):
        CollectionService(s).set_membership(eid, ["not-a-uuid"])
    assert entry(s, eid)["collection_ids"] == cids[:20]


def test_a_login_with_a_malformed_membership_does_not_load(tmp_path):
    s = vault(tmp_path)
    eid = login(s)
    entry(s, eid)["collection_ids"] = "nope"
    with pytest.raises(VaultError):
        s.save()


def test_a_login_naming_a_collection_this_vault_does_not_hold_loses_only_that_id(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    eid = login(s)
    entry(s, eid)["collection_ids"] = [family, "00000000-0000-4000-8000-00000000dead"]
    s.save()
    assert entry(unlock_vault(s.path, MASTER), eid)["collection_ids"] == [family]


def test_a_document_is_assigned_through_set_membership(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    aid = AttachmentStore(s).add_bytes("scan.txt", b"passport scan", mime_type="text/plain")
    doc = ItemService(s)._append(new_item("document", "Scan", {"attachment_id": aid, "description": ""}))
    assert CollectionService(s).set_membership(doc, [family]) is True
    assert s.items.get_item(doc)["collection_ids"] == [family]
    assert [x.id for x in CollectionService(s).members(family)] == [doc]


def test_set_membership_of_an_unknown_id_changes_nothing(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    assert CollectionService(s).set_membership("00000000-0000-4000-8000-000000000001", [family]) is False


# --- deleting a collection, trash and restore ---------------------------------------------------------------

def test_deleting_a_collection_strips_it_from_live_and_trashed_logins(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    work = CollectionService(s).create("Work")
    live = login(s, user="live")
    gone = login(s, user="gone")
    CollectionService(s).set_membership(live, [family, work])
    CollectionService(s).set_membership(gone, [family])
    s.delete(gone)
    CollectionService(s).delete(family)
    assert entry(s, live)["collection_ids"] == [work]
    assert "collection_ids" not in trashed(s, gone)
    assert live in {e["id"] for e in s._payload["entries"]}


def test_a_trashed_login_keeps_its_collections_and_gets_them_back_on_restore(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    work = CollectionService(s).create("Work")
    eid = login(s)
    CollectionService(s).set_membership(eid, [family, work])
    s.delete(eid)
    assert trashed(s, eid)["collection_ids"] == [family, work]
    # A collection gone meanwhile (by any path) is left out on restore.
    s._payload["collections"] = [r for r in s._payload["collections"] if r["id"] != work]
    trashed(s, eid)["collection_ids"] = [family, work]
    s.restore_deleted(eid)
    assert entry(s, eid)["collection_ids"] == [family]


# --- travel mode ----------------------------------------------------------------------------------------------

def test_travel_mode_hides_a_login_in_a_hidden_collection(tmp_path):
    s = vault(tmp_path)
    family = CollectionService(s).create("Family")
    hidden_login = login(s, user="hidden")
    shown = login(s, user="shown")
    CollectionService(s).set_membership(hidden_login, [family])
    gone = login(s, user="trashed")
    CollectionService(s).set_membership(gone, [family])
    s.delete(gone)
    setting = travel.clean_setting(True, [family], [])
    s._read_prefs = lambda: {travel.PREF_KEY: setting}
    ids = travel.hidden_id_set(s)
    assert hidden_login in ids and gone in ids and shown not in ids
    assert CollectionService(s).members(family) == []
    with pytest.raises(TravelHiddenCollection):
        CollectionService(s).set_membership(hidden_login, [])
    with pytest.raises(TravelHiddenCollection):
        CollectionService(s).set_membership(shown, [family])


# --- read-only shares ---------------------------------------------------------------------------------------

class Pair:
    """An owner and a member of one share group, each with its own vault (as in test_vault_bridge_shared)."""

    def __init__(self, tmp_path, mode="edit"):
        self.owner = vault(tmp_path, "owner")
        self.cid = CollectionService(self.owner).create("Family")
        group = sg.create_share_group(self.owner, self.cid, password=PW, device="Owner PC", shared_mode=mode,
                                      _kdf_override=CHEAP)
        self.gid = group.group_id
        self.member = vault(tmp_path, "member")
        sg.join_share_group(self.member, sg.share_keyring(self.owner, self.gid), password=PW, device="Member PC",
                            _kdf_override=CHEAP)
        self.owner_dev = sg.share_state(self.owner, self.gid).device_id
        self.member_dev = sg.share_state(self.member, self.gid).device_id

    def dev(self, session):
        return self.owner_dev if session is self.owner else self.member_dev

    def view(self, session):
        return local_view(session, LEASE, device_id=self.dev(session), now=NOW, collection_id=self.cid)


def test_a_login_is_not_moved_into_or_out_of_a_read_only_collection(tmp_path):
    p = Pair(tmp_path, "read")
    m = p.member
    assert m.read_only_collection_ids == frozenset({p.cid})
    other = CollectionService(m).create("Mine")
    eid = login(m)
    with pytest.raises(ReadOnlyCollection):
        CollectionService(m).set_membership(eid, [p.cid])
    assert "collection_ids" not in entry(m, eid)
    CollectionService(m).set_membership(eid, [other])  # other collections are fine
    entry(m, eid)["collection_ids"] = [other, p.cid]
    with pytest.raises(ReadOnlyCollection):
        CollectionService(m).set_membership(eid, [other])
    # Editing the login itself stays allowed: it is never part of the share.
    m.update_entry_fields(eid, label="Bank (renamed)")
    assert entry(m, eid)["label"] == "Bank (renamed)"


# --- shared collections: a login stays on its owner's devices -------------------------------------------------

def test_a_login_in_a_shared_collection_is_never_published_or_deleted_by_the_share(tmp_path):
    p = Pair(tmp_path)
    eid = login(p.owner)
    CollectionService(p.owner).set_membership(eid, [p.cid])
    note = ItemService(p.owner).create_note("Shared", "family wifi", collection_ids=[p.cid])
    view = p.view(p.owner)
    assert set(view) == {note}
    assert "bank-password-1" not in json.dumps({k: s.item for k, s in view.items()})
    # A share peer's tombstone for that id (it could only guess it) leaves the login alone.
    tomb = ItemState(eid, {p.member_dev: 99}, True, NOW, None)
    report = apply(p.owner, LEASE, MergeOutcome((), (tomb,), (), ()), device_id=p.owner_dev, now=NOW,
                   collection_id=p.cid)
    assert report.deleted == 0
    assert entry(p.owner, eid)["collection_ids"] == [p.cid]


def test_removal_from_a_share_never_trashes_a_login(tmp_path):
    p = Pair(tmp_path)
    m = p.member
    other = CollectionService(m).create("Work")
    in_share = login(m, user="shared")
    in_both = login(m, user="both")
    CollectionService(m).set_membership(in_share, [p.cid])
    CollectionService(m).set_membership(in_both, [p.cid, other])
    shared_note = ItemService(m).create_note("Mine in share", "x", collection_ids=[p.cid])
    sg.adopt_keyring(p.owner, p.gid, sg.share_keyring(m, p.gid), _kdf_override=CHEAP)
    notice = sg.remove_member(p.owner, p.gid, p.member_dev, new_password=PW2, _kdf_override=CHEAP)
    moved = sg.apply_share_removal(m, p.gid, notice, sg.share_keyring(p.owner, p.gid))
    assert moved.moved == 1 and not moved.kept
    assert shared_note in {r["entry"]["id"] for r in m._payload["trash"]}
    live = {e["id"]: e for e in m._payload["entries"]}
    assert set(live) == {in_share, in_both}, "logins are never trashed"
    assert "collection_ids" not in live[in_share]
    assert live[in_both]["collection_ids"] == [other]


# --- personal sync between one person's devices ----------------------------------------------------------------

class Dev:
    def __init__(self, tmp_path, name):
        self.s = vault(tmp_path, name)
        self.id = f"dev-{name}"

    def view(self, collections=True):
        return local_view(self.s, LEASE, device_id=self.id, now=NOW, collections=collections)


def pull(dst, src, *, collections=True, src_collections=None):
    theirs = src.view(collections if src_collections is None else src_collections)
    states = tuple(theirs[k] for k in sorted(theirs))
    return run_merge(dst.s, LEASE, device_id=dst.id, views=[View({"device_id": src.id}, states)], now=NOW,
                     collections=collections)


def test_a_login_membership_syncs_as_its_cm_state_and_the_entry_record_never_changes(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    family = CollectionService(a.s).create("Family")
    eid = login(a.s)
    first = a.view()
    entry_state = first[eid]
    CollectionService(a.s).set_membership(eid, [family])
    view = a.view()
    assert view[eid] == entry_state, "the entry's record, digest and vector are untouched by a membership change"
    assert "collection_ids" not in view[eid].item["record"]
    cm = view[f"cm:{eid}"]
    assert cm.item["record"] == {"kind": "membership", "item_id": eid, "collection_ids": [family]}
    # The record a peer gets is byte for byte what it got before (v1 shape), with or without collections.
    assert a.view(collections=False)[eid] == entry_state

    report = pull(b, a)
    assert not report.issues
    assert entry(b.s, eid)["collection_ids"] == [family]
    assert b.view()[eid].item == entry_state.item

    # B moves it to Work, A follows; then B takes it out of every collection: a tombstone.
    work = CollectionService(b.s).create("Work")
    CollectionService(b.s).set_membership(eid, [work])
    pull(a, b)
    assert entry(a.s, eid)["collection_ids"] == [work]
    CollectionService(b.s).set_membership(eid, [])
    assert b.view()[f"cm:{eid}"].deleted
    pull(a, b)
    assert "collection_ids" not in entry(a.s, eid)
    # Settled: another round changes nothing.
    before = (dict(a.view()), dict(b.view()))
    pull(a, b)
    pull(b, a)
    assert (dict(a.view()), dict(b.view())) == before


def test_an_incoming_login_edit_keeps_this_devices_collections(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    family = CollectionService(a.s).create("Family")
    eid = login(a.s)
    CollectionService(a.s).set_membership(eid, [family])
    pull(b, a)
    pull(a, b)
    assert entry(b.s, eid)["collection_ids"] == [family]
    a.s.update_entry_fields(eid, password="new-password-2")
    # A run without collections (an older peer in the run): only the entry record arrives.
    report = pull(b, a, collections=False)
    assert not report.issues
    assert entry(b.s, eid)["password"] == "new-password-2"
    assert entry(b.s, eid)["collection_ids"] == [family]


def test_a_peer_record_never_brings_collection_ids_into_a_login(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    family = CollectionService(b.s).create("Family")
    eid = login(a.s)
    theirs = dict(a.view(collections=False))
    good = theirs[eid]
    record = {**good.item["record"], "collection_ids": [family]}
    theirs[eid] = ItemState(eid, good.vv, False, None, {**good.item, "record": record})
    run_merge(b.s, LEASE, device_id=b.id, views=[View({"device_id": a.id}, tuple(theirs.values()))], now=NOW,
              collections=False)
    assert eid in {e["id"] for e in b.s._payload["entries"]}
    assert "collection_ids" not in entry(b.s, eid)


def test_deleting_a_collection_on_another_device_strips_it_from_logins(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    family = CollectionService(a.s).create("Family")
    eid = login(a.s)
    gone = login(a.s, user="gone")
    CollectionService(a.s).set_membership(eid, [family])
    CollectionService(a.s).set_membership(gone, [family])
    pull(b, a)
    a.s.delete(gone)
    CollectionService(b.s).delete(family)
    pull(a, b)
    assert "collection_ids" not in entry(a.s, eid)
    assert "collection_ids" not in trashed(a.s, gone)
    assert eid in {e["id"] for e in a.s._payload["entries"]}


def test_two_devices_change_one_login_membership_at_once_and_both_stay(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    x = CollectionService(a.s).create("X")
    y = CollectionService(a.s).create("Y")
    eid = login(a.s)
    pull(b, a)
    pull(a, b)
    CollectionService(a.s).set_membership(eid, [x])
    CollectionService(b.s).set_membership(eid, [y])
    for _ in range(3):
        pull(b, a)
        pull(a, b)
    for dev in (a, b):
        assert sorted(entry(dev.s, eid)["collection_ids"]) == sorted([x, y])


# --- clean-up merge and transfer packages -------------------------------------------------------------------

def test_merging_two_logins_keeps_both_logins_collections():
    from localvault import hygiene

    a, b = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b2"
    keeper = {"id": "k", "kind": "web", "scope": {"origin": "https://x.example"}, "password": "p",
              "collection_ids": [a]}
    other = {"id": "o", "kind": "web", "scope": {"origin": "https://x.example"}, "password": "p",
             "collection_ids": [b, a]}
    assert hygiene.merge(keeper, other, NOW)["collection_ids"] == [a, b]
    bare = {**keeper, "collection_ids": []}
    assert "collection_ids" not in hygiene.merge(bare, {**other, "collection_ids": []}, NOW)


def test_a_transfer_package_never_carries_a_logins_collections():
    from localvault.transfer import _sanitize_credential

    clean = _sanitize_credential({"id": "00000000-0000-4000-8000-0000000000c3", "kind": "web",
                                  "scope": {"origin": "https://x.example"}, "username": "u", "password": "p",
                                  "label": "x", "updated_at": NOW,
                                  "collection_ids": ["00000000-0000-4000-8000-0000000000a1"]})
    assert "collection_ids" not in clean
