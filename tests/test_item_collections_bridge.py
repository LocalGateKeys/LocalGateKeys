"""The per-item Collections picker on Windows: item_collections_get / item_collections_set for every kind."""
from __future__ import annotations

import pytest
from test_api_bridge import KDF, Bus, Ops, Sched

from localvault import licensing, travel
from localvault.api.bridge import Api
from localvault.app.controller import WebController
from localvault.attachments import AttachmentStore
from localvault.item_schema import new_item
from localvault.item_service import ItemService
from localvault.profiles import ProfileManager
from localvault.settings import AppSettings
from localvault.vault import VaultSession
from localvault.web.ui_port import WebUiPort

MASTER = "master password 12"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    api = Api(controller, WebUiPort(Bus(), timeout=1), Ops())
    assert api.vault_create(MASTER, MASTER)["ok"] is True
    return api


def _session(api):
    return api._controller.session


def _collection(api, name):
    rows = api.collections_create(name)["collections"]
    return next(r["id"] for r in rows if r["name"] == name)


def _web(api):
    eid = _session(api).upsert_web(origin="https://bank.example", username="me", password="bank-password-1")
    return {"source": "credential", "id": eid, "kind": "web"}


def _desktop(api):
    eid = _session(api).add_desktop(
        label="Example app", username="ann", password="pw-desktop-12345", exe_path=r"C:\Apps\example.exe",
        exe_sha256="a" * 64, window_title="Sign in",
        control_fingerprint=[{"index": 0, "control_type": "Edit", "is_password": True}], username_selector=None,
        password_selector={"automation_id": "pw", "class_name": "Edit", "name": "", "control_type": "Edit",
                           "framework_id": "Win32"},
        signer=None, binding_mode="strict")
    return {"source": "credential", "id": eid, "kind": "desktop"}


def _note(api):
    iid = ItemService(_session(api))._append(new_item("note", "Router", {"body": "hello"}))
    return {"source": "typed", "id": iid, "kind": "note"}


def _document(api):
    s = _session(api)
    aid = AttachmentStore(s).add_bytes("scan.txt", b"passport scan", mime_type="text/plain")
    iid = ItemService(s)._append(new_item("document", "Scan", {"attachment_id": aid, "description": ""}))
    return {"source": "typed", "id": iid, "kind": "document"}


def _stored(api, ref):
    s = _session(api)
    if ref["source"] == "credential":
        return s.items.entry_collection_ids(ref["id"])
    return list(s.items.get_item(ref["id"])["collection_ids"])


@pytest.mark.parametrize("make", [_web, _desktop, _note, _document])
def test_every_kind_round_trips(api, make):
    family, work = _collection(api, "Family"), _collection(api, "Work")
    ref = make(api)
    view = api.item_collections_get(ref)
    assert view["ok"] is True and view["collection_ids"] == [] and view["limit"] == 20 and view["can_change"]
    assert {r["id"] for r in view["collections"]} == {family, work}
    saved = api.item_collections_set(ref, [work, family], view["revision"])
    assert saved["ok"] is True, saved
    assert saved["collection_ids"] == [work, family] and saved["names"] == ["Work", "Family"]
    assert _stored(api, ref) == [work, family]
    # Remove one, and the item shows in the other's list only.
    again = api.item_collections_set(ref, [family], saved["revision"])
    assert again["collection_ids"] == [family] and _stored(api, ref) == [family]


def test_a_stale_revision_is_refused(api):
    family = _collection(api, "Family")
    ref = _note(api)
    old = api.item_collections_get(ref)["revision"]
    assert api.item_collections_set(ref, [family], old)["ok"] is True
    stale = api.item_collections_set(ref, [], old)
    assert stale["ok"] is False and stale["error"]["code"] == "stale"
    assert _stored(api, ref) == [family]


def test_a_stale_revision_on_a_login_is_refused(api):
    family = _collection(api, "Family")
    ref = _web(api)
    old = api.item_collections_get(ref)["revision"]
    assert api.item_collections_set(ref, [family], old)["ok"] is True
    stale = api.item_collections_set(ref, [], old)
    assert stale["ok"] is False and stale["error"]["code"] == "stale"


def test_at_most_twenty(api):
    ids = [_collection(api, f"C{i:02}") for i in range(21)]
    ref = _note(api)
    assert api.item_collections_set(ref, ids[:20])["ok"] is True
    over = api.item_collections_set(ref, ids)
    assert over["ok"] is False and "20" in over["error"]["message"]
    assert len(_stored(api, ref)) == 20


def test_unknown_ids_and_bad_input_are_refused(api):
    ref = _web(api)
    assert api.item_collections_set(ref, ["nope"])["error"]["code"] == "invalid"
    assert api.item_collections_set(ref, "nope")["ok"] is False
    assert api.item_collections_get({"source": "credential", "id": "x"})["ok"] is False
    assert api.item_collections_get({"source": "credential", "id": "missing", "kind": "web"})["error"]["code"] == "not_found"


def test_read_only_shared_collection_is_refused_with_a_friendly_error(api, monkeypatch):
    family, shared = _collection(api, "Family"), _collection(api, "Shared")
    monkeypatch.setattr(VaultSession, "read_only_collection_ids", property(lambda self: frozenset({shared})))
    login = _web(api)
    view = api.item_collections_get(login)
    row = next(r for r in view["collections"] if r["id"] == shared)
    assert row["read_only"] is True and view["can_change"] is True
    refused = api.item_collections_set(login, [shared])
    assert refused["ok"] is False and refused["error"]["code"] == "read_only"
    assert "Traceback" not in refused["error"]["message"] and "read-only" in refused["error"]["message"]
    assert api.item_collections_set(login, [family])["ok"] is True
    # A typed item already in the read-only collection cannot change at all.
    note = _note(api)
    monkeypatch.setattr(VaultSession, "read_only_collection_ids", property(lambda self: frozenset()))
    assert api.item_collections_set(note, [shared])["ok"] is True
    monkeypatch.setattr(VaultSession, "read_only_collection_ids", property(lambda self: frozenset({shared})))
    assert api.item_collections_get(note)["can_change"] is False
    assert api.item_collections_set(note, [shared, family])["error"]["code"] == "read_only"


def _travel(api, hidden_ids):
    setting = travel.clean_setting(True, hidden_ids, [])
    _session(api)._read_prefs = lambda: {travel.PREF_KEY: setting}


def test_travel_hides_collections_and_hidden_items(api):
    family, secret = _collection(api, "Family"), _collection(api, "Secret")
    shown, hidden = _web(api), _note(api)
    assert api.item_collections_set(hidden, [secret])["ok"] is True
    _travel(api, [secret])
    view = api.item_collections_get(shown)
    assert [r["id"] for r in view["collections"]] == [family]
    assert api.item_collections_set(shown, [secret])["error"]["code"] == "invalid"
    assert api.item_collections_get(hidden)["error"]["code"] == "not_found"


def test_travel_hidden_ids_are_kept_on_save(api, monkeypatch):
    family, secret = _collection(api, "Family"), _collection(api, "Secret")
    ref = _desktop(api)
    assert api.item_collections_set(ref, [secret])["ok"] is True
    _travel(api, [secret])
    # Defence in depth: even if the item itself were shown, its hidden collection is never dropped.
    monkeypatch.setattr("localvault.app.item_collections.refuse_travel_hidden", lambda *_: None)
    view = api.item_collections_get(ref)
    assert view["collection_ids"] == [] and view["names"] == []
    saved = api.item_collections_set(ref, [family], view["revision"])
    assert saved["ok"] is True, saved
    assert _stored(api, ref) == [family, secret]


def test_archived_collection_is_listed_only_while_the_item_is_in_it(api, monkeypatch):
    family, old = _collection(api, "Family"), _collection(api, "Old")
    ref = _note(api)
    assert api.item_collections_set(ref, [old])["ok"] is True
    rows = _session(api)._require_typed_catalog()["collections"]
    real = _session(api).collections.list

    def listed():
        return [dict(r, archived=True) if r["id"] == old else r for r in real()]

    monkeypatch.setattr(type(_session(api).collections), "list", lambda self: listed())
    assert rows
    view = api.item_collections_get(ref)
    assert next(r for r in view["collections"] if r["id"] == old)["archived"] is True
    assert api.item_collections_set(ref, [family])["ok"] is True
    assert old not in {r["id"] for r in api.item_collections_get(ref)["collections"]}


def test_locked_vault_is_refused(api):
    ref = _web(api)
    api.vault_lock()
    assert api.item_collections_get(ref)["error"]["code"] == "locked"
