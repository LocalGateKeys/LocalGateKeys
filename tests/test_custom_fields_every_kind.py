"""Custom fields on every item kind (contract docs/superpowers/specs/2026-11-18-custom-fields-every-kind.md).

F1: ``payload.fields`` rows ``{name, value, hidden}`` on every typed kind but documents and passkeys; an empty
list is left out of a non-note normal form.  F2: such an item's sync wrapper is schema 2, every other state
stays schema 1.  F3: the rows are protected, kept out of history in clear, and exported.  F5: the typed editor
and detail pane of the Windows app.
"""
from __future__ import annotations

import copy
import json
import time

import pytest

from localvault import licensing
from localvault.api.result import ApiError
from localvault.app.controller import WebController
from localvault.app.typed import TypedService
from localvault.collections import CollectionService
from localvault.export import item_to_record
from localvault.history import _protected_field
from localvault.item_history import secret
from localvault.item_schema import CUSTOM_FIELD_KINDS, ItemSchemaError, validate_payload
from localvault.item_service import ItemService
from localvault.profiles import ProfileManager
from localvault.secret_text import SecretText
from localvault.settings import AppSettings
from localvault.sync import share_group as sg
from localvault.sync.engine import ItemState, merge
from localvault.sync.group import View
from localvault.sync.runner import run_merge
from localvault.sync.vault_bridge import (
    FIELDS_WRAPPER_SCHEMA,
    ITEM_WRAPPER_SCHEMA,
    BridgeError,
    _unwrap,
    apply,
    local_view,
    normal_form,
    wrapper_schema,
)
from localvault.vault import create_vault

TEST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
CHEAP = (1024, 1, 1)
MASTER = "synthetic master"
PW = "correct horse battery staple 7!"
NOW = int(time.time())
ROWS = [{"name": "PIN", "value": "1234", "hidden": True}, {"name": "Branch", "value": "Main", "hidden": False}]
KINDS = sorted(CUSTOM_FIELD_KINDS)


class FakeLease:
    def check(self) -> None:
        pass


LEASE = FakeLease()


@pytest.fixture(autouse=True)
def pro(monkeypatch):
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)


def vault(tmp_path, name="v"):
    return create_vault(tmp_path / f"{name}.json", MASTER, kdf_overrides=TEST_KDF)


def base(kind):
    return {"url": "https://example.com/"} if kind == "bookmark" else {}


def create(session, kind, rows=ROWS, **metadata):
    if kind == "bookmark":
        return ItemService(session).create_bookmark("My bookmark", "https://example.com/",
                                                    fields=copy.deepcopy(rows), **metadata)
    return ItemService(session).create_typed(kind, f"My {kind}", {**base(kind), "fields": copy.deepcopy(rows)},
                                             **metadata)


def stored(session, item_id):
    return next(i for i in session._payload["items"] if i["id"] == item_id)


# --- F1: the payload ---------------------------------------------------------------------------------------

def test_the_kinds_are_every_typed_kind_but_note_document_and_passkey():
    assert CUSTOM_FIELD_KINDS == {"bookmark", "license", "purchase", "warranty", "subscription", "identity",
                                  "card", "bank_account", "ssh_key", "api_key", "wifi", "app_login"}


@pytest.mark.parametrize("kind", KINDS)
def test_every_kind_keeps_its_custom_fields(tmp_path, kind):
    s = vault(tmp_path)
    item_id = create(s, kind)
    assert stored(s, item_id)["payload"]["fields"] == ROWS
    plain = ItemService(s).get_item(item_id, include_protected=True)
    assert plain["payload"]["fields"] == ROWS
    # Protected: a listing projection never holds the values.
    redacted = ItemService(s).get_item(item_id)
    assert "1234" not in json.dumps(redacted) and "Main" not in json.dumps(redacted)


@pytest.mark.parametrize("kind", KINDS)
def test_an_empty_or_missing_list_is_left_out_of_a_non_note_payload(kind):
    for rows in ([], None):
        payload = validate_payload(kind, {**base(kind), "fields": rows})
        assert "fields" not in payload
    assert "fields" not in validate_payload(kind, base(kind))


def test_a_note_keeps_its_empty_list():
    assert validate_payload("note", {"body": ""})["fields"] == []


def test_rows_are_normalised():
    rows = validate_payload("card", {"fields": [{"value": "v", "name": "n"}, {"name": "h", "value": "", "hidden": 1}]})
    assert rows["fields"] == [{"name": "n", "value": "v", "hidden": False}, {"name": "h", "value": "", "hidden": False}]


@pytest.mark.parametrize("fields", [
    [{"name": "n", "value": "v"}] * 51,
    [{"name": "n" * 101, "value": "v"}],
    [{"name": "", "value": "v"}],
    [{"name": "n", "value": "v" * 4097}],
    [{"name": "n", "value": "v", "type": "text"}],
    [{"name": "n", "value": 5}],
    ["n"],
    {"name": "n"},
])
def test_limits_and_shapes_are_refused(fields):
    with pytest.raises(ItemSchemaError):
        validate_payload("card", {"fields": fields})


def test_the_limits_themselves_are_accepted():
    rows = [{"name": "n" * 100, "value": "v" * 4096, "hidden": True}] * 50
    assert len(validate_payload("wifi", {"fields": rows})["fields"]) == 50


def test_passkeys_and_documents_take_no_custom_fields():
    row = [{"name": "n", "value": "v"}]
    with pytest.raises(ItemSchemaError):
        validate_payload("passkey", {"fields": row})
    with pytest.raises(ItemSchemaError):
        validate_payload("document", {"attachment_id": "a", "fields": row})


def test_adding_and_removing_rows_through_an_update(tmp_path):
    s = vault(tmp_path)
    item_id = ItemService(s).create_typed("card", "Visa", {"cardholder": "Ann"})
    before = copy.deepcopy(stored(s, item_id)["payload"])
    assert "fields" not in before
    assert ItemService(s).update_typed_item(item_id, payload={"fields": ROWS})
    assert stored(s, item_id)["payload"]["fields"] == ROWS
    assert ItemService(s).update_typed_item(item_id, payload={"fields": []})
    assert stored(s, item_id)["payload"] == before


def test_bookmark_license_and_identity_named_apis_take_rows(tmp_path):
    s = vault(tmp_path)
    service = ItemService(s)
    bookmark = service.create_bookmark("Docs", "https://docs.example/", fields=ROWS)
    license_id = service.create_license("App", product="App", fields=ROWS)
    identity = service.create_typed("identity", "Me", {"given_name": "Ann", "fields": ROWS})
    for item_id in (bookmark, license_id, identity):
        assert stored(s, item_id)["payload"]["fields"] == ROWS
    service.update_item(bookmark, fields=[ROWS[1]])
    assert stored(s, bookmark)["payload"]["fields"] == [ROWS[1]]
    # A browser release of an identity never carries its custom fields.
    assert "fields" not in service.identity_release_view(identity)["fields"]


# --- F3: history and export ---------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", KINDS + ["note"])
def test_custom_fields_are_secret_in_both_histories(kind):
    assert secret(kind, "payload.fields")
    assert secret(kind, "payload.fields.0.value")
    assert _protected_field(kind, "payload.fields")
    assert not secret("web", "payload.fields")


@pytest.mark.parametrize("kind", KINDS)
def test_export_carries_the_rows(tmp_path, kind):
    s = vault(tmp_path)
    item_id = create(s, kind)
    record = item_to_record(ItemService(s).get_item(item_id, include_protected=True))
    assert {"name": "PIN", "value": "1234", "hidden": True} in record.custom_fields
    assert {"name": "Branch", "value": "Main", "hidden": False} in record.custom_fields


# --- F2: the wrapper schema ---------------------------------------------------------------------------------

def _record(kind, rows):
    return {"id": "99999999-aaaa-4000-8000-000000000001", "kind": kind, "title": "T", "created_at": NOW - 10,
            "updated_at": NOW, "payload": {**base(kind), "fields": rows}}


@pytest.mark.parametrize("kind", KINDS)
def test_schema_2_only_with_rows(kind):
    with_rows = normal_form("item", _record(kind, ROWS))
    without = normal_form("item", _record(kind, []))
    assert wrapper_schema("item", with_rows) == FIELDS_WRAPPER_SCHEMA == 2
    assert wrapper_schema("item", without) == ITEM_WRAPPER_SCHEMA == 1
    assert "fields" not in without["payload"]


def test_notes_entries_and_other_namespaces_stay_schema_1():
    assert wrapper_schema("item", normal_form("item", _record("note", ROWS))) == 1
    assert wrapper_schema("entry", {"kind": "web", "custom_fields": ROWS}) == 1
    assert wrapper_schema("collection", {"kind": "card", "payload": {"fields": ROWS}}) == 1


def test_a_view_publishes_schema_2_then_1_byte_for_byte_after_the_rows_go(tmp_path):
    s = vault(tmp_path)
    item_id = ItemService(s).create_typed("card", "Visa", {"cardholder": "Ann"})
    first = local_view(s, LEASE, device_id="dev-a", now=NOW)[item_id]
    assert first.item["schema"] == 1
    ItemService(s).update_typed_item(item_id, payload={"fields": ROWS})
    second = local_view(s, LEASE, device_id="dev-a", now=NOW)[item_id]
    assert second.item["schema"] == 2 and second.item["record"]["payload"]["fields"] == ROWS
    ItemService(s).update_typed_item(item_id, payload={"fields": []})
    third = local_view(s, LEASE, device_id="dev-a", now=NOW)[item_id]
    assert third.item["schema"] == 1
    assert {k: v for k, v in third.item["record"].items() if k != "updated_at"} == \
        {k: v for k, v in first.item["record"].items() if k != "updated_at"}


def _state(item_id, wrapper):
    return ItemState(item_id, {"A": 1}, False, None, wrapper)


def test_the_reader_takes_item_schema_1_and_2_and_refuses_3(tmp_path):
    s = vault(tmp_path)
    item_id = create(s, "card")
    wrapper = local_view(s, LEASE, device_id="dev-a", now=NOW)[item_id].item
    assert wrapper["schema"] == 2
    assert _unwrap(_state(item_id, wrapper), is_copy=False)[0] == "item"
    assert _unwrap(_state(item_id, {**wrapper, "schema": 1}), is_copy=False)[0] == "item"
    with pytest.raises(BridgeError) as newer:
        _unwrap(_state(item_id, {**wrapper, "schema": 3}), is_copy=False)
    assert newer.value.reason == "update-needed"


def test_entry_and_collection_states_at_schema_2_need_an_update(tmp_path):
    s = vault(tmp_path)
    eid = s.upsert_web(origin="https://bank.example", username="me", password="bank-password-1")
    CollectionService(s).set_membership(eid, [CollectionService(s).create("Family")])
    view = local_view(s, LEASE, device_id="dev-a", now=NOW, collections=True)
    entry = view[eid].item
    collection = next(st.item for sid, st in view.items() if sid.startswith("col:"))
    for sid, wrapper in ((eid, entry), ("col:x", collection)):
        assert wrapper["schema"] == 1
        with pytest.raises(BridgeError) as newer:
            _unwrap(_state(sid, {**wrapper, "schema": 2}), is_copy=False)
        assert newer.value.reason == "update-needed"


# --- sync round trips ---------------------------------------------------------------------------------------

class Dev:
    def __init__(self, tmp_path, name):
        self.s = vault(tmp_path, name)
        self.id = f"dev-{name}"

    def view(self):
        return local_view(self.s, LEASE, device_id=self.id, now=NOW)


def pull(dst, src):
    theirs = src.view()
    states = tuple(theirs[k] for k in sorted(theirs))
    return run_merge(dst.s, LEASE, device_id=dst.id, views=[View({"device_id": src.id}, states)], now=NOW)


def test_two_vaults_sync_custom_fields_on_every_kind_and_their_removal(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    ids = {kind: create(a.s, kind) for kind in KINDS}
    report = pull(b, a)
    assert not report.issues
    for kind, item_id in ids.items():
        assert stored(b.s, item_id)["payload"]["fields"] == ROWS, kind
        assert b.view()[item_id].item == a.view()[item_id].item, kind
        assert b.view()[item_id].item["schema"] == 2
    # B removes every row of the card; A follows and both publish schema 1 again.
    card = ids["card"]
    ItemService(b.s).update_typed_item(card, payload={"fields": []})
    pull(a, b)
    assert "fields" not in stored(a.s, card)["payload"]
    assert a.view()[card].item["schema"] == 1 == b.view()[card].item["schema"]
    # Settled: another round changes nothing.
    before = (dict(a.view()), dict(b.view()))
    pull(a, b)
    pull(b, a)
    assert (dict(a.view()), dict(b.view())) == before


def test_a_schema_2_wrapper_without_rows_is_stored_and_republished_at_schema_1(tmp_path):
    a, b = Dev(tmp_path, "a"), Dev(tmp_path, "b")
    item_id = ItemService(a.s).create_typed("card", "Visa", {"cardholder": "Ann"})
    state = a.view()[item_id]
    odd = ItemState(item_id, state.vv, False, None, {**state.item, "schema": 2})
    report = run_merge(b.s, LEASE, device_id=b.id, views=[View({"device_id": a.id}, (odd,))], now=NOW)
    assert not report.issues
    assert stored(b.s, item_id)["payload"]["cardholder"] == "Ann"
    republished = b.view()[item_id]
    assert republished.item["schema"] == 1
    assert republished.vv != state.vv, "the rule's wrapper wins: B publishes its own schema-1 state"


class Pair:
    def __init__(self, tmp_path):
        self.owner = vault(tmp_path, "owner")
        self.cid = CollectionService(self.owner).create("Family")
        group = sg.create_share_group(self.owner, self.cid, password=PW, device="Owner PC", shared_mode="edit",
                                      _kdf_override=CHEAP)
        self.gid = group.group_id
        self.member = vault(tmp_path, "member")
        sg.join_share_group(self.member, sg.share_keyring(self.owner, self.gid), password=PW, device="Member PC",
                            _kdf_override=CHEAP)
        self.devs = {id(self.owner): sg.share_state(self.owner, self.gid).device_id,
                     id(self.member): sg.share_state(self.member, self.gid).device_id}

    def view(self, session):
        return local_view(session, LEASE, device_id=self.devs[id(session)], now=NOW, collection_id=self.cid)

    def pull(self, dst, src):
        return apply(dst, LEASE, merge(self.view(dst), self.view(src).values()), device_id=self.devs[id(dst)],
                     now=NOW, collection_id=self.cid)


def test_a_shared_collection_item_carries_its_custom_fields_both_ways(tmp_path):
    p = Pair(tmp_path)
    item_id = create(p.owner, "api_key", collection_ids=[p.cid])
    assert p.view(p.owner)[item_id].item["schema"] == 2
    report = p.pull(p.member, p.owner)
    assert report.applied == 1
    assert stored(p.member, item_id)["payload"]["fields"] == ROWS
    ItemService(p.member).update_typed_item(item_id, payload={"fields": [ROWS[0]]})
    p.pull(p.owner, p.member)
    assert stored(p.owner, item_id)["payload"]["fields"] == [ROWS[0]]


# --- F5: the typed editor and detail pane ---------------------------------------------------------------------

class Bus:
    def emit(self, name, detail):
        pass


class Sched:
    def call_later(self, delay, fn):
        return fn

    def cancel(self, handle):
        pass


class FakeClipboard:
    timeout_seconds = 30

    def __init__(self):
        self.value = None

    def copy(self, text):
        self.value = text

    def clear(self):
        self.value = None

    def remaining(self):
        return None


class Port:
    def __init__(self):
        self.passwords, self.asked = [], []

    def ask_password(self, title, message):
        self.asked.append(title)
        answer = self.passwords.pop(0) if self.passwords else None
        return None if answer is None else SecretText.from_str(answer)

    def notify(self, kind, title, message):
        self.asked.append(f"{kind}:{title}")

    def confirm(self, title, message):
        return True

    def show_upgrade(self, *, limit, message, on_enter):
        pass


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": TEST_KDF})
    controller.create(MASTER, MASTER)
    controller.clipboard = FakeClipboard()
    port = Port()
    return TypedService(controller, port), controller, port


def _save(service, ref, kind, rows, removed=None, revision=None, values=None):
    data = {"title": "T", "tags": [], "favorite": False, "values": values or {}, "protected": {}, "clear": [],
            "custom_fields": rows}
    if removed is not None:
        data["custom_fields_removed"] = removed
    if revision is not None:
        data["revision"] = revision
    return service.save(ref, kind, data)["ref"]


def _payload(controller, ref):
    return controller.session.item_service.get_item(ref["id"], include_protected=True)["payload"]


def test_schema_marks_the_kinds_with_custom_fields(app):
    service, _controller, _port = app
    schema = service.schema()
    kinds = {k["kind"]: k for k in schema["kinds"]}
    assert {k for k, v in kinds.items() if v["custom_fields"]} == CUSTOM_FIELD_KINDS | {"note"}
    assert schema["custom_field_limits"] == {"rows": 50, "name": 100, "value": 4096}


@pytest.mark.parametrize("kind", ["card", "wifi", "bookmark", "identity", "license", "subscription"])
def test_editor_creates_rows_and_detail_masks_the_hidden_one(app, kind):
    service, controller, _port = app
    values = {"url": "https://example.com/"} if kind == "bookmark" else {}
    ref = _save(service, None, kind, copy.deepcopy(ROWS), values=values)
    assert _payload(controller, ref)["fields"] == ROWS
    detail = service.detail(ref)
    assert detail["custom_fields"] == [{"index": 0, "name": "PIN", "value": None, "hidden": True},
                                       {"index": 1, "name": "Branch", "value": "Main", "hidden": False}]
    assert "1234" not in json.dumps(detail)
    edit = service.open_edit(ref)
    assert edit["custom_fields"] == detail["custom_fields"]
    assert "1234" not in json.dumps(edit)


def test_editor_keeps_a_hidden_value_unseen_and_changes_renames_and_removes_rows(app):
    service, controller, _port = app
    ref = _save(service, None, "card", copy.deepcopy(ROWS) + [{"name": "Old", "value": "x", "hidden": False}])
    revision = service.open_edit(ref)["revision"]
    _save(service, ref, "card", [{"index": 0, "name": "Card PIN", "value": None, "hidden": True},
                                 {"index": 1, "name": "Branch", "value": "North", "hidden": False},
                                 {"name": "Color", "value": "red", "hidden": False}], removed=[2], revision=revision)
    assert _payload(controller, ref)["fields"] == [{"name": "Card PIN", "value": "1234", "hidden": True},
                                                   {"name": "Branch", "value": "North", "hidden": False},
                                                   {"name": "Color", "value": "red", "hidden": False}]
    # A save without the key (an expiry set from a token, say) keeps every row.
    revision = service.open_edit(ref)["revision"]
    service.save(ref, "card", {"title": "T", "tags": [], "favorite": False, "values": {"cardholder": "Ann"},
                               "protected": {}, "clear": [], "revision": revision})
    assert len(_payload(controller, ref)["fields"]) == 3
    # Removing every row leaves the key out.
    revision = service.open_edit(ref)["revision"]
    _save(service, ref, "card", [], removed=[0, 1, 2], revision=revision)
    assert "fields" not in _payload(controller, ref)


def test_editor_refuses_a_save_that_would_drop_rows_it_never_listed(app):
    service, controller, _port = app
    ref = _save(service, None, "wifi", copy.deepcopy(ROWS))
    revision = service.open_edit(ref)["revision"]
    with pytest.raises(ApiError) as changed:
        _save(service, ref, "wifi", [{"name": "New", "value": "v", "hidden": False}], revision=revision)
    assert changed.value.code == "changed"
    assert _payload(controller, ref)["fields"] == ROWS


@pytest.mark.parametrize(("rows", "message"), [
    ([{"name": " ", "value": "v"}], "Enter a name for this field."),
    ([{"name": "n" * 101, "value": "v"}], "A field name can be at most 100 characters."),
    ([{"name": "n", "value": "v" * 4097}], "A field value can be at most 4096 characters."),
    ([{"name": "n", "value": "v"}] * 51, "An item can have at most 50 custom fields."),
])
def test_editor_limit_errors(app, rows, message):
    service, _controller, _port = app
    with pytest.raises(ApiError) as invalid:
        _save(service, None, "card", rows)
    assert invalid.value.code == "invalid" and invalid.value.message == message


def test_unhiding_a_kept_hidden_value_needs_reauthentication(app):
    service, controller, port = app
    ref = _save(service, None, "card", copy.deepcopy(ROWS))
    revision = service.open_edit(ref)["revision"]
    rows = [{"index": 0, "name": "PIN", "value": None, "hidden": False},
            {"index": 1, "name": "Branch", "value": None, "hidden": False}]
    with pytest.raises(ApiError) as cancelled:
        _save(service, ref, "card", rows, revision=revision)
    assert cancelled.value.code == "cancelled"
    assert _payload(controller, ref)["fields"][0]["hidden"] is True
    port.passwords = [MASTER]
    _save(service, ref, "card", rows, revision=revision)
    assert _payload(controller, ref)["fields"][0] == {"name": "PIN", "value": "1234", "hidden": False}


def test_reveal_and_copy_of_a_hidden_row_need_reauthentication(app):
    service, controller, port = app
    ref = _save(service, None, "api_key", copy.deepcopy(ROWS))
    with pytest.raises(ApiError):
        service.reveal(ref, "custom:0")
    assert port.asked[-1] == "Confirm to reveal PIN"
    port.passwords = [MASTER]
    assert service.reveal(ref, "custom:0") == {"value": "1234", "mask_after": 30}
    port.passwords = [MASTER]
    service.copy(ref, "custom:0")
    assert controller.clipboard.value == "1234"
    # A visible row needs no confirmation.
    asked = len(port.asked)
    assert service.reveal(ref, "custom:1")["value"] == "Main"
    assert len(port.asked) == asked
    with pytest.raises(ApiError) as gone:
        service.reveal(ref, "custom:9")
    assert gone.value.code == "changed"
    with pytest.raises(ApiError):
        service.reveal(ref, "custom:x")


def test_a_note_hidden_row_needs_the_master_password(app):
    service, _controller, port = app
    ref = _save(service, None, "note", copy.deepcopy(ROWS), values={"body": "b"})
    with pytest.raises(ApiError):
        service.reveal(ref, "custom:0")
    assert port.asked[-1] == "Confirm to reveal this note"
    port.passwords = [MASTER]
    assert service.reveal(ref, "custom:0")["value"] == "1234"


def test_passkeys_have_no_custom_field_rows(app):
    service, _controller, _port = app
    kinds = {k["kind"]: k for k in service.schema()["kinds"]}
    assert kinds["passkey"]["custom_fields"] is False and kinds["document"]["custom_fields"] is False
