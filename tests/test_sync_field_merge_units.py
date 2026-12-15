"""Field merge (contract 2026-12-01, F4): every unit kind, every fallback, the vector rule, idempotence, symmetry.

Pure tests of ``sync.field_merge`` and ``engine.merge``; the base store has its own section at the end.
"""
from __future__ import annotations

import copy
import hashlib
import random

import pytest

from localvault.sync import vault_bridge_bases as vbb
from localvault.sync.engine import ItemState, bump, conflict_copy_id, merge
from localvault.sync.field_merge import (
    ABSENT,
    HISTORY_ROWS_KEPT,
    field_merge,
    find_base,
    meet,
    metadata_merge,
)
from localvault.updates import canonical_json

A = "a1111111-0000-4000-8000-00000000000a"
B = "b2222222-0000-4000-8000-00000000000b"
C = "c3333333-0000-4000-8000-00000000000c"
ID = "11111111-aaaa-4000-8000-000000000001"


def entry(updated_at: int = 100, **fields) -> dict:
    record = {"id": ID, "kind": "web", "created_at": 10, "updated_at": updated_at, "label": "Bank",
              "username": "sam", "password": "p0", "notes": "", "tags": ["home"], "favorite": False,
              "password_history": [], "policy": {"fill": "click", "save_prompts": True},
              "scope": {"origin": "https://bank.example"}}
    for key, value in fields.items():
        if value is ABSENT:
            record.pop(key, None)
        else:
            record[key] = value
    return {"ns": "entry", "schema": 1, "updated_at": updated_at, "record": record}


def item(kind: str = "note", updated_at: int = 100, payload: dict | None = None, **fields) -> dict:
    record = {"id": ID, "kind": kind, "created_at": 10, "updated_at": updated_at, "title": "Thing", "tags": [],
              "favorite": False, "payload": payload if payload is not None else {"body": "x"}}
    record.update(fields)
    has_fields = isinstance(record["payload"].get("fields"), list) and record["payload"]["fields"]
    schema = 2 if kind != "note" and has_fields else 1
    return {"ns": "item", "schema": schema, "updated_at": updated_at, "record": record}


def fm(base, local, remote, winner="remote"):
    return field_merge(base, local, remote, remote if winner == "remote" else local)


def rec(result) -> dict:
    assert result is not None
    return result.wrapper["record"]


# --- meet and find_base (F4.3) ---------------------------------------------------------------------------


def test_meet_is_the_componentwise_minimum_without_zeros():
    assert meet({A: 3, B: 2}, {A: 2, B: 5, C: 1}) == {A: 2, B: 2}
    assert meet({A: 3}, {B: 3}) == {}
    assert list(meet({B: 1, A: 1}, {A: 1, B: 1})) == [A, B]


def test_find_base_needs_exactly_one_content_at_the_meet():
    w1, w2 = entry(label="one"), entry(label="two")
    va, vb = {A: 4, B: 2}, {A: 3, B: 3}
    assert find_base([({A: 3, B: 2}, w1)], va, vb) == w1
    assert find_base([({B: 2, A: 3, C: 0}, w1)], va, vb) == w1  # canonical form compared
    assert find_base([({A: 3, B: 1}, w1)], va, vb) is None  # not at the meet
    assert find_base([({A: 3, B: 2}, w1), ({A: 3, B: 2}, copy.deepcopy(w1))], va, vb) == w1  # same content
    assert find_base([({A: 3, B: 2}, w1), ({A: 3, B: 2}, w2)], va, vb) is None  # ambiguous
    assert find_base([({A: 3, B: 2}, None), ({A: 3, B: 2}, w1)], va, vb) == w1  # tombstone ignored
    assert find_base([({A: 3}, w1)], {A: 3}, {B: 1}) is None  # empty meet
    assert find_base(None, va, vb) is None


# --- one unit at a time (F4.4, F4.5) ---------------------------------------------------------------------


def test_scalar_unit_rules():
    base = entry(label="Bank")
    assert rec(fm(base, entry(label="X"), entry(label="X")))["label"] == "X"  # l == r
    assert rec(fm(base, entry(label="Bank"), entry(101, label="R")))["label"] == "R"  # l == b
    assert rec(fm(base, entry(label="L"), entry(101, label="Bank")))["label"] == "L"  # r == b
    clash = fm(base, entry(label="L"), entry(101, label="R"))
    assert clash.clash and rec(clash)["label"] == "R"  # the rank winner's value
    clash = fm(base, entry(label="L"), entry(101, label="R"), winner="local")
    assert clash.clash and rec(clash)["label"] == "L"


def test_absent_differs_from_null():
    base = entry(totp=None)
    result = fm(base, entry(totp=ABSENT), entry(101, totp=None))
    assert "totp" not in rec(result) and not result.clash
    result = fm(entry(), entry(totp=None), entry(101))
    assert rec(result)["totp"] is None


def test_set_unit_adds_and_removes_and_orders_winner_first():
    base = entry(tags=["x", "y"])
    result = fm(base, entry(tags=["x", "y", "z"]), entry(101, tags=["y", "w"]))
    assert not result.clash
    assert rec(result)["tags"] == ["y", "w", "z"]  # x removed by remote, z and w added
    gone = fm(base, entry(tags=["x"]), entry(101, tags=["y"]))
    assert rec(gone)["tags"] == []  # each side removed one: the winner holds the key, so []
    absent = fm(entry(tags=["x"]), entry(tags=ABSENT), entry(101, tags=ABSENT))
    assert "tags" not in rec(absent)


def test_set_unit_that_is_not_a_string_set_is_a_scalar():
    base = entry(tags=["x", "x"])
    result = fm(base, entry(tags=["x", "x", "l"]), entry(101, tags=["x", "x", "r"]))
    assert result.clash and rec(result)["tags"] == ["x", "x", "r"]


def test_rows_by_name():
    pin, door = {"name": "PIN", "value": "1"}, {"name": "Door", "value": "9"}
    base = entry(custom_fields=[pin])
    edit_vs_add = fm(base, entry(custom_fields=[{"name": "PIN", "value": "2"}]),
                     entry(101, custom_fields=[pin, door]))
    assert not edit_vs_add.clash
    assert rec(edit_vs_add)["custom_fields"] == [{"name": "PIN", "value": "2"}, door]
    delete_vs_same = fm(base, entry(custom_fields=[]), entry(101, custom_fields=[pin, door]))
    assert rec(delete_vs_same)["custom_fields"] == [door]
    delete_vs_edit = fm(base, entry(custom_fields=[]), entry(101, custom_fields=[{"name": "PIN", "value": "3"}]))
    assert delete_vs_edit.clash and rec(delete_vs_edit)["custom_fields"] == [{"name": "PIN", "value": "3"}]


def test_rows_with_duplicate_names_are_a_scalar():
    dup = [{"name": "PIN", "value": "1"}, {"name": "PIN", "value": "2"}]
    result = fm(entry(custom_fields=dup), entry(custom_fields=dup + [{"name": "A", "value": "a"}]),
                entry(101, custom_fields=dup + [{"name": "B", "value": "b"}]))
    assert result.clash


def _row(n: int) -> dict:
    return {"changed_at": 1000 + n, "password": f"old-{n}"}


def test_history_rows_union_and_removal():
    base = entry(password_history=[_row(1), _row(2)])
    result = fm(base, entry(password_history=[_row(3), _row(1), _row(2)]), entry(101, password_history=[_row(4), _row(1)]))
    assert not result.clash
    assert rec(result)["password_history"] == [_row(4), _row(3), _row(1)]  # newest first, row 2 removed by remote


def test_history_overflow_without_clash_falls_back_and_with_clash_trims():
    base = entry(password_history=[_row(n) for n in range(6)])
    left = [_row(n) for n in range(10, 15)] + base["record"]["password_history"]
    right = [_row(n) for n in range(20, 25)] + base["record"]["password_history"]
    assert fm(base, entry(password_history=left), entry(101, password_history=right)) is None  # F4.5: no clash
    clash = fm(base, entry(password_history=left, label="L"), entry(101, password_history=right, label="R"))
    assert clash.clash and len(rec(clash)["password_history"]) == HISTORY_ROWS_KEPT


def test_history_with_duplicate_rows_is_a_scalar():
    dup = [_row(1), _row(1)]
    result = fm(entry(password_history=dup), entry(password_history=dup + [_row(2)]),
                entry(101, password_history=dup + [_row(3)]))
    assert result.clash and rec(result)["password_history"] == dup + [_row(3)]


def test_policy_keys_merge_one_by_one():
    base = entry(policy={"fill": "click", "save_prompts": True})
    result = fm(base, entry(policy={"fill": "auto", "save_prompts": True}),
                entry(101, policy={"fill": "click", "save_prompts": False, "require_master_password": True}))
    assert not result.clash
    assert rec(result)["policy"] == {"fill": "auto", "require_master_password": True, "save_prompts": False}


def test_policy_that_is_not_an_object_is_one_scalar():
    result = fm(entry(policy="weird"), entry(policy={"fill": "auto"}), entry(101, policy={"fill": "click"}))
    assert result.clash and rec(result)["policy"] == {"fill": "click"}


def test_scope_units_ai_flag_access_and_binding():
    base = entry(scope={"origin": "https://bank.example"})
    result = fm(base, entry(scope={"origin": "https://bank.example", "ai_agents": True}),
                entry(101, scope={"origin": "https://login.bank.example"}))
    assert not result.clash
    assert rec(result)["scope"] == {"ai_agents": True, "origin": "https://login.bank.example"}
    clash = fm(base, entry(scope={"origin": "https://a.example"}), entry(101, scope={"origin": "https://b.example"}))
    assert clash.clash and rec(clash)["scope"] == {"origin": "https://b.example"}


def test_item_title_payload_keys_and_collection_ids():
    base = item(payload={"body": "x", "extra": 1})
    result = fm(base, item(title="New", payload={"body": "x", "extra": 1}),
                item(updated_at=101, payload={"body": "y", "extra": 1}, collection_ids=["c1"]))
    assert not result.clash
    assert rec(result)["title"] == "New" and rec(result)["payload"] == {"body": "y", "extra": 1}
    assert rec(result)["collection_ids"] == ["c1"]


@pytest.mark.parametrize(("kind", "first", "second", "outside"), [
    ("card", "number", "last4", "holder"), ("bank_account", "account_number", "number_format", "holder"),
    ("ssh_key", "private_key", "public_key", "holder"), ("passkey", "credential_id", "private_key", "notes"),
])
def test_group_units_merge_as_one_value(kind, first, second, outside):
    base_payload = {first: "1", second: "2", outside: "Sam"}
    base = item(kind, payload=dict(base_payload))
    inside_vs_outside = fm(base, item(kind, payload={**base_payload, first: "L"}),
                           item(kind, 101, payload={**base_payload, outside: "Alex"}))
    assert not inside_vs_outside.clash
    assert rec(inside_vs_outside)["payload"] == {first: "L", second: "2", outside: "Alex"}
    both_inside = fm(base, item(kind, payload={**base_payload, first: "L"}),
                     item(kind, 101, payload={**base_payload, second: "R"}))
    assert both_inside.clash  # two different keys of one group: one unit changed on both sides
    assert rec(both_inside)["payload"] == {first: "1", second: "R", outside: "Sam"}


def test_passkey_notes_are_outside_the_group():
    base_payload = {"credential_id": "c", "rp_id": "example.com", "notes": ""}
    result = fm(item("passkey", payload=dict(base_payload)), item("passkey", payload={**base_payload, "notes": "n"}),
                item("passkey", 101, payload={**base_payload, "rp_id": "login.example.com"}))
    assert not result.clash and rec(result)["payload"]["notes"] == "n"


def test_fields_rows_in_a_typed_item_and_the_schema_follows():
    base = item("login", payload={"url": "u"})
    result = fm(base, item("login", payload={"url": "v"}),
                item("login", 101, payload={"url": "u", "fields": [{"name": "PIN", "value": "1"}]}))
    assert not result.clash and result.wrapper["schema"] == 2
    note = fm(item(), item(payload={"body": "x", "fields": [{"name": "a", "value": "1"}]}),
              item(updated_at=101, title="T"))
    assert note.wrapper["schema"] == 1  # a note stays schema 1


def _doc(updated_at=100, att="att-1", ref="ref-1", title="Lease"):
    w = item("document", updated_at, payload={"attachment_id": att, "pages": 1}, title=title)
    w["attachment"] = {"ref": ref}
    return w


def test_document_file_unit_is_attachment_and_its_id():
    result = fm(_doc(), _doc(title="Lease 2026"), _doc(101, att="att-2", ref="ref-2"))
    assert not result.clash
    assert result.wrapper["attachment"] == {"ref": "ref-2"} and rec(result)["payload"]["attachment_id"] == "att-2"
    assert rec(result)["title"] == "Lease 2026"
    clash = fm(_doc(), _doc(att="att-3", ref="ref-3"), _doc(101, att="att-2", ref="ref-2"))
    assert clash.clash and clash.wrapper["attachment"] == {"ref": "ref-2"}


# --- fallbacks: field_merge says None (F4.2, F4.4) -----------------------------------------------------


def _with(w, **top):
    out = copy.deepcopy(w)
    out.update(top)
    return out


def _with_record(w, **fields):
    out = copy.deepcopy(w)
    out["record"].update(fields)
    return out


@pytest.mark.parametrize("case", [
    "local-not-object", "ns-differs", "ns-not-syncable", "id-differs", "kind-differs", "unknown-record-key",
    "unknown-wrapper-key", "attachment-on-a-note", "bad-schema", "payload-not-object", "winner-neither",
    "base-other-ns",
])
def test_not_mergeable_gives_none(case):
    base, local, remote = entry(), entry(label="L"), entry(101, password="R")
    winner = remote
    if case == "local-not-object":
        local = None
    elif case == "ns-differs":
        remote = item()
    elif case == "ns-not-syncable":
        base, local, remote = (_with(w, ns="collection") for w in (base, local, remote))
        winner = remote
    elif case == "id-differs":
        remote = _with_record(remote, id="other")
        winner = remote
    elif case == "kind-differs":
        remote = _with_record(remote, kind="app")
        winner = remote
    elif case == "unknown-record-key":
        remote = _with_record(remote, color="red")
        winner = remote
    elif case == "unknown-wrapper-key":
        remote = _with(remote, extra=1)
        winner = remote
    elif case == "attachment-on-a-note":
        base, local, remote = item(), item(title="L"), _with(item(updated_at=101), attachment={"ref": "r"})
        winner = remote
    elif case == "bad-schema":
        remote = _with(remote, schema=3)
        winner = remote
    elif case == "payload-not-object":
        base, local, remote = item(), item(title="L"), item(updated_at=101, payload=None)
        remote["record"]["payload"] = "text"
        winner = remote
    elif case == "winner-neither":
        winner = entry(label="Z")
    elif case == "base-other-ns":
        base = item()
    assert field_merge(base, local, remote, winner) is None


# --- metadata merge (F4.7) -------------------------------------------------------------------------------


def test_metadata_merge_only_for_timestamp_differences():
    local, remote = entry(updated_at=100), entry(updated_at=105)
    local["record"]["created_at"] = 5
    out = metadata_merge(local, remote, remote)
    assert out["updated_at"] == 105 and out["record"]["created_at"] == 5 and out["record"]["updated_at"] == 105
    assert metadata_merge(entry(label="a"), entry(105, label="b"), entry(105, label="b")) is None


# --- through engine.merge: vectors, counts, fallbacks ------------------------------------------------------


def st(w, vv, *, deleted=False) -> ItemState:
    return ItemState(ID, dict(vv), deleted, 50 if deleted else None, None if deleted else w)


def run(local_w, local_vv, remote_w, remote_vv, base_w, base_vv=None, *, device=A, accept=None, bases=True):
    loc, rem = st(local_w, local_vv), st(remote_w, remote_vv)
    if base_vv is None:
        base_vv = meet(local_vv, remote_vv)
    b = {ID: [(base_vv, base_w)]} if bases else None
    return merge({ID: loc}, [rem], bases=b, device_id=device, accept=accept), loc, rem


LV, RV = {A: 4, B: 2}, {A: 3, B: 3}


def test_clean_merge_bumps_the_joined_vector_and_counts_merged():
    out, loc, rem = run(entry(notes="n"), LV, entry(101, password="R"), RV, entry())
    assert out.copies == () and out.conflicts == () and out.merged == ((loc, rem),)
    (up,) = out.upserts
    assert up.vv == bump({A: 4, B: 3}, A)
    assert up.item["record"]["notes"] == "n" and up.item["record"]["password"] == "R"


def test_merge_equal_to_the_winner_takes_the_join_without_a_bump():
    winner = entry(101, password="R", notes="n")
    out, _loc, _rem = run(entry(notes="n"), LV, winner, RV, entry())
    (up,) = out.upserts
    assert up.vv == {A: 4, B: 3} and canonical_json(up.item) == canonical_json(winner)


def test_clash_makes_a_copy_of_the_loser_and_keeps_merged_units():
    loser = entry(label="L", notes="n")
    out, loc, rem = run(loser, LV, entry(101, label="R"), RV, entry())
    assert out.conflicts == ((loc, rem),) and out.merged == ()
    (up,) = out.upserts
    assert up.item["record"]["label"] == "R" and up.item["record"]["notes"] == "n"
    (cp,) = out.copies
    assert cp.vv == LV and cp.item["record"]["label"] == "L"
    body = {k: v for k, v in loser.items() if k != "id"}
    assert cp.item_id == conflict_copy_id(ID, hashlib.sha256(canonical_json(body)).hexdigest())


def _today(local_w, remote_w):
    return merge({ID: st(local_w, LV)}, [st(remote_w, RV)])


@pytest.mark.parametrize("why", ["no-bases", "no-device", "base-not-at-meet", "accept-false", "accept-raises",
                                 "unmergeable"])
def test_engine_fallbacks_are_todays_rule(why):
    local_w, remote_w = entry(notes="n"), entry(101, password="R")
    kwargs: dict = {}
    base_vv = None
    bases = True
    device = A
    if why == "no-bases":
        bases = False
    elif why == "no-device":
        device = None
    elif why == "base-not-at-meet":
        base_vv = {A: 2, B: 2}
    elif why == "accept-false":
        kwargs["accept"] = lambda _w: False
    elif why == "accept-raises":
        kwargs["accept"] = lambda _w: 1 / 0
    elif why == "unmergeable":
        remote_w = _with_record(remote_w, color="red")
    out, _l, _r = run(local_w, LV, remote_w, RV, entry(), base_vv, device=device, bases=bases, **kwargs)
    today = _today(local_w, remote_w)
    assert out.upserts == today.upserts and out.copies == today.copies and out.conflicts == today.conflicts
    assert out.merged == () and len(out.copies) == 1


def test_bump_overflow_falls_back_to_todays_rule():
    big = 2**53 - 1
    out, _l, _r = run(entry(notes="n"), {A: big, B: 2}, entry(101, password="R"), {A: 3, B: 3}, entry(),
                      {A: 3, B: 2})
    assert out.merged == () and len(out.copies) == 1


def test_edit_versus_delete_and_other_namespaces_keep_todays_rule():
    loc = st(entry(notes="n"), LV)
    gone = st(None, RV, deleted=True)
    out = merge({ID: loc}, [gone], bases={ID: [({A: 3, B: 2}, entry())]}, device_id=A)
    assert out == merge({ID: loc}, [gone])
    coll_l = {"ns": "collection", "schema": 1, "updated_at": 100, "record": {"id": ID, "name": "a"}}
    coll_r = {"ns": "collection", "schema": 1, "updated_at": 101, "record": {"id": ID, "name": "b"}}
    base = {"ns": "collection", "schema": 1, "updated_at": 90, "record": {"id": ID, "name": "z"}}
    out = merge({ID: st(coll_l, LV)}, [st(coll_r, RV)], bases={ID: [({A: 3, B: 2}, base)]}, device_id=A)
    assert out == _today(coll_l, coll_r)


def test_equal_vectors_with_only_timestamps_differing_merge_metadata_without_a_copy():
    local_w, remote_w = entry(100), entry(105)
    remote_w["record"]["created_at"] = 20
    out = merge({ID: st(local_w, LV)}, [st(remote_w, LV)], bases={}, device_id=A)
    assert out.copies == () and out.conflicts == () and out.merged == ()  # F4.7 is not counted as merged
    (up,) = out.upserts
    assert up.item["updated_at"] == 105 and up.item["record"]["created_at"] == 10
    assert up.vv == bump(LV, A)  # differs from the winner (earlier created_at): bumped


# --- idempotence and symmetry ----------------------------------------------------------------------------


def test_merging_again_changes_nothing():
    out, loc, rem = run(entry(notes="n"), LV, entry(101, password="R"), RV, entry())
    (up,) = out.upserts
    bases = {ID: [({A: 3, B: 2}, entry()), (LV, loc.item), (RV, rem.item)]}
    again = merge({ID: up}, [rem], bases=bases, device_id=A)
    assert again.upserts == () and again.copies == () and again.conflicts == ()
    assert merge({ID: up}, [up], bases=bases, device_id=A) == merge({ID: up}, [up])


def test_both_devices_reach_the_same_record_and_then_stop():
    base = entry()
    left, right = entry(notes="n", tags=["home", "a"]), entry(101, password="R", tags=["b"])
    bases = {ID: [({A: 3, B: 2}, base)]}
    at_a = merge({ID: st(left, LV)}, [st(right, RV)], bases=bases, device_id=A).upserts[0]
    at_b = merge({ID: st(right, RV)}, [st(left, LV)], bases=bases, device_id=B).upserts[0]
    assert canonical_json(at_a.item) == canonical_json(at_b.item)
    # The two bumped vectors are concurrent with equal content: one more exchange joins them, no copy.
    final = merge({ID: at_a}, [at_b], bases=bases, device_id=A)
    assert final.copies == () and final.conflicts == () and final.merged == ()
    assert final.upserts[0].vv == {A: 5, B: 4}
    assert merge({ID: final.upserts[0]}, [at_b], bases=bases, device_id=A).upserts == ()


_UNIT_EDITS = {
    "label": lambda r, v: r.__setitem__("label", v),
    "password": lambda r, v: r.__setitem__("password", v),
    "notes": lambda r, v: r.__setitem__("notes", v),
    "tags": lambda r, v: r.__setitem__("tags", sorted({*r["tags"], v})),
    "untag": lambda r, v: r.__setitem__("tags", r["tags"][1:]),
    "field": lambda r, v: r.__setitem__("custom_fields", [*r.get("custom_fields", []), {"name": v, "value": v}]),
    "fill": lambda r, v: r["policy"].__setitem__("fill", v),
    "ai": lambda r, v: r["scope"].__setitem__("ai_agents", v == "x"),
    "origin": lambda r, v: r["scope"].__setitem__("origin", "https://" + v + ".example"),
    "history": lambda r, v: r.__setitem__("password_history", [{"changed_at": len(v), "password": v},
                                                                *r["password_history"]]),
}


def _edited(rng: random.Random, base: dict, stamp: int) -> dict:
    out = copy.deepcopy(base)
    for unit in rng.sample(sorted(_UNIT_EDITS), rng.randint(1, 3)):
        _UNIT_EDITS[unit](out["record"], rng.choice(["x", "y", "zz", "w" + str(stamp)]))
    out["record"]["updated_at"] = out["updated_at"] = stamp
    return out


def test_random_pairs_are_symmetric_and_idempotent():
    rng = random.Random(20261201)  # noqa: S311 - a seeded test sequence, not a secret
    for _ in range(300):
        base = entry(tags=["home", "a"], custom_fields=[{"name": "PIN", "value": "1"}])
        left, right = _edited(rng, base, rng.randint(100, 103)), _edited(rng, base, rng.randint(100, 103))
        if canonical_json(left) == canonical_json(right):
            continue
        win = right if (right["updated_at"], canonical_json(right)) > (left["updated_at"], canonical_json(left)) \
            else left
        one = field_merge(base, left, right, win)
        two = field_merge(base, right, left, win)
        assert (one is None) == (two is None)
        if one is None:
            continue
        assert canonical_json(one.wrapper) == canonical_json(two.wrapper) and one.clash == two.clash
        same = field_merge(base, one.wrapper, one.wrapper, one.wrapper)
        assert same is not None and canonical_json(same.wrapper) == canonical_json(one.wrapper)
        if not one.clash:
            # every change of either side survives a clean merge
            for side in (left, right):
                for key, value in side["record"].items():
                    if key in ("updated_at", "created_at", "tags", "custom_fields", "password_history"):
                        continue
                    old = base["record"].get(key)
                    if canonical_json(value) == canonical_json(old):
                        continue
                    got = one.wrapper["record"][key]
                    if isinstance(value, dict) and isinstance(old, dict):
                        # policy / scope merge per sub-field: each changed sub-field survives
                        for sub, sub_value in value.items():
                            if canonical_json(sub_value) != canonical_json(old.get(sub)):
                                assert canonical_json(got.get(sub)) == canonical_json(sub_value), (key, sub)
                    else:
                        assert canonical_json(got) == canonical_json(value), key


# --- base store (F3) -------------------------------------------------------------------------------------


def test_remember_keeps_newest_first_and_bounds():
    items: dict = {}
    assert vbb.remember(items, ID, entry(), {A: 1}, 10)
    assert not vbb.remember(items, ID, entry(), {A: 1}, 11)  # same wrapper and vector: nothing new
    assert vbb.remember(items, ID, entry(), {A: 1, B: 1}, 12)
    assert items[ID][0]["vvs"] == [{A: 1, B: 1}, {A: 1}] and items[ID][0]["at"] == 12
    for n in range(2, 2 + vbb.BASE_MAX_VVS + 2):
        vbb.remember(items, ID, entry(), {A: n}, 20 + n)
    assert len(items[ID][0]["vvs"]) == vbb.BASE_MAX_VVS
    for n in range(vbb.BASE_MAX_ENTRIES + 2):
        vbb.remember(items, ID, entry(label=f"v{n}"), {A: 100 + n}, 100 + n)
    assert len(items[ID]) == vbb.BASE_MAX_ENTRIES
    assert items[ID][0]["wrapper"]["record"]["label"] == f"v{vbb.BASE_MAX_ENTRIES + 1}"
    assert not vbb.remember(items, ID, {"ns": "collection"}, {A: 1}, 1)
    assert not vbb.remember(items, ID, entry(), {}, 1)


def test_prune_by_age_and_liveness():
    items: dict = {}
    vbb.remember(items, ID, entry(), {A: 1}, 0)
    vbb.remember(items, "other-id", entry(), {A: 1}, 10**9)
    vbb.prune(items, 10**9, lambda _i: True)
    assert list(items) == ["other-id"]  # the first is older than BASE_MAX_AGE_DAYS
    vbb.prune(items, 10**9, lambda i: i != "other-id")
    assert items == {}


def test_enforce_bytes_drops_the_oldest_first():
    personal: dict = {}
    share: dict = {}
    vbb.remember(personal, ID, entry(notes="x" * 500), {A: 1}, 1)
    vbb.remember(share, ID, entry(notes="y" * 500), {A: 1}, 2)
    vbb.remember(personal, "second", entry(notes="z" * 500), {A: 1}, 3)
    stores = {None: personal, "col": share}
    size = sum(len(canonical_json(e)) for s in stores.values() for es in s.values() for e in es)
    vbb.enforce_bytes(stores, size - 1)
    assert ID not in personal and ID in share and "second" in personal


def test_a_corrupted_store_reads_as_no_bases():
    good = {}
    vbb.remember(good, ID, entry(), {A: 1}, 5)
    payload = {"sync_bases": {"version": 1, "items": good}}
    assert vbb.load_items(payload, None) == good
    bad_digest = copy.deepcopy(payload)
    bad_digest["sync_bases"]["items"][ID][0]["wrapper"]["record"]["label"] = "tampered"
    assert vbb.load_items(bad_digest, None) == {}
    for broken in ([], {"version": 2, "items": {}}, {"version": 1, "items": []}, {"version": 1, "items": {ID: 3}},
                   {"version": 1, "items": {"bad id!": []}}, {"version": 1, "items": {}, "x": 1}):
        assert vbb.load_items({"sync_bases": broken}, None) == {}
    odd_entry = copy.deepcopy(payload)
    odd_entry["sync_bases"]["items"][ID].append({"digest": "short"})
    assert vbb.load_items(odd_entry, None) == good  # a bad entry is left out, the rest is kept
    unsorted = copy.deepcopy(payload)
    unsorted["sync_bases"]["items"][ID][0]["vvs"] = [{B: 1, A: 1}]
    assert vbb.load_items(unsorted, None) == {}
    assert vbb.candidates(good) == {ID: [({A: 1}, entry())]}


def test_remember_pairs_never_raises_and_drops_the_store_on_failure(monkeypatch):
    payload: dict = {}
    loc, rem = st(entry(notes="n"), LV), st(entry(101), RV)
    vbb.remember_pairs(payload, None, [(loc, rem)], 7)
    stored = vbb.load_items(payload, None)
    assert [e["vvs"] for e in stored[ID]] == [[RV], [LV]]

    def boom(*_a, **_k):
        raise RuntimeError("disk")

    monkeypatch.setattr(vbb, "remember", boom)
    vbb.remember_pairs(payload, None, [(loc, rem)], 8)
    assert "sync_bases" not in payload


def test_accept_merged_refuses_a_record_that_is_not_in_normal_form():
    assert vbb.accept_merged({"ns": "entry"}) is False
    assert vbb.accept_merged({"record": "x"}) is False


def test_a_peer_holding_a_later_change_of_this_device_turns_field_merge_off_for_the_pair():
    # The remote knows A:5 while this device (A) holds A:4: this vault was rolled back; no bump, today's rule.
    out, _l, _r = run(entry(notes="n"), {A: 4, B: 2}, entry(101, password="R"), {A: 5, B: 1}, entry(), {A: 4, B: 1})
    assert out.merged == () and len(out.copies) == 1
    assert out.upserts[0].vv == {A: 5, B: 2}
