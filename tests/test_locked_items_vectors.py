"""``tests/vectors/locked_items/gate.json``: the items-waiting-for-Pro vectors Kotlin and Swift replay.

The file must be exactly what ``scripts/make_locked_items_vectors.py`` writes today, and every case must hold for
``localvault.locked_items`` when read back from the file the way a port reads it (README.md in that folder).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from localvault import licensing
from localvault import locked_items as li

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors" / "locked_items"
DOC: dict[str, Any] = json.loads((VECTORS / "gate.json").read_text(encoding="utf-8"))


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("make_locked_items_vectors",
                                                  ROOT / "scripts" / "make_locked_items_vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_vectors_are_what_the_generator_writes(tmp_path: Path) -> None:
    generated = {path.name: path.read_bytes() for path in _generator().generate(tmp_path)}
    assert sorted(generated) == ["gate.json"]
    committed = (VECTORS / "gate.json").read_bytes()
    assert committed == generated["gate.json"], "regenerate with scripts/make_locked_items_vectors.py"
    assert committed.endswith(b"\n") and b"\r" not in committed and committed.isascii()


def test_free_limit_is_the_licensing_constant() -> None:
    assert DOC["free_limit"] == licensing.FREE_ITEM_LIMIT == li.FREE_LIMIT
    assert (DOC["schema"], DOC["max_id_length"], DOC["max_ids"]) == (li.SCHEMA, li.MAX_ID_LENGTH, li.MAX_IDS)


def test_enough_cases_and_unique_names() -> None:
    total = (len(DOC["parse"]) + len(DOC["parse_sized"]) + len(DOC["dump"]) + len(DOC["prune"]) + len(DOC["cases"])
             + len(DOC["unlock_sequence"]["steps"]) + len(DOC["arrivals"])
             + sum(len(s["steps"]) for s in DOC["sequences"]))
    assert total >= 60
    for section in ("parse", "parse_sized", "dump", "prune", "cases", "arrivals", "sequences"):
        names = [c["name"] for c in DOC[section]]
        assert len(names) == len(set(names)), section


def _named(section: str) -> list[Any]:
    return [pytest.param(c, id=c["name"]) for c in DOC[section]]


@pytest.mark.parametrize("case", _named("parse"))
def test_parse(case: dict[str, Any]) -> None:
    assert list(li.parse_list(case["raw"])) == case["ids"]


def test_parse_reads_the_128_char_id_literally() -> None:
    by_name = {c["name"]: c for c in DOC["parse"]}
    assert by_name["id of 129 chars voids the list"]["raw"]["ids"] == ["x" * 129]
    assert by_name["id of 128 chars"]["ids"] == ["x" * 128]


@pytest.mark.parametrize("case", _named("parse_sized"))
def test_parse_sized(case: dict[str, Any]) -> None:
    ids = [f"id-{i}" for i in range(case["count"])]
    if case["last_repeats_first"]:
        ids[-1] = ids[0]
    got = li.parse_list({"schema": 1, "ids": ids})
    assert len(got) == case["ids_count"]
    assert (got[0] if got else None) == case["first"]
    assert (got[-1] if got else None) == case["last"]


@pytest.mark.parametrize("case", _named("dump"))
def test_dump(case: dict[str, Any]) -> None:
    if case["error"]:
        with pytest.raises(ValueError):
            li.dump_list(case["ids"])
    else:
        assert li.dump_list(case["ids"]) == case["raw"]
        assert list(li.parse_list(case["raw"])) == case["raw"]["ids"]


@pytest.mark.parametrize("case", _named("prune"))
def test_prune(case: dict[str, Any]) -> None:
    assert list(li.prune(case["locked"], case["known"])) == case["expect"]


@pytest.mark.parametrize("case", _named("cases"))
def test_gate_case(case: dict[str, Any]) -> None:
    live, locked, pro, offset = case["live"], case["locked"], case["is_pro"], case["offset"]
    assert li.usable_count(live, locked, offset) == case["usable"]
    for n, ok in case["may_add"].items():
        assert li.may_add(int(n), live, locked, pro, offset) is ok, n
    for item, ok in case["may_use"].items():
        assert li.may_use(item, locked, pro) is ok, item
        assert li.may_use(item, frozenset(locked), pro) is ok, item
    for item, ok in case["may_unlock"].items():
        assert li.may_unlock_into_free_place(item, live, locked, pro, offset) is ok, item
        after = li.unlock_into_free_place(item, live, locked, pro, offset)
        if ok:
            assert after is not None and item not in after and set(after) == set(locked) - {item}
        else:
            assert after is None
    for item, ok in case["may_restore"].items():
        assert li.may_restore(item, live, locked, pro, offset) is ok, item


def test_unlock_sequence() -> None:
    seq = DOC["unlock_sequence"]
    locked: tuple[str, ...] = tuple(seq["locked"])
    for step in seq["steps"]:
        after = li.unlock_into_free_place(step["unlock"], seq["live"], locked, seq["is_pro"])
        assert (after is not None) is step["ok"], step
        locked = after if after is not None else locked
        assert list(locked) == step["locked_after"]
        assert li.usable_count(seq["live"], locked) == step["usable_after"]


@pytest.mark.parametrize("case", _named("arrivals"))
def test_arrivals(case: dict[str, Any]) -> None:
    assert li.place_arrivals(case["costs"], case["usable"], case["is_pro"]) == case["expect"]


def _run(step: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    """One lifecycle step as README.md describes it (independent of the generator's model)."""
    op, out = step["op"], {}
    usable = li.usable_count(state["live"], state["locked"], state["offset"])
    if op == "import":
        placements = li.place_arrivals([len(r["new"]) for r in step["rows"]], usable, state["is_pro"])
        for r, p in zip(step["rows"], placements, strict=True):
            if p == li.LOCKED:
                state["locked"] = list(li.add_arrivals(state["locked"], r["new"]))
        for r in step["rows"]:
            state["live"] += r["new"]
        out["placements"] = placements
    elif op == "add":
        out["ok"] = li.may_add(1, state["live"], state["locked"], state["is_pro"], state["offset"])
        if out["ok"]:
            state["live"].append(step["id"])
    elif op == "delete":
        state["live"].remove(step["id"])
        state["trash"].append(step["id"])
    elif op == "restore":
        out["ok"] = li.may_restore(step["id"], state["live"], state["locked"], state["is_pro"], state["offset"])
        if out["ok"]:
            state["trash"].remove(step["id"])
            state["live"].append(step["id"])
    elif op == "purge":
        state["trash"].remove(step["id"])
        state["locked"] = list(li.prune(state["locked"], state["live"] + state["trash"]))
    elif op == "unlock":
        after = li.unlock_into_free_place(step["id"], state["live"], state["locked"], state["is_pro"], state["offset"])
        out["ok"] = after is not None
        if after is not None:
            state["locked"] = list(after)
    elif op == "undo_import":
        gone = set(step["ids"])
        state["live"] = [i for i in state["live"] if i not in gone]
        state["trash"] = [i for i in state["trash"] if i not in gone]
        state["locked"] = list(li.remove_ids(state["locked"], gone))
    elif op == "pro_seen":
        state["is_pro"] = True
        state["locked"] = list(li.clear_on_pro(state["locked"], True))
    elif op == "pro_lost":
        state["is_pro"] = False
    else:
        raise AssertionError(op)
    out["locked_after"] = list(state["locked"])
    out["usable_after"] = li.usable_count(state["live"], state["locked"], state["offset"])
    if "may_use" in step:
        out["may_use"] = {i: li.may_use(i, state["locked"], state["is_pro"]) for i in step["may_use"]}
    return out


@pytest.mark.parametrize("seq", _named("sequences"))
def test_sequence(seq: dict[str, Any]) -> None:
    state = json.loads(json.dumps(seq["start"]))
    for step in seq["steps"]:
        before_usable = {i for i in state["live"] if li.may_use(i, state["locked"], state["is_pro"])}
        got = _run({k: v for k, v in step.items() if k != "expect"}, state)
        assert got == step["expect"], step
        # I1 on every step: an item that was usable and is still live is still usable.
        still_live = before_usable & set(state["live"])
        assert all(li.may_use(i, state["locked"], state["is_pro"]) for i in still_live), step
