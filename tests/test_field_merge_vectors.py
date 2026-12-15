"""The field-merge vectors (tests/vectors/sync/field_merge.json, contract 2026-12-01 F8) are what the engine does.

Runs every case through ``engine.merge`` the way the Kotlin and Swift tests do, checks that the generator
reproduces the file byte for byte, and checks the contract's symmetry claim: merging on B with local and remote
swapped gives the same content and the same copies.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from localvault.sync.engine import ItemState, merge
from localvault.updates import canonical_json

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests/vectors/sync/field_merge.json"
B = "b2222222-0000-4000-8000-00000000000b"


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("make_field_merge_vectors",
                                                  ROOT / "scripts/make_field_merge_vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DOC = json.loads(VECTORS.read_text(encoding="utf-8"))
CASES = DOC["cases"]


def _state(raw: dict[str, Any]) -> ItemState:
    return ItemState(raw["id"], raw["vv"], raw["deleted"], raw["deleted_at"], raw["item"])


def _as_json(s: ItemState) -> dict[str, Any]:
    return {"id": s.item_id, "vv": s.vv, "deleted": s.deleted, "deleted_at": s.deleted_at,
            "item": None if s.item is None else json.loads(canonical_json(s.item))}


def _run(case: dict[str, Any], device_id: str, *, swap: bool = False) -> Any:
    local, remote = _state(case["local"]), _state(case["remote"])
    if swap:
        local, remote = remote, local
    bases = None if case["base"] is None else {local.item_id: [(b["vv"], b["item"]) for b in case["base"]]}
    accept = bool(case.get("accept", True))
    return merge({local.item_id: local}, [remote], bases=bases, device_id=device_id, accept=lambda _w: accept)


def test_generator_reproduces_the_file() -> None:
    assert _generator().render() == VECTORS.read_bytes(), "field_merge.json is stale: rerun the script"
    assert b"\r\n" not in VECTORS.read_bytes()


def test_file_shape() -> None:
    assert set(DOC) == {"description", "device_id", "cases"}
    names = [c["name"] for c in CASES]
    assert len(names) == len(set(names)) == 29
    for case in CASES:
        assert set(case) - {"accept"} == {"name", "note", "base", "local", "remote", "expected"}
        assert set(case["expected"]) == {"upserts", "deletes", "copies", "conflicts", "merged"}


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_case(case: dict[str, Any]) -> None:
    out = _run(case, DOC["device_id"])
    exp = case["expected"]
    for key in ("upserts", "deletes", "copies"):
        assert [_as_json(s) for s in getattr(out, key)] == exp[key], key
    assert len(out.conflicts) == exp["conflicts"]
    assert len(out.merged) == exp["merged"]
    assert not (out.conflicts and out.merged)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_symmetric_on_the_other_device(case: dict[str, Any]) -> None:
    """B merging the same pair (local and remote swapped) keeps the same content and makes the same copies."""
    if case["local"]["vv"] == case["remote"]["vv"] or case["local"]["deleted"] or case["remote"]["deleted"]:
        pytest.skip("equal vectors and tombstones are not symmetric by design (nothing to write on one side)")
    mine = _run(case, DOC["device_id"])
    theirs = _run(case, B, swap=True)
    final_a = mine.upserts[0].item if mine.upserts else case["local"]["item"]
    final_b = theirs.upserts[0].item if theirs.upserts else case["remote"]["item"]
    assert canonical_json(final_a) == canonical_json(final_b)
    copies_a = {s.item_id: canonical_json(s.item) for s in mine.copies}
    copies_b = {s.item_id: canonical_json(s.item) for s in theirs.copies}
    # a copy of the side a device holds locally is skipped only when it already holds it; here neither does
    assert copies_a == copies_b
    assert len(mine.merged) == len(theirs.merged) and len(mine.conflicts) == len(theirs.conflicts)


def test_bases_none_is_todays_rule_for_every_case() -> None:
    """With the switch off every case gives exactly today's merge (no merged pairs, no field merge)."""
    for case in CASES:
        local, remote = _state(case["local"]), _state(case["remote"])
        off = merge({local.item_id: local}, [remote])
        also_off = merge({local.item_id: local}, [remote], bases={local.item_id: []}, device_id=None)
        assert off == also_off
        assert off.merged == ()
