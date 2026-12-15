"""Recently generated passwords: the pure rules (G1, G2) against the shared vectors in
tests/vectors/generated_history, plus the cases the vectors do not pin. ``localvault.generated_history`` is the
reference implementation the Kotlin and Swift tests compare with."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from localvault import generated_history as gh

VECTORS = Path(__file__).resolve().parent / "vectors/generated_history"


def _doc(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


PRUNE = _doc("prune.json")["cases"]
ADD = _doc("add.json")


@pytest.mark.parametrize("case", PRUNE, ids=[c["name"] for c in PRUNE])
def test_prune_vectors(case):
    kept = gh.prune(case["entries"], case["now"], gh.saved_set(case["saved_passwords"]))
    assert [e["id"] for e in kept] == case["expected_ids"]


@pytest.mark.parametrize("case", ADD["cases"], ids=[c["name"] for c in ADD["cases"]])
def test_add_vectors(case):
    spec = case["add"]
    result = gh.add(case["entries"], spec["value"], case["now"], gh.saved_set(case["saved_passwords"]),
                    origin=spec["origin_input"], label=spec["label_input"], entry_id=spec["id"])
    assert result == case["expected"]


@pytest.mark.parametrize("row", ADD["origins"], ids=[r["input"] or "empty" for r in ADD["origins"]])
def test_origin_vectors(row):
    assert gh.canonical_origin(row["input"]) == row["expected"]


def test_vectors_have_lf_only():
    for path in VECTORS.glob("*"):
        assert b"\r\n" not in path.read_bytes(), path.name


def test_whole_value_of_wrong_type_reads_empty():
    for stored in (None, "x", 5, {"schema": 2, "entries": []}, {"schema": 1, "entries": "no"}):
        assert gh.entries_of(stored) == []
    good = {"id": "0123456789abcdef", "value": "pw", "created_at": 5}
    assert gh.entries_of({"schema": 1, "entries": [good, 7]}) == [good]


def test_new_ids_are_random_hex_and_not_from_the_value():
    ids = {gh.new_id() for _ in range(50)}
    assert len(ids) == 50 and all(len(i) == 16 and int(i, 16) >= 0 and i == i.lower() for i in ids)


def test_value_bounds_count_utf16_units():
    assert gh.valid_value("a" * 4096) and not gh.valid_value("a" * 4097)
    assert gh.valid_value("\U0001F600" * 2048) and not gh.valid_value("\U0001F600" * 2049)
    assert not gh.valid_value("") and not gh.valid_value("a\x00") and not gh.valid_value(None)


def test_public_row_never_has_the_value():
    entry = gh.make_entry("Secret-1", 100, origin="https://a.example/x", entry_id="0123456789abcdef")
    assert entry is not None and gh.public_row(entry) == {"id": "0123456789abcdef", "created_at": 100,
                                                          "origin": "https://a.example"}


def test_delete_is_idempotent():
    rows = [{"id": "0123456789abcdef", "value": "pw", "created_at": 5}]
    assert gh.delete(rows, "0123456789abcdef") == []
    assert gh.delete([], "0123456789abcdef") == []
