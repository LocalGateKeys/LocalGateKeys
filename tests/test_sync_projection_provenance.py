"""Private in-memory branch evidence must never authorize guessing or data loss."""

from dataclasses import replace

import pytest

from localvault.sync.engine import ItemState, merge, merge_with_origins
from localvault.sync.group import View
from localvault.sync.runner import _combine


def _branches():
    independent = ItemState("item", {"A": 1, "D": 1}, False, None,
                            {"id": "item", "updated_at": 1, "value": True})
    other = ItemState("item", {"A": 1, "B": 1}, False, None,
                      {"id": "item", "updated_at": 2, "value": "other"})
    tomb = ItemState("item", {"A": 1, "B": 2}, True, 3, None)
    clash = merge({"item": independent}, [other])
    return independent, tomb, clash.upserts[0], clash.copies[0]


@pytest.mark.parametrize("origins", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_exact_promotion_is_symmetric(origins, reverse):
    independent, tomb, projection, copy = _branches()
    local, remote = ({"item": tomb}, [projection, copy]) if reverse else (
        {"item": projection, copy.item_id: copy}, [tomb])
    outcome = merge_with_origins(local, remote).outcome if origins else merge(local, remote)
    assert len(outcome.upserts) == 1
    assert outcome.upserts[0].item == independent.item
    assert outcome.upserts[0].vv == {"A": 1, "B": 2, "D": 1}
    assert len(outcome.retired_copies) == int(not reverse)
    assert not outcome.copies and not outcome.deletes


@pytest.mark.parametrize("change", ["unmarked", "bool-as-int", "vector"])
def test_copy_must_be_marked_and_exact_even_when_remote_copy_matches_id(change):
    _independent, tomb, projection, copy = _branches()
    if change == "unmarked":
        incoming = ItemState(copy.item_id, copy.vv, False, None, copy.item)
    elif change == "bool-as-int":
        incoming = replace(copy, item={**copy.item, "value": 1})
    else:
        incoming = replace(copy, vv={**copy.vv, "Z": 1})
    outcome = merge({"item": projection, copy.item_id: copy}, [tomb, incoming])
    assert not outcome.retired_copies
    original = next(state for state in outcome.upserts if state.item_id == "item")
    assert original.item["value"] == "other"


def test_changed_projection_and_decoded_projection_cannot_promote():
    _independent, tomb, projection, copy = _branches()
    decoded = ItemState(projection.item_id, projection.vv, False, None, projection.item)
    changed = replace(projection, item={**projection.item, "value": "changed"})
    for candidate in (decoded, changed):
        outcome = merge({"item": candidate, copy.item_id: copy}, [tomb])
        assert not outcome.retired_copies
        assert outcome.upserts[0].item == candidate.item


@pytest.mark.parametrize("peer_copy", ["absent", "before", "with-delete", "marked-with-delete"])
def test_runner_retires_only_its_own_pending_copy_without_namespace(peer_copy):
    independent, tomb, projection, copy = _branches()
    other = ItemState("item", {"A": 1, "B": 1}, False, None, projection.item)
    supplied = ItemState(copy.item_id, copy.vv, False, None, copy.item)
    batches = [(other,)]
    if peer_copy == "before":
        batches.append((supplied,))
    if peer_copy == "marked-with-delete":
        batches.append((tomb, copy))
    else:
        batches.append((tomb, supplied) if peer_copy == "with-delete" else (tomb,))
    views = [View({"device_id": f"peer-{n}"}, states) for n, states in enumerate(batches)]
    issues = []
    outcome, _origin, _used = _combine({"item": independent}, views, issues)
    assert not issues
    states = {s.item_id: s for s in (*outcome.upserts, *outcome.copies)}
    if peer_copy == "absent":
        assert states["item"].item == independent.item
        assert copy.item_id not in states
    else:
        assert copy.item_id in states
        assert states[copy.item_id].item == supplied.item
