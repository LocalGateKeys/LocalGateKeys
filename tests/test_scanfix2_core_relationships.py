"""A relationship change whose save fails leaves no edge or history change behind for the next save."""
from __future__ import annotations

import copy

import pytest

from localvault.vault import create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "relationship rollback synthetic master"


@pytest.fixture
def session(tmp_path):
    value = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    yield value
    value.lock()


def _state(session):
    payload = session._payload
    return copy.deepcopy(payload.get("relationships")), copy.deepcopy(payload.get("history"))


def _failing_save(session, monkeypatch):
    def fail():
        raise OSError("disk full")

    monkeypatch.setattr(session, "save", fail)


def test_failed_add_rolls_back_the_edge_and_the_history(session, monkeypatch):
    first = session.items.create_note("First")
    second = session.items.create_note("Second")
    before = _state(session)
    with monkeypatch.context() as patch:
        _failing_save(session, patch)
        with pytest.raises(OSError):
            session.relationships.add(first, second, "related_to")
    assert _state(session) == before
    assert session.relationships.list() == []


def test_failed_remove_keeps_the_edge_live(session, monkeypatch):
    first = session.items.create_note("First")
    second = session.items.create_note("Second")
    edge_id = session.relationships.add(first, second, "related_to")
    before = _state(session)
    with monkeypatch.context() as patch:
        _failing_save(session, patch)
        with pytest.raises(OSError):
            session.relationships.remove(edge_id)
    assert _state(session) == before
    session.items.create_note("Unrelated")  # the next save must not carry the failed removal
    assert [row["edge_id"] for row in session.relationships.list()] == [edge_id]
