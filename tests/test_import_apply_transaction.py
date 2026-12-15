"""A large import applies in linear time and stays all-or-nothing (owner decisions 2026-11-19, B.2).

Each login an import writes runs ``create_web_login``, whose own ``transaction()`` used to deep-copy the whole
payload for a rollback only the import's outer block needs: 20,000 rows took minutes.  Nested blocks on that
path now take no copy; a failure inside one still rolls the whole import back.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from localvault import item_service as item_service_module
from localvault.import_workflow import ImportWorkflowError, apply_import_plan, plan_records
from localvault.importers import ImportedRecord
from localvault.vault import VaultError, create_vault

MASTER = "synthetic import transaction master password"
TEST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}


def _records(count: int) -> list[ImportedRecord]:
    """Half logins, half notes, as in the measurement behind the fix."""
    return [ImportedRecord(kind="login", title=f"l{i}", username="u", password="p", urls=[f"https://h{i}.example.com"])
            if i % 2 == 0 else ImportedRecord(kind="note", title=f"n{i}", notes="body") for i in range(count)]


def test_import_copies_the_payload_a_constant_number_of_times(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=TEST_KDF)
    plan = plan_records(session, _records(200))
    plan.review()
    real = copy.deepcopy
    copies = 0

    def counting(value, *args, **kwargs):
        nonlocal copies
        if value is session._payload:
            copies += 1
        return real(value, *args, **kwargs)

    monkeypatch.setattr(copy, "deepcopy", counting)
    assert apply_import_plan(session, plan) == 200
    assert copies <= 3  # the outer block's copy (and the commit's), not one per login (about 100 before)


def test_a_failure_mid_import_leaves_the_vault_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "vault.json"
    session = create_vault(path, MASTER, kdf_overrides=TEST_KDF)
    session.create_web_login(urls=[{"url": "https://kept.example.com", "match": "exact_origin"}], username="me",
                              password="before")
    before_payload = json.dumps(session._payload, sort_keys=True)
    before_file = path.read_bytes()
    plan = plan_records(session, _records(200))
    plan.review()
    real = item_service_module.ItemService.set_web_urls
    calls = 0

    def failing(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 50:  # inside create_web_login, after its entry and details went into the payload
            raise VaultError("synthetic failure")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(item_service_module.ItemService, "set_web_urls", failing)
    with pytest.raises(ImportWorkflowError, match="synthetic failure"):
        apply_import_plan(session, plan)
    assert calls == 50
    assert json.dumps(session._payload, sort_keys=True) == before_payload
    assert path.read_bytes() == before_file
    assert session._batch_depth == 0 and session._batch_failed is False
    monkeypatch.setattr(item_service_module.ItemService, "set_web_urls", real)
    session.create_web_login(urls=[{"url": "https://after.example.com", "match": "exact_origin"}], username="me",
                             password="after")  # the session still commits normally afterwards
    assert path.read_bytes() != before_file


def test_a_swallowed_nested_failure_is_never_saved(tmp_path: Path) -> None:
    """A nested block without its own copy that fails half way, caught inside the outer block: the outer block
    rolls everything back and refuses to save."""
    path = tmp_path / "vault.json"
    session = create_vault(path, MASTER, kdf_overrides=TEST_KDF)
    before_payload = json.dumps(session._payload, sort_keys=True)
    before_file = path.read_bytes()
    with pytest.raises(VaultError, match="nothing was saved"):
        with session.transaction():
            session._payload["entries"].append({"half": "written by the outer block"})
            try:
                with session.transaction(snapshot=False):
                    session._payload["entries"].append({"half": "written"})
                    raise ValueError("nested failure")
            except ValueError:
                pass
    assert json.dumps(session._payload, sort_keys=True) == before_payload
    assert path.read_bytes() == before_file
    assert session._batch_failed is False


def test_a_nested_block_with_its_own_copy_still_rolls_back_alone(tmp_path: Path) -> None:
    """The default nested block keeps the old behaviour: it restores its own copy, the outer block commits."""
    path = tmp_path / "vault.json"
    session = create_vault(path, MASTER, kdf_overrides=TEST_KDF)
    with session.transaction():
        session.create_web_login(urls=[{"url": "https://outer.example.com", "match": "exact_origin"}], username="u",
                                 password="p")
        with pytest.raises(ValueError):
            with session.transaction():
                session._payload["entries"].append({"half": "written"})
                raise ValueError("nested failure")
    assert [entry.get("username") for entry in session._payload["entries"]] == ["u"]
