"""Import conflicts (spec 2026-11-21): same site and username, different passwords -> "which password is current?"."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from test_app_import_export import _chrome_csv, env  # noqa: F401 - the fixture

from localvault.api.result import ApiError
from localvault.import_report import UndoStore, prepare_undo, row_facts, undo_import
from localvault.import_workflow import (
    ImportWorkflowError,
    SourceInspection,
    apply_import_plan,
    plan_records,
    with_source_tag,
)
from localvault.importers import ImportedRecord
from localvault.vault import PASSWORD_HISTORY_WRITE_LIMIT, VaultError, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
SITE = "https://example.com"
BITWARDEN = SourceInspection(None, "bitwarden-json", "", 0)
DAY = 86400


@pytest.fixture
def session(tmp_path: Path):
    return create_vault(tmp_path / "vault.json", "conflict test master", kdf_overrides=KDF)


def _login(password: str, *, modified: int | None = None, username: str = "alex", row: int | None = None,
           tags: list[str] | None = None) -> ImportedRecord:
    return ImportedRecord(kind="login", title="Example", username=username, password=password, urls=[SITE],
                          modified=modified, source_row=row, tags=list(tags or []))


def _plan(session, records, source=BITWARDEN):
    return plan_records(session, records, source=source)


def _apply(session, plan) -> int:
    plan.review()
    return apply_import_plan(session, plan)


def _entry(session):
    entries = session.find_web(SITE)
    assert len(entries) == 1
    return entries[0]


def _history(session) -> list[str]:
    return [row["password"] for row in _entry(session).get("password_history") or []]


def _picked_password(plan, group) -> str:
    return group.options[group.picked].password


def test_in_file_conflict_is_one_group_with_newest_default(session):
    now = int(time.time())
    plan = _plan(session, [_login("old-pass", modified=now - 10 * DAY), _login("new-pass", modified=now - DAY)])
    assert len(plan.groups) == 1
    group = plan.groups[0]
    assert group.rows == [1, 2] and not group.target_id and len(group.options) == 2
    assert _picked_password(plan, group) == "new-pass" and group.decision == "pick"
    assert [row.decision for row in plan.rows] == ["pick", "pick"]
    assert sorted(row.pick_role for row in plan.rows) == ["carrier", "consumed"]
    view = plan.conflict_views()[0]
    assert view["options"][0]["date"] == now - DAY  # newest first


def test_undated_rows_default_to_the_first_row(session):
    plan = _plan(session, [_login("first-pass"), _login("second-pass")])
    assert _picked_password(plan, plan.groups[0]) == "first-pass"


def test_vault_wins_a_tie_and_over_undated_rows(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    created = int(_entry(session)["created_at"])
    undated = _plan(session, [_login("import-pass")])
    group = undated.groups[0]
    assert group.target_id and group.options[group.picked].vault
    tied = _plan(session, [_login("import-pass", modified=created)])
    assert tied.groups[0].options[tied.groups[0].picked].vault


def test_newer_import_beats_the_vault(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    plan = _plan(session, [_login("import-pass", modified=int(time.time()) + DAY)])
    assert _picked_password(plan, plan.groups[0]) == "import-pass"


def test_pick_updates_the_vault_login_and_keeps_the_others_in_history(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    now = int(time.time())
    records = [_login(f"import-{i}", modified=now + (i + 1) * DAY) for i in range(6)]
    plan = _plan(session, records)
    group = plan.groups[0]
    newest = next(i for i, option in enumerate(group.options) if option.password == "import-5")
    assert group.picked == newest
    assert plan.new_item_count() == 0
    _apply(session, plan)
    entry = _entry(session)
    assert entry["password"] == "import-5"
    history = _history(session)
    assert len(history) == PASSWORD_HISTORY_WRITE_LIMIT
    # Newest-dated first; the oldest pushes fall off the write limit.
    assert history == ["import-4", "import-3", "import-2", "import-1", "import-0"]
    assert "from-bitwarden" in entry["tags"]
    assert plan.conflict_stats["logins"] == 1 and plan.conflict_stats["history"] >= 5


def test_pick_of_the_vault_password_keeps_it_and_saves_the_import(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    plan = _plan(session, [_login("import-pass")])
    _apply(session, plan)
    assert _entry(session)["password"] == "vault-pass"
    assert _history(session) == ["import-pass"]


def test_pick_without_vault_creates_one_login_and_consumes_the_rest(session):
    now = int(time.time())
    plan = _plan(session, [_login("a-pass", modified=now - 3 * DAY), _login("b-pass", modified=now - DAY),
                           _login("a-pass", modified=now - 2 * DAY)])
    group = plan.groups[0]
    assert len(group.options) == 2 and _picked_password(plan, group) == "b-pass"
    assert plan.new_item_count() == 1
    written = _apply(session, plan)
    assert written == 1
    assert _entry(session)["password"] == "b-pass"
    assert _history(session) == ["a-pass"]
    assert session.items.list_items() == []  # no "(imported copy)" notes


def test_keep_both_keeps_todays_copies(session):
    plan = _plan(session, [_login("a-pass"), _login("b-pass")])
    plan.set_group_decision(plan.groups[0].id, "keep_both")
    assert [row.decision for row in plan.rows] == ["add", "keep_both"]
    _apply(session, plan)
    assert _entry(session)["password"] == "a-pass"
    titles = [item["title"] for item in session.items.list_items()]
    assert titles == ["Example (imported copy)"]


def test_keep_both_with_vault_leaves_it_untouched(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    plan = _plan(session, [_login("import-pass"), _login("vault-pass")])
    plan.set_group_decision(plan.groups[0].id, "keep_both")
    assert [row.decision for row in plan.rows] == ["keep_both", "skip"]
    _apply(session, plan)
    assert _entry(session)["password"] == "vault-pass" and not _history(session)
    assert [item["title"] for item in session.items.list_items()] == ["Example (imported copy)"]


def test_skip_leaves_the_vault_untouched(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    before = _entry(session)
    plan = _plan(session, [_login("import-pass", modified=int(time.time()) + DAY)])
    plan.set_group_decision(plan.groups[0].id, "skip")
    assert plan.summary()["skip"] == 1
    plan.review()
    assert apply_import_plan(session, plan) == 0
    assert _entry(session) == before


def test_skip_needs_a_vault_login(session):
    plan = _plan(session, [_login("a-pass"), _login("b-pass")])
    with pytest.raises(ImportWorkflowError):
        plan.set_group_decision(plan.groups[0].id, "skip")
    with pytest.raises(ImportWorkflowError):
        plan.set_group_decision(plan.groups[0].id, "pick", 7)


def test_identical_duplicates_keep_todays_behaviour(session):
    plan = _plan(session, [_login("same-pass"), _login("same-pass")])
    assert plan.groups == [] and [row.decision for row in plan.rows] == ["add", "skip"]
    session.upsert_web(origin=SITE, username="alex", password="same-pass")
    again = _plan(session, [_login("same-pass")])
    assert again.groups == [] and again.rows[0].status == "duplicate" and again.rows[0].decision == "skip"


def test_source_tag_is_added_and_capped_safely(session):
    full = [f"tag-{i}" for i in range(20)]
    assert with_source_tag(full, "bitwarden") == full
    assert with_source_tag(["from-bitwarden"], "bitwarden") == ["from-bitwarden"]
    records = [_login("one-pass", username="one"), _login("two-pass", username="two", tags=full)]
    _apply(session, _plan(session, records))
    tags = {entry["username"]: entry["tags"] for entry in session.find_web(SITE)}
    assert "from-bitwarden" in tags["one"] and tags["two"] == full
    # Records planned without a file source (QR accounts, tests) get no provenance tag.
    plain = plan_records(session, [_login("three-pass", username="three")])
    _apply(session, plain)
    assert not any(t.startswith("from-") for e in session.find_web(SITE) if e["username"] == "three"
                   for t in e["tags"])


ONEPASSWORD = SourceInspection(None, "1pux", "", 0)


def test_second_import_newer_beats_the_first_import(session):
    """Rule 10: a login imported from A keeps A's date, so a newer password from B is the default pick."""
    now = int(time.time())
    _apply(session, _plan(session, [_login("a-pass", modified=now - 30 * DAY)]))
    entry = _entry(session)
    assert entry["created_at"] == now - 30 * DAY and "from-bitwarden" in entry["tags"]
    plan = _plan(session, [_login("b-pass", modified=now - 5 * DAY)], source=ONEPASSWORD)
    group = plan.groups[0]
    assert group.target_id and _picked_password(plan, group) == "b-pass"
    _apply(session, plan)
    entry = _entry(session)
    assert entry["password"] == "b-pass" and _history(session) == ["a-pass"]
    assert entry["created_at"] == now - 5 * DAY


def test_second_import_older_keeps_the_first_import(session):
    now = int(time.time())
    _apply(session, _plan(session, [_login("a-pass", modified=now - 5 * DAY)]))
    assert _entry(session)["created_at"] == now - 5 * DAY
    plan = _plan(session, [_login("b-pass", modified=now - 30 * DAY)], source=ONEPASSWORD)
    group = plan.groups[0]
    assert group.options[group.picked].vault and _picked_password(plan, group) == "a-pass"
    _apply(session, plan)
    entry = _entry(session)
    assert entry["password"] == "a-pass" and _history(session) == ["b-pass"]
    assert entry["created_at"] == now - 5 * DAY  # keeping the vault's password leaves created_at alone


def test_picked_new_login_gets_the_option_date(session):
    now = int(time.time())
    _apply(session, _plan(session, [_login("a-pass", modified=now - 9 * DAY), _login("b-pass", modified=now - DAY)]))
    entry = _entry(session)
    assert entry["password"] == "b-pass" and entry["created_at"] == now - DAY


def test_set_entry_created_at_validates_and_clamps(session):
    entry_id = session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    with pytest.raises(VaultError):
        session.set_entry_created_at(entry_id, -1)
    with pytest.raises(VaultError):
        session.set_entry_created_at(entry_id, "5")
    session.set_entry_created_at(entry_id, int(time.time()) + 10 * DAY)
    assert _entry(session)["created_at"] <= int(time.time())


def test_undo_restores_a_pick_update(session):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    before = _entry(session)
    plan = _plan(session, [_login("import-pass", modified=int(time.time()) + DAY), _login("other-pass")])
    facts = row_facts(plan)
    census_before, entries, items = prepare_undo(session, facts)
    _apply(session, plan)
    assert _entry(session)["password"] == "import-pass"
    assert set(_history(session)) == {"vault-pass", "other-pass"}
    record = UndoStore().add("p", {}, entries, items, written=plan.written)
    result = undo_import(session, record)
    assert result["restored"] == 1 and result["missed"] == []
    after = _entry(session)
    assert after["password"] == "vault-pass"
    assert after.get("password_history") in (None, [])
    assert (after.get("tags") or []) == (before.get("tags") or [])
    assert after["created_at"] == before["created_at"]


def test_nothing_is_written_before_apply(session, tmp_path):
    session.upsert_web(origin=SITE, username="alex", password="vault-pass")
    vault_file = tmp_path / "vault.json"
    data = vault_file.read_bytes()
    entries = json.dumps(session.all_entries(), sort_keys=True)
    plan = _plan(session, [_login("import-pass"), _login("other-pass")])
    group = plan.groups[0]
    plan.set_group_decision(group.id, "pick", 1)
    plan.set_group_decision(group.id, "keep_both")
    plan.use_newest()
    plan.reveal(group.id, 0)
    assert vault_file.read_bytes() == data
    assert json.dumps(session.all_entries(), sort_keys=True) == entries
    plan.cancel()
    assert all(option.password == "" for option in group.options)


def test_review_views_are_masked(session):
    plan = _plan(session, [_login("secret-alpha-1234"), _login("secret-beta-5678")])
    view = json.dumps(plan.conflict_views(), ensure_ascii=False)
    assert "secret-alpha" not in view and "secret-beta" not in view
    assert "•" * 8 + "1234" in view
    assert "secret" not in repr(plan.groups[0]) and "secret" not in repr(plan)
    assert plan.reveal(plan.groups[0].id, 0) == "secret-alpha-1234"
    assert [row["group"] for row in plan.preview] == ["g1", "g1"]


def test_bulk_actions_leave_groups_and_use_newest_resets_them(session):
    now = int(time.time())
    plan = _plan(session, [_login("old-pass", modified=now - DAY), _login("new-pass", modified=now),
                           _login("solo-pass", username="solo")])
    group = plan.groups[0]
    plan.set_all("skip")
    assert [row.decision for row in plan.rows] == ["pick", "pick", "skip"]
    plan.set_group_decision(group.id, "pick", 1 - group.default)
    assert group.decided and group.picked != group.default
    plan.use_newest()
    assert group.decision == "pick" and group.picked == group.default


def test_deciding_a_grouped_row_alone_falls_back_to_rows(session):
    plan = _plan(session, [_login("a-pass"), _login("b-pass")])
    plan.set_decision(plan.rows[1], "skip")
    assert plan.groups[0].decision == "rows"
    assert [row.decision for row in plan.rows] == ["add", "skip"]


def test_add_password_history_skips_known_and_respects_the_limit(session):
    entry_id = session.upsert_web(origin=SITE, username="alex", password="current")
    assert session.add_password_history(entry_id, ["current"]) == 0
    assert session.add_password_history(entry_id, ["p1", "p2"]) == 2
    assert _history(session) == ["p2", "p1"]
    assert session.add_password_history(entry_id, ["p1", "p3", "p4", "p5", "p6"]) == 4
    assert _history(session) == ["p6", "p5", "p4", "p3", "p2"]
    assert _entry(session)["password"] == "current"


def test_service_lists_and_decides_groups(env):  # noqa: F811 - the fixture
    env.controller.session.upsert_web(origin="https://site0.test", username="user0", password="old-password-0")
    env.dialogs.open_path = _chrome_csv(env.tmp, rows=2)
    handle = env.imports.open()["handle"]
    review = env.imports.plan(handle, None, None)
    assert [row["name"] for row in review["rows"]] == ["Site1"]  # the conflict is not a table row
    groups = env.imports.conflicts(handle)["groups"]
    assert len(groups) == 1 and groups[0]["vault"] and groups[0]["places"] == 2
    sources = [option["sources"] for option in groups[0]["options"]]
    assert ["Your vault"] in sources and ["Chrome"] in sources
    assert "pw-secret" not in json.dumps(review) and "old-password" not in json.dumps(review)
    option = next(o["index"] for o in groups[0]["options"] if not o["vault"])
    assert env.imports.reveal(handle, groups[0]["id"], option)["password"] == "pw-secret-0-12345"
    decided = env.imports.decide_group(handle, groups[0]["id"], "keep_both", None)["conflicts"][0]
    assert decided["decision"] == "keep_both" and decided["decided"]
    assert env.imports.use_newest(handle)["conflicts"][0]["decision"] == "pick"
    with pytest.raises(ApiError):
        env.imports.decide_group(handle, "g9", "pick", 0)
