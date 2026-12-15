"""Items waiting for Pro on Windows (spec 2026-12-01, L0-L9): the gate at every surface, arrivals, the list's life.

A waiting item is listed with metadata only. Nothing of it is shown, copied, filled, typed, shared or handed to an
agent; it can be favourited, moved between personal collections, exported and deleted. Only imports, transfers and
phone restores beyond the free places create waiting items; an item the user already had never waits.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from localvault import locked_items, waiting_items
from localvault.api.bridge import Api
from localvault.app.controller import WebController
from localvault.profiles import ProfileManager
from localvault.settings import AppSettings
from localvault.vault import create_vault, unlock_vault
from localvault.vault_errors import ItemLocked
from localvault.web.ui_port import WebUiPort

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "waiting items master password"
LIMIT = locked_items.FREE_LIMIT
SECRET = "pw-waiting-SECRET-98765"
NOTE_SECRET = "note-waiting-SECRET-24680"
TOTP = {"secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1", "digits": 6, "period": 30}
SECRETS = (SECRET, NOTE_SECRET, TOTP["secret"], "waiting login notes")


class Bus:
    def __init__(self):
        self.events = []

    def emit(self, name, detail):
        self.events.append((name, detail))


class Ops:
    def minimize(self):
        pass

    def toggle_maximize(self):
        pass

    def close(self):
        pass


class Sched:
    def call_later(self, delay, fn):
        return fn

    def cancel(self, handle):
        pass


class FakeClipboard:
    def __init__(self):
        self.value, self.timeout_seconds = None, 30

    def copy(self, text):
        self.value = text

    def clear(self):
        self.value = None

    def remaining(self):
        return None


def _wait(session, ids):
    """Make ``ids`` wait, as an import into a full free vault does (the list is written in one save)."""
    with session.transaction():
        waiting_items.add_arrivals(session, ids)


def _code(result):
    error = result.get("error") if isinstance(result, dict) else None
    return error.get("code") if isinstance(error, dict) else error


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    bus = Bus()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=bus,
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    api = Api(controller, WebUiPort(bus, timeout=1), Ops())
    controller.create(MASTER, MASTER)
    controller.clipboard = FakeClipboard()
    session = controller.session
    session.item_limit = LIMIT
    usable = session.create_web_login(urls=[{"url": "https://usable.test", "match": "exact_origin"}],
                                      username="ann", password="pw-usable-123456", label="Usable")
    login = session.create_web_login(urls=[{"url": "https://waiting.test", "match": "exact_origin"}],
                                     username="wendy", password=SECRET, label="Waiting login", totp=TOTP,
                                     notes="waiting login notes")
    note = session.items.create_note("Waiting note", NOTE_SECRET)
    _wait(session, [login, note])
    return SimpleNamespace(api=api, controller=controller, session=session, bus=bus, usable=usable,
                           login=login, note=note, tmp=tmp_path,
                           lref={"source": "credential", "id": login, "kind": "web"},
                           nref={"source": "typed", "id": note, "kind": "note"})


# --------------------------------------------------------------------------------------------- the gate, per call
REFUSED = [
    ("item_reveal", lambda e: (e.lref,)),
    ("item_copy", lambda e: (e.lref, "password")),
    ("item_copy", lambda e: (e.lref, "username")),
    ("item_copy", lambda e: (e.lref, "totp")),
    ("item_totp", lambda e: (e.lref,)),
    ("item_open_website", lambda e: (e.lref,)),
    ("login_open", lambda e: (e.lref,)),
    ("typed_detail", lambda e: (e.nref,)),
    ("typed_open", lambda e: (e.nref,)),
    ("typed_reveal", lambda e: (e.nref, "body")),
    ("typed_copy", lambda e: (e.nref, "body")),
    ("typed_wifi_qr", lambda e: (e.nref,)),
    ("palette_copy", lambda e: (e.lref, "password")),
    ("history_list", lambda e: (e.lref,)),
    ("history_copy", lambda e: (e.lref, 0, 0)),
    ("fields_get", lambda e: (e.lref, True)),
    ("item_history_list", lambda e: (e.lref,)),
    ("item_history_diff", lambda e: (e.lref, "snapshot", True)),
    ("recovery_count", lambda e: (e.lref,)),
    ("recovery_get", lambda e: (e.lref,)),
    ("recovery_use_next", lambda e: (e.lref,)),
    ("policy_get", lambda e: (e.lref,)),
    ("access_get", lambda e: (e.lref,)),
    ("share_start", lambda e: (e.lref,)),
    ("share_start", lambda e: (e.nref,)),
    ("change_password_open", lambda e: (e.login,)),
    ("developer_copy_reference", lambda e: (e.login,)),
]
NO_SECRET = REFUSED + [
    ("item_detail", lambda e: (e.lref,)),
    ("item_detail", lambda e: (e.nref,)),
    ("palette_fill", lambda e: (e.lref,)),
    ("autotype_run", lambda e: (e.lref,)),
    ("hygiene_merge_preview", lambda e: (e.lref, {"source": "credential", "id": e.usable, "kind": "web"})),
]


@pytest.mark.parametrize(("method", "args"), NO_SECRET, ids=[f"{m}-{i}" for i, (m, _a) in enumerate(NO_SECRET)])
def test_no_bridge_call_taking_an_item_releases_a_waiting_items_secret(env, method, args):
    result = getattr(env.api, method)(*args(env))
    text = json.dumps(result, default=str)
    for secret in SECRETS:
        assert secret not in text
    assert env.controller.clipboard.value is None
    if (method, args) in REFUSED:
        assert result.get("ok") is False


@pytest.mark.parametrize(("method", "args"), [r for r in REFUSED if r[0] in {
    "item_reveal", "item_totp", "login_open", "typed_open", "typed_reveal", "typed_copy", "palette_copy",
    "share_start", "change_password_open", "developer_copy_reference", "access_get", "policy_get"}])
def test_refusals_say_the_item_waits_for_pro(env, method, args):
    result = getattr(env.api, method)(*args(env))
    assert _code(result) == "item_locked"
    assert "waits for LocalGateKeys Pro" in json.dumps(result)


def test_the_detail_shows_metadata_and_only_the_allowed_actions(env):
    detail = env.api.item_detail(env.lref)
    assert detail["ok"] is True and detail["locked"] is True
    assert detail["username"] == "wendy" and detail["has_password"] is False and detail["has_totp"] is False
    assert set(detail["actions"]) <= {"use_free_place", "get_pro", "export", "trash"}
    assert "trash" in detail["actions"] and "export" in detail["actions"]
    assert "waits for Pro" in detail["waiting"]["banner"]


def test_the_list_marks_waiting_rows_and_codes_search_and_palette_leave_them_out(env):
    listed = env.api.items_list()
    rows = {row["ref"]["id"]: row for row in listed["items"]}
    assert rows[env.login].get("locked") is True and rows[env.note].get("locked") is True
    assert not rows[env.usable].get("locked")
    assert listed["waiting"] == 2 and listed["waiting_line"] == "2 items are waiting. Get Pro to use them."
    codes = env.api.codes_list()
    assert env.login not in json.dumps(codes)
    assert env.login not in json.dumps(env.api.quick_search("Waiting"))
    palette = env.api.palette_query("Waiting", "everything")
    assert env.login not in json.dumps(palette) and env.note not in json.dumps(palette)


def test_security_check_skips_waiting_items_and_shows_one_line(env):
    health = env.api.health_report()
    assert health["ok"] is True and health["waiting"] == 1
    assert health["waiting_line"] == "1 item waiting for Pro is not checked."
    assert SECRET not in json.dumps(health)
    center = env.api.security_center()
    assert center["waiting_line"] == "1 item waiting for Pro is not checked."


def test_metadata_actions_stay_allowed(env, monkeypatch):
    monkeypatch.setattr("localvault.app.secrets.confirm_action", lambda *a, **k: True)  # the user confirms
    assert env.api.item_favorite(env.lref, True)["ok"] is True
    assert env.api.item_trash(env.lref)["ok"] is True
    assert env.api.item_trash(env.nref)["ok"] is True
    assert env.login not in {e["id"] for e in env.session.all_entries(allow_locked=True)}
    assert {env.login, env.note} <= set(waiting_items.trash_ids(env.session))
    # Recently deleted keeps them listed (L2): restoring brings them back waiting, taking no free place.
    assert {env.login, env.note} <= set(waiting_items.stored_ids(env.session))


# --------------------------------------------------------------------------------------------- primitives
def test_primitives_refuse_unless_the_caller_opts_in(env):
    session = env.session
    for read in (lambda: session.get_entry(env.login), lambda: session.credential_detail(env.login),
                 lambda: session.credential_secret(env.login), lambda: session.password_history(env.login),
                 lambda: session.entry_history_rows(env.login),
                 lambda: session.item_service.get_item(env.note, include_protected=True),
                 lambda: session.item_service.get_item_for_edit(env.note)):
        with pytest.raises(ItemLocked):
            read()
    assert session.get_entry(env.login, allow_locked=True)["password"] == SECRET
    assert env.login not in {e["id"] for e in session.all_entries()}
    assert env.login in {e["id"] for e in session.all_entries(allow_locked=True)}
    assert session.find_web("https://waiting.test") == []
    assert session.item_service.get_item(env.note)["title"] == "Waiting note"  # metadata stays readable


def test_a_browser_save_never_updates_a_waiting_login(env):
    session = env.session
    assert session.find_web_login("https://waiting.test", "wendy") is None
    assert session.find_web_login("https://usable.test", "ann") == env.usable


def test_agents_and_ssh_never_see_waiting_items(env):
    from localvault.agent_gate import _hidden_ids

    assert {env.login, env.note} <= _hidden_ids(env.session)


def test_moving_into_a_shared_collection_is_refused_but_personal_moves_work(env, monkeypatch):
    session = env.session
    personal = session.collections.create("Personal stuff")
    assert session.collections.set_membership(env.note, [personal]) in (True, None)
    shared = session.collections.create("Family")
    monkeypatch.setattr("localvault.collections._shared_here", lambda _s, _p, row: row["id"] == shared)
    with pytest.raises(ItemLocked):
        session.collections.set_membership(env.note, [personal, shared])


# --------------------------------------------------------------------------------------------- use a free place
def test_use_a_free_place_converts_the_two_factor_key_when_codes_need_pro(env):
    session = env.session
    session.pro_features = frozenset()
    result = env.api.item_use_free_place(env.lref)
    assert result["ok"] is True and result["message"] == "Waiting login is ready to use."
    assert result["notes"]
    assert not waiting_items.is_waiting(session, env.login)
    entry = session.get_entry(env.login)
    assert entry["password"] == SECRET and not entry.get("totp")
    assert any(field["name"] == waiting_items.TOTP_FIELD_NAME and TOTP["secret"] in field["value"]
               for field in entry.get("custom_fields", []))
    assert session.usable_item_count() == 2


def test_use_a_free_place_when_none_is_left_says_so(env):
    session = env.session
    limit, session.item_limit = session.item_limit, None
    for i in range(LIMIT):
        session.items.create_note(f"used {i}", "body")
    session.item_limit = limit
    result = env.api.item_use_free_place(env.lref)
    assert _code(result) == "no_free_place"
    assert f"All {LIMIT} free places are in use" in json.dumps(result)
    assert waiting_items.is_waiting(session, env.login)


# --------------------------------------------------------------------------------------------- the list's life
def test_pro_first_seen_deletes_the_list_and_losing_pro_later_locks_nothing(env, monkeypatch):
    from localvault.app.licence import LicenceService

    session = env.session
    service = LicenceService(env.controller, None, None)
    monkeypatch.setattr("localvault.app.licence.licensing.item_limit", lambda: None)
    session.item_limit = None
    service._clear_waiting_on_pro(session)
    assert waiting_items.stored_ids(session) == ()
    assert "locked_items" not in session._read_prefs()
    reopened = unlock_vault(session.path, MASTER)
    assert "locked_items" not in reopened._read_prefs()  # deleted on disk, in one save
    # Pro removed, refunded or expired: nothing is rebuilt, everything stays usable.
    monkeypatch.setattr("localvault.app.licence.licensing.item_limit", lambda: LIMIT)
    session.item_limit = LIMIT
    service._clear_waiting_on_pro(session)
    assert waiting_items.waiting_set(session) == frozenset()
    assert session.get_entry(env.login)["password"] == SECRET
    assert session.usable_item_count() == session.live_item_count()


def test_an_existing_over_limit_free_vault_stays_fully_usable(tmp_path):
    session = create_vault(tmp_path / "old.json", MASTER, kdf_overrides=KDF)
    ids = [session.upsert_web(origin=f"https://old{i}.test", username="me", password=f"pw-old-{i}")
           for i in range(LIMIT + 3)]
    session.item_limit = LIMIT  # over the limit, as after the free plan began
    assert waiting_items.waiting_set(session) == frozenset() and waiting_items.stored_ids(session) == ()
    for i, item_id in enumerate(ids):
        assert session.get_entry(item_id)["password"] == f"pw-old-{i}"
        assert session.credential_secret(item_id) == f"pw-old-{i}"
    assert not any(summary.locked for summary in session.summaries())
    assert session.usable_item_count() == session.live_item_count() == LIMIT + 3


def test_the_list_is_never_synced(env):
    from localvault.sync.vault_bridge_view import local_view

    class Lease:
        def check(self):
            pass

    assert waiting_items.stored_ids(env.session)
    view = local_view(env.session, Lease(), device_id="device-a", now=1_700_000_000)
    text = repr(view)
    assert "locked_items" not in text and waiting_items.PREF_KEY not in text
    # The waiting records themselves are ordinary records in the view (sync needs Pro, which clears the list).
    assert env.login in view and env.note in view


def test_backups_carry_the_waiting_items_and_the_list(env, tmp_path):
    from localvault.backup_single import (
        export_encrypted_backup,
        restore_verified_backup,
        without_share_records,
    )

    session = env.session
    backup = tmp_path / "copy.lgkfull"
    export_encrypted_backup(backup, vault_file=session.path, settings_file=None, profile_name="Mine",
                            backup_password="backup password for test", kdf_overrides=KDF,
                            vault_filter=without_share_records(session))
    restored_file = tmp_path / "restored" / "vault.json"
    restored_file.parent.mkdir()
    restore_verified_backup(backup, vault_file=restored_file, settings_file=None,
                            backup_password="backup password for test", vault_password=MASTER)
    restored = unlock_vault(restored_file, MASTER)
    restored.item_limit = LIMIT
    assert set(waiting_items.stored_ids(restored)) == {env.login, env.note}
    assert restored.get_entry(env.login, allow_locked=True)["password"] == SECRET
    with pytest.raises(ItemLocked):
        restored.get_entry(env.login)


def test_export_includes_waiting_items_with_their_secrets(env):
    from localvault.export import collect_export_records

    records, _skipped = collect_export_records(env.session)
    by_title = {record.title: record for record in records}
    assert by_title["Waiting login"].password == SECRET
    assert "Waiting note" in by_title


# --------------------------------------------------------------------------------------------- import arrivals
def test_import_beyond_the_free_places_writes_waiting_items_and_the_report_says_so(tmp_path):
    from localvault.import_workflow import apply_import_plan, build_import_plan

    session = create_vault(tmp_path / "import.json", MASTER, kdf_overrides=KDF)
    session.item_limit = LIMIT
    mine = session.upsert_web(origin="https://mine.test", username="me", password="pw-mine")
    path = tmp_path / "chrome.csv"
    rows = LIMIT + 2
    lines = ["name,url,username,password"] + [f"Imp {i},https://imp{i}.test/login,me,imp-pw-{i}" for i in range(rows)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    plan = build_import_plan(session, path, waiting=True)
    waiting = [row for row in plan.rows if row.waiting]
    assert len(waiting) == rows - (LIMIT - 1) and not any(row.limited for row in plan.rows)
    plan.review()
    apply_import_plan(session, plan)
    assert session.live_item_count() == rows + 1 and session.usable_item_count() == LIMIT
    assert len(waiting_items.waiting_set(session)) == len(waiting)
    assert mine not in waiting_items.waiting_set(session)  # what the user already had never waits (I1)
    assert plan.limit_note() == (f"{LIMIT - 1} will be ready to use on the free plan; "
                                 f"{len(waiting)} will be imported and wait for Pro")


def test_import_into_a_full_vault_without_waiting_mode_keeps_the_legacy_rule(tmp_path):
    # QR account import and the legacy preview keep the old rule (L11): rows beyond the free places are limited.
    from localvault.import_workflow import build_import_plan

    session = create_vault(tmp_path / "legacy.json", MASTER, kdf_overrides=KDF)
    session.item_limit = LIMIT
    path = tmp_path / "chrome.csv"
    lines = ["name,url,username,password"] + [f"Imp {i},https://imp{i}.test/login,me,pw-{i}" for i in range(LIMIT + 1)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    plan = build_import_plan(session, path)
    assert sum(1 for row in plan.rows if row.limited) == 1 and not any(row.waiting for row in plan.rows)


def test_no_waiting_documents_exist(env):
    # Documents are Pro-only on the free plan: a transfer into a full free vault leaves a document out (and the item
    # that references it), while a plain note in the same package is written and waits.
    from localvault.transfer import export_transfer, import_transfer
    from localvault.vault import free_item_slots

    source = create_vault(env.tmp / "source.json", MASTER, kdf_overrides=KDF)
    source.item_limit = None
    document_path = env.tmp / "receipt.txt"
    document_path.write_text("receipt contents", encoding="utf-8")
    document = source.documents.create(document_path, title="Receipt")
    purchase = source.items.create_purchase("Purchase", document_ids=[document])
    plain = source.items.create_note("Plain note", "plain body")
    package = env.tmp / "docs.lgt"
    export_transfer(source, package, "transfer package password", ids=[document, purchase, plain])

    while free_item_slots(env.session):
        env.session.items.create_note("Filler", "body")
    result = import_transfer(package, env.session, "transfer package password", conflict_policy="copy")
    assert result["committed"] is True
    assert {document, purchase} <= set(result["limit_skipped_ids"])
    assert result["waiting_ids"] == [plain]
    arrived = result["id_map"][plain]
    assert arrived in waiting_items.listed_set(env.session)
    kinds = {item.get("kind") for item in env.session.item_service.list_items()
             if str(item.get("id")) in waiting_items.listed_set(env.session)}
    assert kinds == {"note"}  # typed items only: the env's waiting note and the arrived note, never a document
    assert not any(item.get("kind") in {"document", "purchase"} for item in env.session.item_service.list_items())


# --------------------------------------------------------------------------------------------- browser extension
def test_the_browser_extension_never_offers_fills_or_matches_a_waiting_login(tmp_path, monkeypatch):
    from test_broker_item_limit import ORIGIN, _Broker

    session = create_vault(tmp_path / "broker.json", MASTER, kdf_overrides=KDF)
    session.item_limit = LIMIT
    waiting = session.upsert_web(origin=ORIGIN, username="wendy", password=SECRET)
    _wait(session, [waiting])
    monkeypatch.setattr("broker_host.confirm", lambda *a: True)
    broker = _Broker(session)
    for action, payload in (("begin_browser", {"user_gesture": True}),
                            ("site_logins_browser", {}),
                            ("get_browser", {"entry_id": waiting, "grant": "x" * 32}),
                            ("begin_totp_browser", {"user_gesture": True}),
                            ("get_totp_browser", {"entry_id": waiting, "grant": "x" * 32}),
                            ("check_browser", {"username": "wendy", "password": SECRET})):
        reply = broker.request(action, **payload)
        text = json.dumps(reply, default=str)
        assert SECRET not in text and waiting not in text, action
    assert broker.request("begin_browser", user_gesture=True)["error"] == "not_found"
