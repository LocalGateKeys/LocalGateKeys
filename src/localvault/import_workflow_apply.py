"""Applying an import plan to the vault (re-exported by import_workflow)."""
from __future__ import annotations

import contextlib
import hmac
import time
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from . import waiting_items
from .i18n import t
from .import_workflow_plan import (
    ImportPlan,
    _totp_kept_as_is,
    _totp_needs_field,
    keep_totp_as_field,
    with_source_tag,
)
from .import_workflow_rows import (
    ImportRowPlan,
    _clean_tags,
    _folder_tag,
    _item_digest,
    _login_as_note,
    _profile_generation,
    _target_digest,
    card_payload,
    passkey_payload,
    totp_dict,
)
from .import_workflow_source import (
    _MAX_COLLECTION_NAME,
    _MAX_TITLE,
    _MAX_WEB_URLS,
    DECISIONS,
    ImportCancelled,
    ImportWorkflowError,
    _read_source,
)
from .importers import (
    ImportedRecord,
)
from .item_schema import (
    ItemSchemaError,
)
from .vault import ItemLimitReached, VaultError, VaultLockedError, free_item_slots

if TYPE_CHECKING:
    from . import import_workflow as _iw
else:  # looked up on import_workflow when used, so a monkeypatched import_workflow.<name> reaches this code
    _iw = ModuleLookup("localvault.import_workflow")


# --------------------------------------------------------------------------- apply
def _cancelled(plan: ImportPlan, cancel: Callable[[], bool] | None) -> bool:
    return plan.cancelled or (cancel is not None and bool(cancel()))


def _revalidate_source(plan: ImportPlan) -> None:
    if plan.source_path is None:
        return
    _data, digest = _read_source(plan.source_path)
    if digest != plan.source_hash:
        raise ImportWorkflowError(t("importWorkflow.importSourceChangedAfterReview"))


class _Collections:
    """Resolve source folder names to vault collections, creating them on first use."""

    def __init__(self, session: Any):
        self.session = session
        self.ids: dict[str, str | None] = {}

    def ids_for(self, folder: str) -> list[str]:
        name = str(folder or "").strip()[:_MAX_COLLECTION_NAME].strip()
        if not name:
            return []
        key = name.casefold()
        if key not in self.ids:
            self.ids[key] = self._resolve(name)
        resolved = self.ids[key]
        return [resolved] if resolved else []

    def _resolve(self, name: str) -> str | None:
        service = getattr(self.session, "collections", None)
        if service is None:
            return None
        try:
            for row in service.list():
                if str(row.get("name", "")).strip().casefold() == name.casefold():
                    return str(row["id"])
            return str(service.create(name))
        except (ItemSchemaError, VaultError, AttributeError, KeyError):
            return None


def _opt_in(session: Any) -> dict[str, bool]:
    """The import reads its own targets, items waiting for Pro included (it updates them; nothing is released)."""
    return {"allow_locked": True} if waiting_items.stored_ids(session) else {}


def _kept_totp(item: ImportRowPlan) -> dict[str, bool]:
    """Let a free-plan login keep its two-factor key: Ruling B (no room for the field, re-checked here, not taken on
    trust), or a row that waits for Pro (its key is moved into the field when it takes a free place)."""
    if item.waiting or (item.totp_kept_as_is and _totp_kept_as_is(item.record)):
        return {"_allow_kept_totp": True}
    return {}


def _note_created(created: dict[str, set[str]] | None, kind: str, item_id: Any) -> None:
    if created is not None and item_id:
        created.setdefault(kind, set()).add(str(item_id["id"] if isinstance(item_id, Mapping) else item_id))


def _create_item(session: Any, record: ImportedRecord, collections: _Collections,
                 created: dict[str, set[str]] | None = None) -> None:
    items = getattr(session, "items", None)
    if items is None:
        raise ImportWorkflowError(t("importWorkflow.thisVaultCannotStoreNotes"))
    collection_ids = collections.ids_for(record.folder)
    tags = record.tags
    if record.folder and not collection_ids:
        tags = _clean_tags([*tags, _folder_tag(record.folder)])
    metadata = {"tags": tags, "favorite": record.favorite, "collection_ids": collection_ids}
    if record.kind == "identity":
        _note_created(created, "identity", items.create_identity(record.title, record.identity, **metadata))
    elif record.kind == "card":
        payload = card_payload(record)
        _note_created(created, "card", items.create_card(
            record.title, cardholder=payload["cardholder"], number=payload["number"], expiry=payload["expiry"],
            cvv=payload["cvv"], pin=payload["pin"], notes=payload["notes"], **metadata))
    elif record.kind == "passkey":
        _note_created(created, "passkey", items.create_passkey(record.title, **passkey_payload(record), **metadata))
    else:
        _note_created(created, "note", items.create_note(record.title, record.notes, fields=record.custom_fields,
                                                         **metadata))


def _keep_source_date(session: Any, entry_id: str, date: int | None) -> None:
    """Spec rule 10: the login's ``created_at`` becomes the source date of its current password (else now)."""
    setter = getattr(session, "set_entry_created_at", None)
    if callable(setter):
        setter(entry_id, int(date) if date else int(time.time()))


def _add_login(session: Any, item: ImportRowPlan, collections: _Collections, created: dict[str, set[str]] | None,
               kept: Mapping[str, Any], date: int | None = None) -> str:
    """Create the row's login (with its URLs, details and folder collection); returns its id.

    ``created_at`` is set to ``date`` (the source date of the password, spec rule 10) when there is one."""
    entry_id = _create_login(session, item, collections, created, kept)
    if date:
        _keep_source_date(session, entry_id, date)
    return entry_id


def _create_login(session: Any, item: ImportRowPlan, collections: _Collections,
                  created: dict[str, set[str]] | None, kept: Mapping[str, Any]) -> str:
    record = item.record
    totp = totp_dict(record.totp_uri)
    create = getattr(session, "create_web_login", None)
    if create is not None and getattr(session, "items", None) is not None:
        entry_id = create(
            urls=item.web_urls or [{"url": item.origin, "match": "exact_origin"}], username=record.username,
            password=record.password, label=record.title, favorite=record.favorite, tags=record.tags,
            notes=record.notes, totp=totp, custom_fields=record.custom_fields, **kept)
        _note_created(created, "web", entry_id)
        # The source folder becomes the login's collection, as it does for typed items (every kind may be in
        # collections, 2026-11-18).
        folder_ids = collections.ids_for(record.folder)
        setter = getattr(session.items, "set_entry_collections", None)
        if folder_ids and callable(setter):
            setter(str(entry_id), folder_ids)
        return str(entry_id["id"] if isinstance(entry_id, Mapping) else entry_id)
    entry_id = session.upsert_web(origin=item.origin, username=record.username, password=record.password,
                                  label=record.title)
    _note_created(created, "web", entry_id)
    if record.notes or record.totp_uri or record.custom_fields or record.favorite or record.tags:
        session.set_details(entry_id, favorite=record.favorite, tags=record.tags, notes=record.notes,
                            totp=totp, custom_fields=record.custom_fields, **kept)
    return str(entry_id["id"] if isinstance(entry_id, Mapping) else entry_id)


def _apply_pick(session: Any, plan: ImportPlan, item: ImportRowPlan, collections: _Collections,
                created: dict[str, set[str]] | None) -> int:
    """Write a picked conflict group (spec rule 5): one login with the chosen password, the others in its history.

    Returns how many older passwords the history holds afterwards.  The carrier row was revalidated by
    ``_apply_login`` (vault target unchanged since the review) before this runs.
    """
    group = plan.group(item.group or "")
    picked = group.options[group.picked]
    if group.target_id:
        entry_id = str(group.target_id)
        current = session.get_entry(entry_id, **_opt_in(session)) or {}
        try:
            changed = not hmac.compare_digest(str(current.get("password", "")).encode(), picked.password.encode())
        finally:
            current.clear()
        if changed:
            session.update_entry_fields(entry_id, password=picked.password)  # the old one goes to history here
        if not picked.vault:
            _keep_source_date(session, entry_id, picked.date)  # rule 10; keeping the vault's password: untouched
        adder = getattr(session, "add_entry_tags", None)
        if callable(adder) and plan.source_slug:
            adder(entry_id, with_source_tag([], plan.source_slug))
        pushed = 1 if changed else 0
    else:
        kept = _kept_totp(item)
        entry_id = _add_login(session, item, collections, created, kept, picked.date)
        pushed = 0
    # Newest-dated first in the history, so they are pushed oldest first; the vault's own password (if not
    # picked) was already pushed by the password change above.
    others = [group.options[i] for i in reversed(group.option_order())
              if i != group.picked and not group.options[i].vault]
    adder = getattr(session, "add_password_history", None)
    if others and callable(adder):
        pushed += int(adder(entry_id, [option.password for option in others]) or 0)
    return pushed


def _apply_login(session: Any, item: ImportRowPlan, collections: _Collections,
                 created: dict[str, set[str]] | None = None, slug: str = "") -> bool:
    record = item.record
    if item.decision == "keep_both":
        _create_item(session, _login_as_note(record, item.row, title=f"{record.title} (imported copy)"[:_MAX_TITLE]),
                     collections, created)
        return True
    matches = [entry for entry in session.find_web(item.origin, **_opt_in(session))
               if entry.get("username") == record.username]
    target = matches[0] if len(matches) == 1 else None
    # Ruling B: a free-plan key with no room as a field stays the login's key. Re-checked here, not taken on trust.
    kept = _kept_totp(item)
    if item.decision == "add" or (item.decision == "pick" and not item.target_id):
        if matches:
            raise ImportWorkflowError(t("importWorkflow.importTargetChangedAfterReview"))
        if item.decision == "add":
            _add_login(session, item, collections, created, kept, item.modified)
        return True  # a picked group without a vault login is created by _apply_pick
    if target is None or target.get("id") != item.target_id:
        raise ImportWorkflowError(t("importWorkflow.importTargetChangedAfterReview"))
    if item.target_revision != _target_digest(target):
        raise ImportWorkflowError(t("importWorkflow.importTargetRevisionChangedAfter"))
    if item.decision == "pick":
        return True  # the picked password and the history are written by _apply_pick
    fields = item.field_decisions
    label = record.title if fields.get("label") == "import" else None
    password = record.password if fields.get("password") == "import" else None
    details = fields.get("details") == "import"
    if label is None and password is None and not details:
        return False
    if label is not None or password is not None:
        session.update_entry_fields(str(target["id"]), label=label, password=password)
        adder = getattr(session, "add_entry_tags", None)
        if not details and slug and callable(adder):
            adder(str(target["id"]), with_source_tag([], slug))
    if details:
        tags = _clean_tags(list(target.get("tags") or []) + list(record.tags))
        session.set_details(
            str(target["id"]), favorite=bool(record.favorite or target.get("favorite")), tags=tags,
            notes=record.notes or str(target.get("notes") or ""),
            totp=totp_dict(record.totp_uri) or target.get("totp"),
            recovery_codes=list(target.get("recovery_codes") or []), policy=target.get("policy"),
            custom_fields=record.custom_fields or list(target.get("custom_fields") or []), **kept,
        )
        items = getattr(session, "items", None)
        if items is not None and len(item.web_urls) > 1:
            existing = [row for row in items.web_urls(str(target["id"]), **_opt_in(session))]
            merged = existing + [row for row in item.web_urls if row not in existing]
            items.set_web_urls(str(target["id"]), merged[:_MAX_WEB_URLS])
    return True


def _apply_item(session: Any, item: ImportRowPlan, collections: _Collections,
                created: dict[str, set[str]] | None = None, slug: str = "") -> bool:
    record = item.record
    items = getattr(session, "items", None)
    if items is None:
        raise ImportWorkflowError(t("importWorkflow.thisVaultCannotStoreNotes"))
    if item.decision in {"add", "keep_both"}:
        _create_item(session, record, collections, created)
        if item.extra is not None:
            _create_item(session, item.extra, collections, created)
        return True
    target = items.get_item(item.target_id or "", include_protected=True, **_opt_in(session))
    if target is None or target.get("kind") != record.kind:
        raise ImportWorkflowError(t("importWorkflow.importTargetChangedAfterReview"))
    if item.target_revision != _item_digest(target):
        raise ImportWorkflowError(t("importWorkflow.importTargetRevisionChangedAfter"))
    fields = item.field_decisions
    title = record.title if fields.get("label") == "import" else None
    details = fields.get("details") == "import"
    if title is None and not details:
        return False
    tags: list[str] | None
    if details:
        tags = _clean_tags(list(target.get("tags") or []) + list(record.tags))
    else:
        tags = with_source_tag(target.get("tags") or [], slug) if slug else None
    favorite = bool(record.favorite or target.get("favorite")) if details else None
    if record.kind == "identity":
        items.update_identity(item.target_id, record.identity if details else None, title=title, tags=tags, favorite=favorite)
    elif record.kind == "card":
        items.update_typed_item(item.target_id, payload=card_payload(record) if details else None, title=title,
                                tags=tags, favorite=favorite)
    elif record.kind == "passkey":
        items.update_typed_item(item.target_id, payload=passkey_payload(record) if details else None, title=title,
                                tags=tags, favorite=favorite)
    else:
        items.update_item(item.target_id, title=title, body=record.notes if details else None,
                          fields=record.custom_fields if details else None, tags=tags, favorite=favorite)
    if details and item.extra is not None:
        _create_item(session, item.extra, collections, created)
    return True


def item_limit_cause(error: BaseException | None) -> ItemLimitReached | None:
    """The free plan limit behind an import failure, if that is what stopped it."""
    seen: set[int] = set()
    while error is not None and id(error) not in seen:
        if isinstance(error, ItemLimitReached):
            return error
        seen.add(id(error))
        error = error.__cause__
    return None


def free_slots_note(session: Any) -> str:
    """Review-summary note on the free slots left; empty when there is no limit."""
    slots = free_item_slots(session)
    if slots is None:
        return ""
    return t("importWorkflow.freeSlotsLeft", count=slots)


def apply_import_plan(session: Any, plan: ImportPlan, *, cancel: Callable[[], bool] | None = None) -> int:
    """Revalidate and atomically apply a reviewed plan; returns the number of records written.

    Every target is re-read while the transaction is open.  Secrets are
    handed only to the existing vault mutation methods (which keep the
    encrypted password history) and wiped from the plan afterwards.
    """
    if not isinstance(plan, ImportPlan):
        raise TypeError("plan must be an ImportPlan")
    if not getattr(session, "is_unlocked", False):
        raise VaultLockedError(t("controller.vaultIsLocked"))
    if plan.applied:
        raise ImportWorkflowError(t("importWorkflow.importPlanHasAlreadyBeen"))
    if plan.cancelled:
        raise ImportCancelled(t("importWorkflow.importPlanWasNotApproved"))
    if not plan.reviewed:
        raise ImportWorkflowError(t("importWorkflow.importPlanMustBeReviewed"))
    if _profile_generation(session) != plan.profile_generation:
        raise ImportWorkflowError("Vault profile changed after review")
    _revalidate_source(plan)
    if _cancelled(plan, cancel):
        plan.cancel()
        raise ImportCancelled(t("importWorkflow.importWasCancelled"))

    # Guard the whole plan up front so a drifted count never leaves a partial import.
    check = getattr(session, "_check_can_create", None)
    new_items = plan.new_item_count()
    if new_items and callable(check):
        try:
            check(new_items)
        except ItemLimitReached as exc:
            raise ImportWorkflowError(str(exc)) from exc
    count = 0
    collections = _Collections(session)
    created: dict[str, set[str]] = {}
    changed: dict[str, str] = {}
    stats = {"logins": 0, "history": 0}
    slug = plan.source_slug
    if slug:
        # Provenance tag (spec rule 6) on everything this import creates or updates; never past the tag cap.
        for row in plan.rows:
            if row.writes:
                row.record.tags = with_source_tag(row.record.tags, slug)
                if row.extra is not None:
                    row.extra.tags = with_source_tag(row.extra.tags, slug)
    # The session lock (re-entrant) stays held from the first write until the digests below are taken,
    # so a sync or browser save cannot land in between and be taken for the import's own work (W-L4).
    state_lock = getattr(session, "_state_lock", None)
    with state_lock if state_lock is not None else contextlib.nullcontext():
        try:
            with session.transaction():
                for item in plan.rows:
                    if _cancelled(plan, cancel):
                        raise ImportCancelled(t("importWorkflow.importWasCancelled"))
                    if not item.writes:
                        continue
                    if item.decision not in DECISIONS:
                        raise ImportWorkflowError("Unknown import decision")
                    if plan.waiting_mode and not item.waiting and _totp_needs_field(session):
                        keep_totp_as_field(item)  # a row that takes a free place: as the free plan imports it
                    before = {item_id for ids in created.values() for item_id in ids}
                    try:
                        with waiting_items.arriving(session) if item.waiting else contextlib.nullcontext():
                            if item.kind == "login":
                                written = _apply_login(session, item, collections, created, slug)
                                if item.decision == "pick":
                                    stats["history"] += _apply_pick(session, plan, item, collections, created)
                                    stats["logins"] += 1
                            elif item.decision == "pick":
                                raise ImportWorkflowError("Unknown import decision")
                            else:
                                written = _apply_item(session, item, collections, created, slug)
                        if item.waiting:
                            # Invariant I1: only items created in this write join the list, in the same save, and
                            # before the next row is checked against the free places.
                            arrived = {item_id for ids in created.values() for item_id in ids} - before
                            waiting_items.add_arrivals(session, sorted(arrived))
                            plan.waiting_ids |= arrived
                    except ImportWorkflowError:
                        raise
                    except (VaultError, ItemSchemaError, ValueError) as exc:
                        raise ImportWorkflowError(t("importWorkflow.row", row=item.row, exc=exc)) from exc
                    if written and item.decision not in {"add", "keep_both"} and item.target_id:
                        changed[str(item.target_id)] = "web" if item.kind == "login" else str(item.record.kind)
                    count += int(written)
        except ImportCancelled:
            plan.cancel()
            raise
        # Committed: from here on nothing may turn into an "import failed" reply (the records are on disk).
        plan.applied = True
        plan.created_ids = created
        plan.conflict_stats = stats
        try:
            plan.written = _iw._written_digests(session, created, changed)
        except Exception as exc:  # noqa: BLE001 - undo then treats these records as edited and leaves them
            _log_after_commit(exc)
    try:
        plan.wipe()
    except Exception as exc:  # noqa: BLE001
        _log_after_commit(exc)
    return count


def _log_after_commit(exc: BaseException) -> None:
    try:
        from .error_log import log_exception

        log_exception("import-after-commit", exc)
    except Exception:  # noqa: BLE001, S110 - logging must not fail a committed import
        pass


def _written_digests(session: Any, created: Mapping[str, set[str]], changed: Mapping[str, str]) -> dict[str, str]:
    """Digest of each record the import created or changed, read back after the commit (W-L4)."""
    from .import_report import record_digest

    result: dict[str, str] = {}
    targets = [(kind, item_id) for kind, ids in created.items() for item_id in ids]
    targets += [(kind, item_id) for item_id, kind in changed.items()]
    for kind, item_id in targets:
        value = record_digest(session, kind, item_id)
        if value is not None:
            result[item_id] = value
    return result


commit_import = apply_import_plan
apply_plan = apply_import_plan
