"""Vault payload validation (re-exported by localvault.vault)."""
from __future__ import annotations

import copy
import json
import time
from typing import TYPE_CHECKING, Any

from .access_policy import normalized_policy
from .item_schema import (
    CATALOG_FORMAT,
    CATALOG_VERSION,
    ItemSchemaError,
    validate_attachment_records,
    validate_attachment_references,
    validate_collection_ids,
    validate_collections,
    validate_events,
    validate_item,
    validate_reminders,
    validate_templates,
)
from .origin import OriginError, canonicalize_origin
from .vault_constants import _CLOCK_FUTURE_SKEW_SECONDS, _LOG, FORMAT_VERSION, LEGACY_FORMAT_VERSION
from .vault_errors import MAX_STORED_LICENSE_BYTES, VaultError

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


def _newest_payload_time(payload: Any, *, now: float | None = None) -> int:
    """The newest updated/deleted time stored in a payload (0 when none), capped at local ``now``
    plus ``_CLOCK_FUTURE_SKEW_SECONDS``."""
    newest = 0
    if not isinstance(payload, dict):
        return 0
    cap = int(time.time() if now is None else now) + _CLOCK_FUTURE_SKEW_SECONDS
    for key in ("updated_at", "created_at"):
        value = payload.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            newest = max(newest, min(value, cap))
    for group in ("items", "entries", "trash"):
        for record in payload.get(group) or ():
            if isinstance(record, dict):
                for key in ("updated_at", "deleted_at", "created_at"):
                    value = record.get(key)
                    if isinstance(value, int) and not isinstance(value, bool):
                        newest = max(newest, min(value, cap))
    return newest


def _empty_payload() -> dict[str, Any]:
    now = int(time.time())
    return {
        "version": CATALOG_VERSION,
        "catalog": CATALOG_FORMAT,
        "created_at": now,
        "updated_at": now,
        "generation": 1,
        "entries": [],
        "items": [],
        "collections": [],
        "templates": [],
        "events": [],
        "attachments": [],
        "reminders": [],
        # Next-release state stays inside the authenticated catalog.  These
        # collections are intentionally data-only; their services enforce the
        # tighter per-record limits before publication.
        "history": [],
        "relationships": [],
        "smart_views": [],
        "ocr_derivatives": [],
        "sync_protocol_state": {"next_counter": 1, "item_revisions": {}},
        "sync_receipts": [],
    }


def _validate_next_release_state(payload: dict[str, Any], *, known_item_ids: set[str]) -> None:
    """Fail closed on persisted next-release metadata before any save.

    The feature services perform semantic validation while mutating.  Vault
    loading also needs a cheap structural gate so a hand-edited or truncated
    encrypted catalog cannot make a later UI operation walk unbounded data.
    """
    history = payload.get("history", [])
    if not isinstance(history, list) or len(history) > 20_000:
        raise VaultError("Typed history is malformed")
    for row in history:
        if not isinstance(row, dict) or not isinstance(row.get("snapshot_id"), str) \
                or not isinstance(row.get("item_id"), str) or row["item_id"] not in known_item_ids \
                or type(row.get("revision")) is not int or row["revision"] < 1 \
                or type(row.get("created_at")) is not int or row["created_at"] < 0 \
                or not isinstance(row.get("item"), dict):
            raise VaultError("Typed history snapshot is malformed")
        if len(row["snapshot_id"]) > 128:
            raise VaultError("Typed history snapshot ID is malformed")
        if not isinstance(row.get("attachment_ids", []), list) or len(row["attachment_ids"]) > 20:
            raise VaultError("Typed history attachment references are malformed")
        if not isinstance(row.get("relations", []), list) or len(row["relations"]) > 100:
            raise VaultError("Typed history relation references are malformed")

    relationships = payload.get("relationships", [])
    if not isinstance(relationships, list) or len(relationships) > 100_000:
        raise VaultError("Relationship edge table is malformed")
    allowed_edge = {"edge_id", "profile_id", "source_id", "target_id", "relation_type", "created_at", "tombstoned"}
    for row in relationships:
        if not isinstance(row, dict) or set(row) - allowed_edge:
            raise VaultError("Relationship edge is malformed")
        if (not isinstance(row.get("edge_id"), str) or len(row["edge_id"]) > 128
                or not isinstance(row.get("profile_id"), str) or len(row["profile_id"]) > 128
                or not isinstance(row.get("source_id"), str) or not isinstance(row.get("target_id"), str)
                or row["source_id"] == row["target_id"]
                or not isinstance(row.get("relation_type"), str) or len(row["relation_type"]) > 64
                or type(row.get("created_at")) is not int or row["created_at"] < 0
                or type(row.get("tombstoned", False)) is not bool):
            raise VaultError("Relationship edge is malformed")

    smart_views = payload.get("smart_views", [])
    if not isinstance(smart_views, list) or len(smart_views) > 100:
        raise VaultError("Smart view collection is malformed")
    if smart_views:
        from .smart_views import validate_predicate, validate_sort_keys
        for row in smart_views:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str) \
                    or not isinstance(row.get("name"), str) or len(row["name"]) > 100 \
                    or type(row.get("created_at")) is not int or type(row.get("updated_at")) is not int:
                raise VaultError("Smart view definition is malformed")
            try:
                validate_predicate(row.get("predicate"))
                validate_sort_keys(row.get("sort_keys"))
            except Exception as exc:  # normalize implementation details at the vault boundary
                raise VaultError("Smart view definition is malformed") from exc

    sync_state = payload.get("sync_protocol_state", {"next_counter": 1, "item_revisions": {}})
    if not isinstance(sync_state, dict) or type(sync_state.get("next_counter", 1)) is not int \
            or not 1 <= sync_state.get("next_counter", 1) <= 2**63 - 1 \
            or not isinstance(sync_state.get("item_revisions", {}), dict) \
            or len(sync_state.get("item_revisions", {})) > 20_000:
        raise VaultError("Sync protocol state is malformed")
    for key, counter in sync_state.get("item_revisions", {}).items():
        if not isinstance(key, str) or len(key) > 200 or type(counter) is not int or not 1 <= counter <= 2**63 - 1:
            raise VaultError("Sync protocol state is malformed")
    receipts = payload.get("sync_receipts", [])
    if not isinstance(receipts, list) or len(receipts) > 500:
        raise VaultError("Sync receipt ledger is malformed")
    for row in receipts:
        if not isinstance(row, dict) or not isinstance(row.get("operation_id"), str) \
                or len(row["operation_id"]) > 128 or type(row.get("applied", 0)) is not int \
                or type(row.get("conflicts", 0)) is not int or type(row.get("created_at", 0)) is not int:
            raise VaultError("Sync receipt ledger is malformed")

    derivatives = payload.get("ocr_derivatives", [])
    if not isinstance(derivatives, list) or len(derivatives) > 20_000:
        raise VaultError("OCR derivative manifest is malformed")
    for row in derivatives:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) \
                or not isinstance(row.get("item_id"), str) or len(row["item_id"]) > 128 \
                or not isinstance(row.get("attachment_id"), str) or type(row.get("source_revision")) is not int \
                or type(row.get("size", 0)) is not int or row.get("size", 0) < 0:
            raise VaultError("OCR derivative manifest is malformed")


def _stored_origin(value: Any, *, strict: bool = False) -> str:
    """Canonical form of a stored website origin, or the stored text when it is no longer accepted.

    ``canonicalize_origin`` has become stricter over time (2026-10-24:
    backslashes, ``%``, zone ids, mapped IPv6, repeated trailing dots...).
    A login saved before that (only possible through an old crafted import)
    must not make the whole vault fail to open.  Its text is kept unchanged
    so the user can see, fix or delete it; it is never offered for fill,
    because every lookup compares stored origins with a *canonical* request
    origin, which can never equal a refused value.

    ``strict`` (records arriving from outside: imports, transfers, sync) keeps
    the refusal: only a record already stored in this vault is tolerated.
    """
    try:
        return canonicalize_origin(value)
    except OriginError:
        if not strict and isinstance(value, str) and 0 < len(value) <= 2048:
            _LOG.warning("A stored login has a website address that is no longer accepted; it will not be filled.")
            return value
        raise


def _validate_legacy_payload(payload: Any, *, strict_origins: bool = False) -> dict[str, Any]:
    if not isinstance(payload, dict) or payload.get("version") != LEGACY_FORMAT_VERSION:
        raise VaultError("Unsupported decrypted vault payload")
    entries = payload.get("entries")
    trash = payload.get("trash", [])
    generation = payload.get("generation", 0)
    if type(generation) is not int or not 0 <= generation <= 2**63 - 1:
        raise VaultError("Vault generation is malformed")
    payload["generation"] = generation
    if not isinstance(entries, list) or len(entries) > 20000 or not isinstance(trash, list):
        raise VaultError("Vault entries are malformed")
    deleted = []
    for record in trash:
        if not isinstance(record, dict) or not isinstance(record.get("deleted_at"), int):
            raise VaultError("Deleted entries are malformed")
        deleted.append(record.get("entry"))
    ids = set()
    for entry in entries + deleted:
        if not isinstance(entry, dict) or entry.get("kind") not in ("web", "desktop"):
            raise VaultError("Unsupported credential type")
        for field, limit in (("id",128),("label",512),("username",512),("password",4096)):
            _vault._validated_text(entry.get(field), field, limit, allow_empty=field in ("username", "password"))
        if entry["id"] in ids: raise VaultError("Duplicate entry IDs")
        ids.add(entry["id"])
        scope = entry.get("scope")
        if not isinstance(scope, dict): raise VaultError("Credential scope is missing")
        if entry["kind"] == "web":
            scope["origin"] = _stored_origin(scope.get("origin", ""), strict=strict_origins)
        if not isinstance(entry.get("tags", []), list): raise VaultError("Invalid tags")
        entry["policy"] = normalized_policy(entry.get("policy"))
        _normalize_entry_collections(entry)
    return payload


def _normalize_entry_collections(entry: dict[str, Any], known: set[str] | None = None) -> None:
    """A login's local ``collection_ids`` in place: validated like an item's (deduplicated, at most 20),
    ids not in *known* dropped (when given), and the key removed when it holds none."""
    if "collection_ids" not in entry:
        return
    try:
        ids = validate_collection_ids(entry["collection_ids"])
    except ItemSchemaError as exc:
        raise VaultError(str(exc)) from exc
    if known is not None:
        ids = [value for value in ids if value in known]
    if ids:
        entry["collection_ids"] = ids
    else:
        entry.pop("collection_ids")


def _validate_catalog_payload(payload: Any) -> dict[str, Any]:
    """Validate v2 while retaining the exact v1 credential record shape."""
    if not isinstance(payload, dict) or payload.get("version") != CATALOG_VERSION:
        raise VaultError("Unsupported decrypted vault payload")
    if payload.get("catalog") not in (None, CATALOG_FORMAT):
        raise VaultError("Unsupported encrypted catalog format")
    entries = payload.get("entries", [])
    if not isinstance(entries, list):
        raise VaultError("Vault entries are malformed")
    # Reuse the battle-tested credential validator without rewriting legacy
    # fields or silently accepting a typed record in the credential list.
    legacy_view = {"version": LEGACY_FORMAT_VERSION, "entries": entries, "trash": []}
    _validate_legacy_payload(legacy_view)
    typed_items = payload.get("items", [])
    if not isinstance(typed_items, list) or len(typed_items) > 20_000:
        raise VaultError("Typed catalog items are malformed")
    try:
        collections = validate_collections(payload.get("collections", []))
    except ItemSchemaError as exc:
        raise VaultError(str(exc)) from exc
    collection_ids = {row["id"] for row in collections}
    normalized_items = []
    ids = {str(row["id"]) for row in entries}
    for item in typed_items:
        try:
            normalized = validate_item(item, known_collection_ids=collection_ids)
        except ItemSchemaError as exc:
            raise VaultError(str(exc)) from exc
        if normalized["id"] in ids:
            raise VaultError("Duplicate catalog item IDs")
        ids.add(normalized["id"])
        normalized_items.append(normalized)
    normalized_trash = []
    raw_trash = payload.get("trash", [])
    if not isinstance(raw_trash, list) or len(raw_trash) > 20_000:
        raise VaultError("Deleted entries are malformed")
    for record in raw_trash:
        if not isinstance(record, dict) or not isinstance(record.get("deleted_at"), int):
            raise VaultError("Deleted entries are malformed")
        deleted = record.get("entry")
        if isinstance(deleted, dict) and deleted.get("kind") in ("web", "desktop"):
            # Credential trash is validated by the legacy validator below.
            normalized_trash.append(copy.deepcopy(record))
            continue
        try:
            deleted = validate_item(deleted, known_collection_ids=collection_ids)
        except ItemSchemaError as exc:
            raise VaultError(str(exc)) from exc
        if deleted["id"] in ids:
            raise VaultError("Duplicate deleted catalog item IDs")
        ids.add(deleted["id"])
        normalized_trash.append({"entry": deleted, "deleted_at": record["deleted_at"]})
    credential_trash = [record for record in raw_trash
                        if isinstance(record, dict) and isinstance(record.get("entry"), dict)
                        and record["entry"].get("kind") in ("web", "desktop")]
    legacy_view["trash"] = credential_trash
    _validate_legacy_payload(legacy_view)
    # A login's collections (local metadata, 2026-11-18): only collections this vault holds.  A collection
    # removed by any path leaves its logins (live or trashed) in no collection instead of failing the load.
    for entry in entries:
        _normalize_entry_collections(entry, collection_ids)
    for record in normalized_trash:
        if record["entry"].get("kind") in ("web", "desktop"):
            _normalize_entry_collections(record["entry"], collection_ids)
    # The legacy validator intentionally normalizes credential records in its
    # private view; retain the original records and canonicalize only typed
    # records, while keeping deletion ordering and timestamps intact.
    payload["trash"] = normalized_trash
    try:
        events = validate_events(payload.get("events", []))
        # The generic schema only bounds event fields. Apply the M5 service's
        # strict domain/action and result allowlists before accepting data
        # loaded from or committed to the encrypted catalog.
        from .activity import ActivityService
        for event in events:
            ActivityService._safe_event_type(event["event_type"])
            ActivityService._safe_result(event["result"])
            ActivityService._safe_item_id(event.get("item_id"))
    except ItemSchemaError as exc:
        raise VaultError(str(exc)) from exc
    payload["catalog"] = CATALOG_FORMAT
    payload["items"] = normalized_items
    payload["collections"] = collections
    payload["events"] = events
    known_next_release_ids = {item["id"] for item in normalized_items}
    known_next_release_ids.update(
        record["entry"]["id"] for record in normalized_trash
        if isinstance(record.get("entry"), dict)
        and record["entry"].get("kind") not in {"web", "desktop"}
    )
    # Purging an item from the trash makes its snapshots unreachable.  Drop
    # them here so every purge path (and vaults older builds left with orphans)
    # stays loadable; the structural checks below still fail closed.
    if isinstance(payload.get("history"), list):
        payload["history"] = [row for row in payload["history"]
                              if not (isinstance(row, dict) and isinstance(row.get("item_id"), str)
                                      and row["item_id"] not in known_next_release_ids)]
    _validate_next_release_state(payload, known_item_ids=known_next_release_ids)
    # Custom templates are validated by TemplateService on write.  Keep a
    # bounded object-only gate here so malformed/newer data fails closed.
    try:
        payload["templates"] = validate_templates(payload.get("templates", []))
    except ItemSchemaError as exc:
        raise VaultError(str(exc)) from exc
    try:
        payload["attachments"] = validate_attachment_records(payload.get("attachments", []))
        reminders = validate_reminders(payload.get("reminders", []))
        live_item_ids = {item["id"] for item in normalized_items}
        # Deleting a typed item moves it to trash before save(). Reminder
        # references are live-item references, so prune stale rows at the
        # authenticated commit boundary, including older vaults.
        payload["reminders"] = [row for row in reminders if row["item_id"] in live_item_ids]
        validate_attachment_references(payload["items"], payload.get("trash", []), payload["attachments"])
    except ItemSchemaError as exc:
        raise VaultError(str(exc)) from exc
    store_id = payload.get("attachment_store_id")
    if store_id is not None:
        try:
            import uuid as _uuid
            store_id = str(_uuid.UUID(str(store_id)))
        except (ValueError, TypeError, AttributeError):
            raise VaultError("Attachment store identity is malformed") from None
        payload["attachment_store_id"] = store_id
    elif payload["attachments"]:
        raise VaultError("Attachment store identity is missing")
    if type(payload.get("generation", 0)) is not int or not 0 <= payload["generation"] <= 2**63 - 1:
        raise VaultError("Vault generation is malformed")
    if "license" in payload and not stored_license_ok(payload["license"]):
        # The copy only restores a licence file; a bad one must never stop the
        # vault from opening or saving.  Drop it and keep going.
        payload.pop("license")
        _LOG.warning("Dropped a malformed licence copy from the vault catalog")
    return payload


def stored_license_ok(value: Any) -> bool:
    """Shape and size check for the licence copy kept inside the vault."""
    if not isinstance(value, dict):
        return False
    try:
        size = len(json.dumps(value, separators=(",", ":"), sort_keys=True))
    except (TypeError, ValueError):
        return False
    return size <= MAX_STORED_LICENSE_BYTES


def _validate_payload(payload: Any, version: int = FORMAT_VERSION) -> dict[str, Any]:
    if version == LEGACY_FORMAT_VERSION:
        return _validate_legacy_payload(payload)
    if version == CATALOG_VERSION:
        return _validate_catalog_payload(payload)
    raise VaultError("Unsupported decrypted vault payload")
