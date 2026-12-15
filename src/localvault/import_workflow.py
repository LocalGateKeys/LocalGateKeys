"""Review-first, source-bound import workflow over :class:`ImportedRecord` lists.

The format readers in :mod:`localvault.importers` normalise third-party
exports into records.  This module turns records into a reviewable
:class:`ImportPlan`:

* :func:`inspect_source` - non-secret information about a file (format,
  columns, row count, whether a password is needed),
* :func:`build_import_plan` - load a file and plan it against the vault,
* :func:`plan_records` - plan an in-memory record list (UI column mapping,
  KDBX decrypted elsewhere, tests),
* :meth:`ImportPlan.set_decision` - ``skip``/``add``/``replace``/``merge``/
  ``keep_both`` with per-field choices (``label``, ``password``, ``details``),
* :func:`apply_import_plan` - revalidate and apply inside one vault
  transaction; any failure or cancellation rolls everything back.

Website logins become ``web`` credentials (with every website URL, notes,
TOTP, custom fields, tags and favourite).  Notes, identities and payment cards
become typed catalog items in a collection named after the source folder.
Nothing readable is dropped: a login without a usable website or password, a
card that fails validation and values a typed item cannot hold are kept in
secure notes.  Plans never expose secrets through ``repr`` and wipe them once
applied or cancelled.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .import_workflow_apply import (
    _add_login as _add_login,
)
from .import_workflow_apply import (
    _apply_item as _apply_item,
)
from .import_workflow_apply import (
    _apply_login as _apply_login,
)
from .import_workflow_apply import (
    _apply_pick as _apply_pick,
)
from .import_workflow_apply import (
    _cancelled as _cancelled,
)
from .import_workflow_apply import (  # noqa: F401 (re-exported: callers and tests use import_workflow.<name>)
    _Collections as _Collections,
)
from .import_workflow_apply import (
    _create_item as _create_item,
)
from .import_workflow_apply import (
    _create_login as _create_login,
)
from .import_workflow_apply import (
    _keep_source_date as _keep_source_date,
)
from .import_workflow_apply import (
    _log_after_commit as _log_after_commit,
)
from .import_workflow_apply import (
    _note_created as _note_created,
)
from .import_workflow_apply import (
    _revalidate_source as _revalidate_source,
)
from .import_workflow_apply import (
    _written_digests as _written_digests,
)
from .import_workflow_apply import (
    apply_import_plan as apply_import_plan,
)
from .import_workflow_apply import (
    apply_plan as apply_plan,
)
from .import_workflow_apply import (
    commit_import as commit_import,
)
from .import_workflow_apply import (
    free_slots_note as free_slots_note,
)
from .import_workflow_apply import (
    item_limit_cause as item_limit_cause,
)
from .import_workflow_plan import (
    SOURCE_NAMES as SOURCE_NAMES,
)
from .import_workflow_plan import (
    SOURCE_SLUGS as SOURCE_SLUGS,
)
from .import_workflow_plan import (  # noqa: F401 (re-exported: callers and tests use import_workflow.<name>)
    ConflictGroup as ConflictGroup,
)
from .import_workflow_plan import (
    ConflictOption as ConflictOption,
)
from .import_workflow_plan import (
    ImportPlan as ImportPlan,
)
from .import_workflow_plan import (
    _default_option as _default_option,
)
from .import_workflow_plan import (
    _keep_totp_as_fields as _keep_totp_as_fields,
)
from .import_workflow_plan import (
    _session_items as _session_items,
)
from .import_workflow_plan import (
    _totp_kept_as_is as _totp_kept_as_is,
)
from .import_workflow_plan import (
    _vault_password_date as _vault_password_date,
)
from .import_workflow_plan import (
    build_conflict_groups as build_conflict_groups,
)
from .import_workflow_plan import (
    build_import_plan as build_import_plan,
)
from .import_workflow_plan import (
    create_import_plan as create_import_plan,
)
from .import_workflow_plan import (
    plan_records as plan_records,
)
from .import_workflow_plan import (
    preview_import as preview_import,
)
from .import_workflow_plan import (
    source_slug as source_slug,
)
from .import_workflow_plan import (
    stage_import as stage_import,
)
from .import_workflow_plan import (
    with_source_tag as with_source_tag,
)
from .import_workflow_rows import (
    _PASSKEY_KEYS as _PASSKEY_KEYS,
)
from .import_workflow_rows import (  # noqa: F401 (re-exported: callers and tests use import_workflow.<name>)
    ImportRowPlan as ImportRowPlan,
)
from .import_workflow_rows import (
    _add_field as _add_field,
)
from .import_workflow_rows import (
    _card_as_note as _card_as_note,
)
from .import_workflow_rows import (
    _clean_tags as _clean_tags,
)
from .import_workflow_rows import (
    _companion as _companion,
)
from .import_workflow_rows import (
    _first_origin as _first_origin,
)
from .import_workflow_rows import (
    _fit_fields as _fit_fields,
)
from .import_workflow_rows import (
    _fit_notes as _fit_notes,
)
from .import_workflow_rows import (
    _folder_tag as _folder_tag,
)
from .import_workflow_rows import (
    _has_null as _has_null,
)
from .import_workflow_rows import (
    _item_digest as _item_digest,
)
from .import_workflow_rows import (
    _login_as_note as _login_as_note,
)
from .import_workflow_rows import (
    _passkey_key as _passkey_key,
)
from .import_workflow_rows import (
    _profile_generation as _profile_generation,
)
from .import_workflow_rows import (
    _say as _say,
)
from .import_workflow_rows import (
    _seconds as _seconds,
)
from .import_workflow_rows import (
    _target_digest as _target_digest,
)
from .import_workflow_rows import (
    _title as _title,
)
from .import_workflow_rows import (
    _web_page as _web_page,
)
from .import_workflow_rows import (
    _web_rows as _web_rows,
)
from .import_workflow_rows import (
    _web_url as _web_url,
)
from .import_workflow_rows import (
    canonical_origin_for as canonical_origin_for,
)
from .import_workflow_rows import (
    card_payload as card_payload,
)
from .import_workflow_rows import (
    classify_rows as classify_rows,
)
from .import_workflow_rows import (
    normalise_records as normalise_records,
)
from .import_workflow_rows import (
    passkey_payload as passkey_payload,
)
from .import_workflow_rows import (
    totp_dict as totp_dict,
)
from .import_workflow_source import (
    _KNOWN_EXTRA_COLUMNS as _KNOWN_EXTRA_COLUMNS,
)
from .import_workflow_source import (
    _LOOPBACK_HOSTS as _LOOPBACK_HOSTS,
)
from .import_workflow_source import (
    _MAX_COLLECTION_NAME as _MAX_COLLECTION_NAME,
)
from .import_workflow_source import (
    _MAX_FIELD_NAME as _MAX_FIELD_NAME,
)
from .import_workflow_source import (
    _MAX_FIELD_VALUE as _MAX_FIELD_VALUE,
)
from .import_workflow_source import (
    _MAX_FIELDS as _MAX_FIELDS,
)
from .import_workflow_source import (
    _MAX_TAG_LENGTH as _MAX_TAG_LENGTH,
)
from .import_workflow_source import (
    _MAX_TAGS as _MAX_TAGS,
)
from .import_workflow_source import (
    _MAX_TITLE as _MAX_TITLE,
)
from .import_workflow_source import (
    _MAX_WEB_URLS as _MAX_WEB_URLS,
)
from .import_workflow_source import (  # noqa: F401 (re-exported: callers and tests use import_workflow.<name>)
    DECISIONS as DECISIONS,
)
from .import_workflow_source import (
    GROUP_DECISIONS as GROUP_DECISIONS,
)
from .import_workflow_source import (
    MASK as MASK,
)
from .import_workflow_source import (
    MAX_ARCHIVE_BYTES as MAX_ARCHIVE_BYTES,
)
from .import_workflow_source import (
    MAX_IMPORT_ROWS as MAX_IMPORT_ROWS,
)
from .import_workflow_source import (
    MERGE_FIELDS as MERGE_FIELDS,
)
from .import_workflow_source import (
    ImportCancelled as ImportCancelled,
)
from .import_workflow_source import (
    ImportWorkflowError as ImportWorkflowError,
)
from .import_workflow_source import (
    SourceInspection as SourceInspection,
)
from .import_workflow_source import (
    _csv_schema as _csv_schema,
)
from .import_workflow_source import (
    _read_source as _read_source,
)
from .import_workflow_source import (
    inspect_source as inspect_source,
)
from .importers import (
    ImportedRecord,
    ImportFormatError,
)


class ImportWorkflow:
    """Small object facade for callers that prefer a staged workflow."""

    def __init__(self, session: Any):
        self.session = session

    def inspect(self, path: Path | str, **kwargs: Any) -> SourceInspection:
        return inspect_source(path, **kwargs)

    def preview(self, path: Path | str, **kwargs: Any) -> ImportPlan:
        return build_import_plan(self.session, path, **kwargs)

    def plan(self, records: Iterable[ImportedRecord], **kwargs: Any) -> ImportPlan:
        return plan_records(self.session, records, **kwargs)

    def apply(self, plan: ImportPlan, *, cancel: Callable[[], bool] | None = None) -> int:
        return apply_import_plan(self.session, plan, cancel=cancel)

    commit = apply


__all__ = [
    "ConflictGroup", "ConflictOption", "DECISIONS", "GROUP_DECISIONS", "ImportCancelled", "ImportFormatError",
    "ImportPlan", "ImportRowPlan", "ImportWorkflow", "SOURCE_SLUGS", "build_conflict_groups", "source_slug",
    "with_source_tag",
    "ImportWorkflowError", "MASK", "MAX_IMPORT_ROWS", "MERGE_FIELDS", "SourceInspection", "apply_import_plan",
    "apply_plan", "build_import_plan", "canonical_origin_for", "card_payload", "classify_rows", "passkey_payload", "commit_import", "create_import_plan",
    "inspect_source", "normalise_records", "plan_records", "preview_import", "stage_import", "totp_dict",
]
