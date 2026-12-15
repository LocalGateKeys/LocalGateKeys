"""Restore a phone backup (``LGKMBAK1``) into the desktop vault through the sync merge.

The backup's states go into ``run_merge`` as one peer view, so every sync rule
applies unchanged: an item the desktop holds at a newer or equal version vector
is never overwritten, a tombstone deletes only what the engine says it
dominates, and a failed apply leaves the vault as it was.  Device identity and
the group key are not in a backup, and ``pro_hint`` grants nothing.

On the free plan the new live items take the ``free_item_slots`` newest
``updated_at`` first (ties by id ascending); the rest are restored too and wait
for Pro (contract 2026-12-01 L7, ``waiting_items``): ``restore`` adds their ids
to the list in the same save as the records, so a failed save changes neither.
They arrive as they came (a two-factor key stays a key; "Use this item" converts
it when one takes a free place).  A new document past the free places is still
held back (a document never waits).  A backup state whose merge would create a
conflict copy counts as a new item too: copies are ranked after plain new items,
and a state whose copy does not fit is left out of the view (the desktop keeps
its own version) and counted as held back; a copy never waits, since it can
carry this device's own content (invariant I1: an item already here never
becomes waiting).  Updates to items the desktop already holds are never capped.
On Pro nothing waits and nothing is held back.  When ``totp`` is not an
allowed feature, every login state whose two-factor key differs from the local
one is rewritten so the key lives in a hidden custom field instead; the rewrite
happens before the merge, so restoring the same backup again changes nothing.
A login whose new key cannot be kept that way (50 custom fields already, a key
that cannot be written as a link, or a link longer than a field holds) is
restored with its key as it is (Ruling B, as on Android).
A state the bridge would refuse (``vault_bridge.check_remote_state``: malformed,
or written by a newer version) is left out of the view before the cap, so it
never takes a free slot, and is counted as skipped; so is a state whose version
vector is implausible next to the desktop's (``engine.implausible_vv``, audit
M-6: a crafted backup must not make the next local edit overflow); the merge still quarantines
anything the check could not foresee.  Counts come from merging the final view
into the vault's current view; items the phone deleted move to the trash and are
counted as deleted.  Licence states restore like sync's: the merge keeps a
licence only when it verifies on this build, and the caller offers the received
ones to ``licensing.adopt_synced_license`` (``RestoreReport.licenses``).

Document files (backup format 2): a live document state is restored only with its file. Its file
comes from the backup (``PhoneBackup.files``) or is already in this vault under the same catalog
row; otherwise the state is left out of the view and counted in ``files_missing`` (a format-1
backup, or a file the phone left out over the size limit). The preview writes nothing; ``restore``
verifies and stores the needed files (``attachment_flow.import_missing``) just before the merge, and
a refused file (``attachment-refused``) keeps its document out (``attachment-missing``).
"""
from __future__ import annotations

import copy
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, cast

from .. import waiting_items
from ..i18n import t
from ..phone_backup import PhoneBackup
from ..transfer import _feature_allowed, _keep_totp_as_field, _totp_field_fits
from ..vault import free_item_slots
from .attachment_sync import AttachmentRef, AttachmentSyncError
from .engine import (
    ItemState,
    MergeOutcome,
    _content_digest,
    conflict_copy_id,
    implausible_vv,
    merge,
)
from .group import View
from .runner import _candidates, _known_devices, _refuse_rolled_back, _rolled_back_ids, run_merge
from .vault_bridge import (
    BridgeError,
    _catalog_row,
    _documents,
    check_remote_state,
    is_document_state,
    load_sync_state,
    local_view,
    merge_inputs,
)


@dataclass(frozen=True)
class RestorePlan:
    new: int
    updated: int
    unchanged: int
    held_back: int
    totp_as_field: int
    view: View
    skipped: int = 0
    deleted: int = 0
    #: blob id -> sealed blob, the backup files the view's documents need.
    files: Any = None
    files_missing: int = 0
    #: New items past the free places that are restored and wait for Pro (counted in ``new`` too).
    waiting: int = 0
    #: Their ids, and the new ids that take a free place (best first), for ``restore``.
    waiting_ids: frozenset[str] = frozenset()
    ready_ids: tuple[str, ...] = ()

    @property
    def ready(self) -> int:
        """New items that are ready to use (the rest of ``new`` waits for Pro)."""
        return self.new - self.waiting


@dataclass(frozen=True)
class RestoreReport:
    new: int
    updated: int
    held_back: int
    totp_as_field: int
    issues: tuple[str, ...]
    skipped: int = 0
    deleted: int = 0
    licenses: tuple[dict[str, Any], ...] = ()
    files: int = 0
    files_missing: int = 0
    #: New items that arrived waiting for Pro (counted in ``new`` too).
    waiting: int = 0

    @property
    def ready(self) -> int:
        """New items that are ready to use (the rest of ``new`` waits for Pro)."""
        return self.new - self.waiting


# Run issue kinds that skip one record while the rest is applied.
QUARANTINE_KINDS = frozenset({"bad-peer-record", "update-needed", "implausible-vv"})


def desktop_device_id(session: Any) -> str:
    """This desktop's sync device id: the group's, else the stored one, else a new one."""
    state = load_sync_state(session)
    if state is not None:
        return state.device_id
    meta = session._require_typed_catalog().get("sync_meta")
    if isinstance(meta, dict) and isinstance(meta.get("device_id"), str) and meta["device_id"]:
        return cast(str, meta["device_id"])
    return str(uuid.uuid4())


def _wrapper_ns(state: ItemState) -> str | None:
    item = state.item
    return item.get("ns") if isinstance(item, dict) else None


def _is_content(state: ItemState) -> bool:
    return not state.deleted and _wrapper_ns(state) in ("entry", "item")


def _updated_at(state: ItemState) -> int:
    value = state.item.get("updated_at") if state.item else 0
    return value if type(value) is int else 0


class PhoneRestoreError(Exception):
    """The backup cannot be restored on this computer."""


def _rewrite_totp(states: tuple[ItemState, ...],
                  local: dict[str, ItemState]) -> tuple[dict[str, ItemState], set[str]]:
    """The backup states by id, with new two-factor keys kept as hidden fields, and the ids rewritten. A login
    whose new key cannot be kept as a field is left unchanged, so it keeps its key as it is (Ruling B)."""
    out: dict[str, ItemState] = {}
    rewritten: set[str] = set()
    for state in states:
        if _wrapper_ns(state) == "entry" and not state.deleted:
            local_state = local.get(state.item_id)
            original = local_state.item["record"] if local_state is not None and local_state.item else None
            item = copy.deepcopy(state.item)
            record = item.get("record") if isinstance(item, dict) else None
            if not isinstance(record, dict):
                out[state.item_id] = state  # malformed: the bridge check refuses it
                continue
            if not _totp_field_fits(record, original if isinstance(original, dict) else None):
                out[state.item_id] = state
                continue
            before = copy.deepcopy(record)
            _keep_totp_as_field(record, original)
            if record != before:
                rewritten.add(state.item_id)
                state = ItemState(state.item_id, state.vv, False, None, item)
        out[state.item_id] = state
    return out, rewritten


def _copy_causes(out: MergeOutcome) -> dict[str, int]:
    """Backup state id -> number of conflict copies its merge creates (licence copies excluded)."""
    cause: dict[str, str] = {}
    for loc, remote in out.conflicts:
        for side in (loc, remote):
            if side.item is not None:
                cause[conflict_copy_id(remote.item_id, _content_digest(side.item))] = remote.item_id
    counts: dict[str, int] = {}
    for state in out.copies:
        if _wrapper_ns(state) in ("entry", "item") and state.item_id in cause:
            counts[cause[state.item_id]] = counts.get(cause[state.item_id], 0) + 1
    return counts


def _tally(local: dict[str, ItemState], states: Iterable[ItemState], *, bases: Any = None,
           device_id: str | None = None,
           accept: Any = None) -> tuple[set[str], set[str], dict[str, int], set[str]]:
    """(new ids, updated ids, copies per backup state id, deleted ids) of merging *states* into *local*.

    With *bases* (the store's candidates) and *device_id*, the merge is the field merge ``run_merge`` makes
    (the same candidates: the store plus the local state of each id), so the preview matches the restore.
    """
    states = list(states)
    if bases is not None and device_id is not None:
        # The run refuses a field merge for ids this device was rolled back on; the preview must count the same.
        accept = _refuse_rolled_back(_rolled_back_ids(local, [View({}, tuple(states))], device_id), accept)
        out = merge(local, states, bases=_candidates(bases, local, {}, states), device_id=device_id, accept=accept)
    else:
        out = merge(local, states)
    upserts = [s.item_id for s in out.upserts if _is_content(s)]
    new = {i for i in upserts if i not in local or local[i].deleted}
    deleted = {s.item_id for s in out.deletes if s.item_id in local and _is_content(local[s.item_id])}
    return new, set(upserts) - new, _copy_causes(out), deleted


def _file_present(session: Any, attachment_id: str) -> bool:
    """The stored file exists (a catalog row whose file was deleted still needs the backup's copy)."""
    from ..attachments import AttachmentError, AttachmentStore

    try:
        path = AttachmentStore(session)._path(attachment_id)
    except AttachmentError:
        return False
    return path.is_file() and not path.is_symlink()


def _document_files(session: Any, states: dict[str, ItemState],
                    files: Any) -> tuple[dict[str, bytes], set[str]]:
    """(files the live documents need from the backup, ids of documents whose file is nowhere)."""
    payload = session._require_typed_catalog()
    needed: dict[str, bytes] = {}
    missing: set[str] = set()
    for item_id, state in states.items():
        if state.deleted or not is_document_state(state):
            continue
        try:
            ref = AttachmentRef.from_value(cast("dict[str, Any]", state.item).get("attachment"))  # live state
        except AttachmentSyncError:
            continue  # the bridge refuses it and the merge reports it
        row = _catalog_row(payload, ref.attachment_id)
        if row is not None and {**row, "mime_type": row.get("mime_type") or "application/octet-stream"} == ref.catalog_record()                 and _file_present(session, ref.attachment_id):
            continue  # already on this device, the file included
        blob = (files or {}).get(ref.blob)
        if blob is None:
            missing.add(item_id)
        else:
            needed[ref.blob] = blob
    return needed, missing


def plan_restore(session: Any, lease: Any, backup: PhoneBackup, *, now: int) -> RestorePlan:
    """What restoring *backup* would do; reads the vault only (apart from sync metadata).

    The counts come from merging the final view (after the free-plan cap and
    the two-factor rewrite), so they match what ``restore`` writes.
    """
    device_id = desktop_device_id(session)
    if backup.device_id == device_id:
        raise PhoneRestoreError(t("phoneRestore.thisBackupWasMadeOn"))
    local = dict(local_view(session, lease, device_id=device_id, now=now))
    by_id, rewritten = ({s.item_id: s for s in backup.states}, cast("set[str]", set()))
    if not _feature_allowed(session, "totp"):
        by_id, rewritten = _rewrite_totp(backup.states, local)
    # Records the bridge would refuse never reach the merge, so they take no free slot; nor do
    # states with an implausible version vector (run_merge would quarantine them anyway).
    known = _known_devices(session, device_id, [View({"device_id": backup.device_id}, ())])
    with _documents(session):  # documents are checked as apply checks them (with their reference)
        unreadable = {i for i, s in by_id.items()
                      if check_remote_state(s) is not None
                      or implausible_vv(s.vv, local[i].vv if i in local else None, known) is not None}
    by_id = {i: s for i, s in by_id.items() if i not in unreadable}
    needed, no_file = _document_files(session, by_id, getattr(backup, "files", None))
    by_id = {i: s for i, s in by_id.items() if i not in no_file}

    try:
        bases, accept = merge_inputs(session, None)  # as run_merge merges: field merge with this store
    except BridgeError:
        bases, accept = None, None
    held: set[str] = set()
    waits: set[str] = set()
    ready: list[str] = []
    slots = free_item_slots(session)
    if slots is not None:
        new, _updated, copies, _deleted = _tally(local, by_id.values(), bases=bases, device_id=device_id, accept=accept)
        ranked_new = sorted(new, key=lambda i: (-_updated_at(by_id[i]), i))
        ready = ranked_new[:slots]
        for item_id in ranked_new[slots:]:
            # Past the free places: restored to wait for Pro (L7), except a document, which never waits.
            (held if is_document_state(by_id[item_id]) else waits).add(item_id)
        remaining = max(0, slots - len(ranked_new))
        for item_id in sorted(copies, key=lambda i: (-_updated_at(by_id[i]), i)):
            if copies[item_id] <= remaining:
                remaining -= copies[item_id]
            else:
                held.add(item_id)
    if waits:
        # A waiting item arrives as it came: its two-factor key stays a key for when Pro arrives.
        came = {s.item_id: s for s in backup.states}
        by_id.update({i: came[i] for i in waits & rewritten})
        rewritten -= waits
    final = tuple(s for i, s in by_id.items() if i not in held)

    new, updated, copies, deleted = _tally(local, final, bases=bases, device_id=device_id, accept=accept)
    waits &= new  # I1: only ids this merge creates ever wait
    touched = new | updated | set(copies)
    content = sum(1 for s in final if _is_content(s))
    return RestorePlan(
        new=len(new) + sum(copies.values()),
        updated=len(updated),
        unchanged=content - len(touched),
        held_back=len(held),
        totp_as_field=len(touched & rewritten),
        waiting=len(waits),
        waiting_ids=frozenset(waits),
        ready_ids=tuple(i for i in ready if i in new),
        view=View({"device_id": backup.device_id}, final),
        skipped=len(unreadable),
        deleted=len(deleted),
        files={b: d for b, d in needed.items() if any(
            not s.deleted and is_document_state(s)
            and (cast("dict[str, Any]", s.item).get("attachment") or {}).get("blob") == b
            for s in final)},
        files_missing=len(no_file),
    )


def _live_ids(session: Any) -> set[str]:
    payload = session._require_typed_catalog()
    return {r["id"] for key in ("entries", "items") for r in payload.get(key, [])}


def restore(session: Any, lease: Any, plan: RestorePlan, *, now: int) -> RestoreReport:
    """Merge the planned view into the vault in one run; the counts are what was applied.

    ``skipped`` is the plan's unreadable records plus any the merge quarantined.
    """
    from .attachment_flow import import_missing

    before = _live_ids(session)
    files = plan.files or {}
    file_issues = import_missing(session, lease, plan.view.states, lambda ref: files.get(ref.blob)) if files else []
    device_id = desktop_device_id(session)
    slots = free_item_slots(session)
    arrivals: list[str] = []
    if slots is None or not (plan.waiting_ids or plan.ready_ids):
        report = run_merge(session, lease, device_id=device_id, views=[plan.view], now=now)
    else:
        # One save for the records and the waiting list (L2 write order): the merge's own save is deferred to
        # this block, so a failed save leaves both as they were.
        try:
            with session.transaction():
                report = run_merge(session, lease, device_id=device_id, views=[plan.view], now=now)
                created = _live_ids(session) - before
                arrivals = _arrivals(plan, created, slots)
                if arrivals:
                    waiting_items.add_arrivals(session, arrivals)
                elif not (created or report.applied or report.deleted or report.licenses or report.merged):
                    raise _NothingWritten(report)  # a failed or empty merge: no save at all, as without the block
        except _NothingWritten as nothing:
            report = nothing.report
    from . import removal

    removal.forget_session_watch(session)  # an old removal notice must not erase the restored vault
    new = len(_live_ids(session) - before)
    updated = max(0, report.applied - new)
    return RestoreReport(
        new=new,
        updated=updated,
        held_back=plan.held_back,
        # An upper bound: a stale plan that was only partly applied cannot say which items were rewritten.
        totp_as_field=min(plan.totp_as_field, new + updated),
        issues=tuple(issue.kind for issue in (*file_issues, *report.issues)),
        skipped=plan.skipped + sum(1 for issue in report.issues if issue.kind in QUARANTINE_KINDS),
        deleted=report.deleted,
        licenses=report.licenses,
        files=len(files) - sum(1 for issue in file_issues if issue.kind == "attachment-refused"),
        files_missing=plan.files_missing,
        waiting=len(arrivals),
    )


class _NothingWritten(Exception):
    """Rolls back the restore's save block when the merge wrote nothing (it failed, or had nothing to do)."""

    def __init__(self, report: Any) -> None:
        super().__init__("nothing written")
        self.report = report


def _arrivals(plan: RestorePlan, created: set[str], slots: int) -> list[str]:
    """The ids of *created* that wait for Pro: the plan's waiting ids, plus (when the vault took free places since
    the preview) the planned ready ones that no longer fit, last-ranked first. Conflict copies and any other item
    the plan did not name stay usable, as before: they may carry this device's own content (I1)."""
    others = created - plan.waiting_ids - set(plan.ready_ids)
    remaining = max(0, slots - len(others))
    out = sorted(created & plan.waiting_ids)
    for item_id in plan.ready_ids:
        if item_id not in created:
            continue
        if remaining:
            remaining -= 1
        else:
            out.append(item_id)
    return out


__all__ =["QUARANTINE_KINDS", "PhoneRestoreError", "RestorePlan", "RestoreReport", "desktop_device_id", "plan_restore", "restore"]
