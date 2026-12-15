"""Import sources, conflict groups and the import plan (re-exported by import_workflow)."""
from __future__ import annotations

import hmac
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from . import waiting_items
from .i18n import t
from .import_workflow_rows import (
    ImportRowPlan,
    _profile_generation,
    _seconds,
    classify_rows,
    normalise_records,
)
from .import_workflow_source import (
    _MAX_FIELDS,
    _MAX_TAG_LENGTH,
    _MAX_TAGS,
    DECISIONS,
    GROUP_DECISIONS,
    MERGE_FIELDS,
    ImportCancelled,
    ImportWorkflowError,
    SourceInspection,
    inspect_source,
)
from .importers import (
    ImportedRecord,
    ImportResult,
    cap_diagnostics,
)
from .importers.detect import (
    load_records,
)
from .vault import VaultLockedError, free_item_slots

if TYPE_CHECKING:
    from . import import_workflow as _iw
else:  # looked up on import_workflow when used, so a monkeypatched import_workflow.<name> reaches this code
    _iw = ModuleLookup("localvault.import_workflow")


# --------------------------------------------------------------------------- import conflicts (2026-11-21)
#: ``from-<slug>`` provenance tag per source format (spec rule 6). A format missing here adds no tag.
SOURCE_SLUGS = {
    "kdbx": "keepass", "keepass-xml": "keepass", "keepass-csv": "keepass",
    "1pux": "1password", "1password-csv": "1password",
    "protonpass-json": "protonpass", "protonpass-csv": "protonpass",
    "bitwarden-json": "bitwarden", "bitwarden-encrypted-json": "bitwarden", "bitwarden-csv": "bitwarden",
    "lastpass-csv": "lastpass", "dashlane-zip": "dashlane", "dashlane-csv": "dashlane",
    "chrome-csv": "chrome", "firefox-csv": "firefox", "safari-csv": "safari", "nordpass-csv": "nordpass",
    "keeper-json": "keeper", "keeper-csv": "keeper", "enpass-json": "enpass", "roboform-csv": "roboform",
    "cxf": "apple-passwords", "csv": "csv",
}
#: The app name shown as an option's source ("Bitwarden · changed 3 May 2026").
SOURCE_NAMES = {
    "keepass": "KeePass", "1password": "1Password", "protonpass": "Proton Pass", "bitwarden": "Bitwarden",
    "lastpass": "LastPass", "dashlane": "Dashlane", "chrome": "Chrome", "firefox": "Firefox", "safari": "Safari",
    "nordpass": "NordPass", "keeper": "Keeper", "enpass": "Enpass", "roboform": "RoboForm",
    "apple-passwords": "Apple Passwords", "localgatekeys": "LocalGateKeys", "csv": "CSV",
}


def source_slug(source_format: str) -> str:
    return SOURCE_SLUGS.get(str(source_format), "")


def with_source_tag(tags: Iterable[str], slug: str) -> list[str]:
    """``tags`` plus ``from-<slug>``: deduplicated, and left out (never an error) when 20 tags are already there."""
    result = list(tags)
    if not slug:
        return result
    tag = f"from-{slug}"[:_MAX_TAG_LENGTH]
    if tag not in result and len(result) < _MAX_TAGS:
        result.append(tag)
    return result


@dataclass
class ConflictOption:
    """One distinct password of a conflict group and every place it came from; the password is never repr'd."""

    password: str = field(repr=False)
    rows: list[int] = field(default_factory=list)
    vault: bool = False
    date: int | None = None
    #: The vault's password of a login waiting for Pro: fully masked and never revealed (L4).
    hidden: bool = False

    def masked(self) -> str:
        return "•" * 12 if self.hidden else "•" * 8 + self.password[-4:]


@dataclass
class ConflictGroup:
    """Logins of one review with the same site and username but different passwords (spec rules 1-5)."""

    id: str
    origin: str
    username: str
    rows: list[int]
    options: list[ConflictOption] = field(repr=False)
    target_id: str | None = None
    default: int = 0
    decision: str = "pick"
    picked: int = 0
    decided: bool = False
    title: str = ""

    def option_order(self) -> list[int]:
        """Option indexes newest first; undated options last (spec rule 2)."""
        return sorted(range(len(self.options)), key=lambda i: (self.options[i].date is None,
                                                               -(self.options[i].date or 0), i))

    def wipe(self) -> None:
        for option in self.options:
            option.password = ""


def _vault_password_date(entry: Mapping[str, Any]) -> int | None:
    """When the vault login's current password was set (spec rule 2).

    A login that came from an import (``from-*`` tag) keeps the source date of its password in ``created_at``
    (rule 10); any other login: the newest history row, else created/updated.
    """
    tags = entry.get("tags")
    if isinstance(tags, list) and any(isinstance(tag, str) and tag.startswith("from-") for tag in tags):
        value = _seconds(entry.get("created_at"))
        if value:
            return value
    history = entry.get("password_history")
    if isinstance(history, list) and history and isinstance(history[0], dict):
        value = _seconds(history[0].get("changed_at"))
        if value:
            return value
    return _seconds(entry.get("created_at")) or _seconds(entry.get("updated_at"))


def _default_option(options: list[ConflictOption]) -> int:
    """Newest date wins; a tie or no dates at all: the vault's password, else the first row in file order."""
    dated = [option.date for option in options if option.date is not None]
    if dated:
        newest = max(dated)
        tied = [i for i, option in enumerate(options) if option.date == newest]
        if len(tied) == 1:
            return tied[0]
    else:
        tied = list(range(len(options)))
    vault = next((i for i in tied if options[i].vault), None)
    if vault is not None:
        return vault
    return min(tied, key=lambda i: min(options[i].rows) if options[i].rows else 1 << 30)


def build_conflict_groups(rows: list[ImportRowPlan], entries: Iterable[Mapping[str, Any]],
                          waiting: Collection[str] = frozenset()) -> list[ConflictGroup]:
    """Group login rows by (origin, username) with the matching vault login; a group with 2+ passwords is a conflict.

    Rows in a conflict group get ``group`` set and follow the group's decision (default ``pick``).  Groups
    with one password keep today's behaviour (identical rows collapse, identical-to-vault is a duplicate).
    A vault login in ``waiting`` (items waiting for Pro) gives a fully masked option that cannot be revealed.
    """
    vault = {(entry.get("scope", {}).get("origin"), entry.get("username")): entry
             for entry in entries if entry.get("kind") == "web" and isinstance(entry.get("scope"), dict)}
    keyed: dict[tuple[str, str], list[ImportRowPlan]] = {}
    for row in rows:
        if row.kind == "login" and row.origin:
            keyed.setdefault((row.origin, row.username), []).append(row)
    groups: list[ConflictGroup] = []
    for key, members in keyed.items():
        entry = vault.get(key)
        options: list[ConflictOption] = []
        if entry is not None and entry.get("password"):
            options.append(ConflictOption(str(entry["password"]), vault=True, date=_vault_password_date(entry),
                                          hidden=str(entry.get("id")) in waiting))
        for row in members:
            option = next((o for o in options if hmac.compare_digest(o.password.encode(), row.password.encode())),
                          None)
            if option is None:
                option = ConflictOption(row.password)
                options.append(option)
            option.rows.append(row.row)
            if row.modified is not None and (option.date is None or row.modified > option.date):
                option.date = row.modified
        if len(options) < 2:
            continue
        target = next((row.target_id for row in members if row.target_id), None)
        group = ConflictGroup(id=f"g{len(groups) + 1}", origin=key[0], username=key[1],
                              rows=[row.row for row in members], options=options, target_id=target,
                              title=str(entry.get("label", "")) if entry is not None else members[0].record.title)
        group.default = group.picked = _default_option(options)
        for row in members:
            row.group = group.id
            row.legacy_decision = row.decision
        groups.append(group)
    return groups


# --------------------------------------------------------------------------- plans
@dataclass
class ImportPlan:
    source: SourceInspection | None
    rows: list[ImportRowPlan]
    profile_generation: str
    target_revisions: dict[str, str]
    source_path: Path | None
    issues: tuple[str, ...] = ()
    reviewed: bool = False
    cancelled: bool = False
    applied: bool = False
    free_slots: int | None = None
    item_limit: int | None = None
    # Filled by apply (W-L4): ids per item kind this import itself created, and the digest
    # (``import_report.record_digest``) of every record it created or changed, as committed.
    created_ids: dict[str, set[str]] = field(default_factory=dict)
    written: dict[str, str] = field(default_factory=dict, repr=False)
    #: Import conflicts: same site and username, different passwords (one decision per group).
    groups: list[ConflictGroup] = field(default_factory=list, repr=False)
    #: Filled by apply: picked groups written ("logins") and older passwords kept in history ("history").
    conflict_stats: dict[str, int] = field(default_factory=dict)
    #: Free-plan file import (2026-12-01): rows beyond the free places are imported to wait for Pro, not left out.
    waiting_mode: bool = False
    #: Filled by apply: ids this import created that wait for Pro (also in ``created_ids``).
    waiting_ids: set[str] = field(default_factory=set)

    # ------------------------------------------------------------------ conflict groups
    @property
    def source_slug(self) -> str:
        return source_slug(self.source.source_format) if self.source else ""

    @property
    def source_name(self) -> str:
        slug = self.source_slug
        return SOURCE_NAMES.get(slug, "") or (self.source.label if self.source else "")

    def group(self, group_id: str) -> ConflictGroup:
        found = next((group for group in self.groups if group.id == str(group_id)), None)
        if found is None:
            raise ImportWorkflowError("Unknown conflict group")
        return found

    def _group_rows(self, group: ConflictGroup) -> list[ImportRowPlan]:
        return [row for row in self.rows if row.group == group.id]

    def _sync_group(self, group: ConflictGroup) -> None:
        """Set the group's rows from its decision (pick / keep_both / skip; ``rows`` leaves them alone)."""
        members = self._group_rows(group)
        for row in members:
            row.pick_role = ""
        if group.decision == "rows":
            return
        if group.decision == "skip":
            for row in members:
                row.decision = "skip"
            return
        if group.decision == "keep_both":
            vault = next((o.password for o in group.options if o.vault), None)
            seen: list[str] = [vault] if vault is not None else []
            first = True
            for row in members:
                repeat = any(hmac.compare_digest(p.encode(), row.password.encode()) for p in seen)
                if row.target_id:
                    row.decision = "skip" if repeat else "keep_both"
                elif repeat:
                    row.decision = "skip"
                else:
                    row.decision = "add" if first and vault is None else "keep_both"
                first = False
                seen.append(row.password)
            return
        option = group.options[group.picked]
        if group.target_id:
            carrier = next(row for row in members if row.target_id == group.target_id)
        else:
            carrier = next(row for row in members if row.row in option.rows)
        for row in members:
            row.decision = "pick"
            row.pick_role = "carrier" if row is carrier else "consumed"

    def set_group_decision(self, group_id: str, decision: str, option: int | None = None) -> ConflictGroup:
        """One decision for a conflict group: ``pick`` (with the option index), ``keep_both`` or ``skip``."""
        group = self.group(group_id)
        decision = str(decision).casefold().replace("-", "_")
        if decision not in GROUP_DECISIONS:
            raise ImportWorkflowError("Unknown import decision")
        if decision == "skip" and not group.target_id:
            raise ImportWorkflowError("Only a login already in the vault can be skipped as a group")
        if decision == "pick":
            index = group.picked if option is None else option
            if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(group.options):
                raise ImportWorkflowError("Unknown password option")
            group.picked = index
        group.decision = decision
        group.decided = True
        self._sync_group(group)
        self.recompute_limits()
        return group

    def use_newest(self) -> int:
        """"Use newest for all": every conflict group back to its default pick (spec rule 8)."""
        for group in self.groups:
            group.decision, group.picked = "pick", group.default
            self._sync_group(group)
        self.recompute_limits()
        return len(self.groups)

    def conflict_views(self) -> list[dict[str, Any]]:
        """Masked conflict groups for the review (password: 8 dots + last 4 characters; never the whole one)."""
        views = []
        for group in self.groups:
            options = []
            for index in group.option_order():
                option = group.options[index]
                options.append({"index": index, "masked": option.masked(), "vault": option.vault,
                                "sources": (["vault"] if option.vault else []) + ([self.source_name or "import"]
                                                                                  if option.rows else []),
                                "rows": list(option.rows), "date": option.date})
            places = len(group.rows) + (1 if group.target_id else 0)
            views.append({"id": group.id, "origin": group.origin, "username": group.username, "title": group.title,
                          "rows": list(group.rows), "vault": bool(group.target_id), "places": places,
                          "decision": group.decision, "picked": group.picked, "default": group.default,
                          "decided": group.decided, "options": options})
        return views

    def reveal(self, group_id: str, option: int) -> str:
        """One option's password, for the review's Show toggle only."""
        group = self.group(group_id)
        if isinstance(option, bool) or not isinstance(option, int) or not 0 <= option < len(group.options):
            raise ImportWorkflowError("Unknown password option")
        if group.options[option].hidden:
            raise ImportWorkflowError(t("locked.itemWaits"))  # a login waiting for Pro is never revealed (L4)
        return group.options[option].password

    def recompute_limits(self) -> int:
        """Mark rows beyond the free slots left as limited, in preview order; returns how many.

        Only rows that create new live items use slots; an update to an
        existing record never does.  With no limit (Pro) nothing is limited.

        Waiting mode (free-plan file import, 2026-12-01, ``locked_items.place_arrivals``): a row that does not fit
        is ``waiting`` instead of ``limited`` (it is written and what it creates waits for Pro), so the count
        returned is 0. A replace, merge or picked group onto a waiting item keeps it waiting and takes no place.
        """
        remaining = self.free_slots
        limited = 0
        for row in self.rows:
            needed = row.new_items
            row.waiting = False
            if self.waiting_mode and row.target_waiting and row.decision not in {"skip", "add", "keep_both"}:
                row.limited = False
                row.waiting = True
                continue
            over = remaining is not None and needed > 0 and needed > remaining
            if over and self.waiting_mode:
                row.limited = False
                row.waiting = True
                continue
            row.limited = over
            if row.limited:
                limited += 1
            elif remaining is not None:
                remaining -= needed
        return limited

    def new_item_count(self) -> int:
        """Live items the plan will create as reviewed and that take free places (limited and waiting rows excluded)."""
        return sum(row.new_items for row in self.rows if not row.limited and not row.waiting)

    def waiting_count(self) -> int:
        """Rows written to wait for Pro (waiting mode only)."""
        return sum(1 for row in self.rows if row.waiting and row.writes)

    def limit_note(self) -> str:
        """Review/result note for the free plan; empty when there is no limit."""
        if self.free_slots is None:
            return ""
        waiting = self.waiting_count()
        if waiting:
            imported = sum(1 for row in self.rows if row.writes and not row.waiting)
            return t("importWorkflow.willBeImportedWaiting", imported=imported, waiting=waiting)
        limited = sum(1 for row in self.rows if row.limited)
        if not limited:
            slots = self.free_slots
            return t("importWorkflow.freeSlotsLeft", count=slots)
        imported = sum(1 for row in self.rows if row.decision != "skip" and not row.limited)
        return t("importWorkflow.willBeImportedOnFree", imported=imported, limited=limited)

    def limit_summary(self) -> dict[str, Any]:
        """``item_limit`` and the limited rows, in the shape ``transfer_ui.notify_item_limit`` reads."""
        return {"item_limit": self.item_limit if self.free_slots is not None else None,
                "free_slots": self.free_slots,
                "limit_skipped_ids": [row.row for row in self.rows if row.limited]}

    @property
    def source_hash(self) -> str:
        return self.source.source_hash if self.source else ""

    @property
    def source_format(self) -> str:
        return self.source.source_format if self.source else "records"

    @property
    def generation(self) -> str:
        return self.profile_generation

    @property
    def preview(self) -> list[dict[str, Any]]:
        return [row.review_view() for row in self.rows]

    @property
    def diagnostics(self) -> tuple[str, ...]:
        return self.issues

    @property
    def records(self) -> list[ImportedRecord]:
        return [row.record for row in self.rows]

    def _repeat_prefixes(self, *, kept_only: bool = False) -> tuple[str, ...]:
        """Start of each "Row N: same account as row M; skipped." notice for repeats still in the plan."""
        return tuple(t("importWorkflow.rowSameAccountAsRow", number=row.row, first="\0").split("\0", 1)[0]
                     for row in self.rows
                     if row.in_import_duplicate and (not kept_only or row.decision != "skip"))

    def report_notes(self) -> tuple[str, ...]:
        """Diagnostics for the switch report, without "skipped" notices for repeats the user chose to keep."""
        kept = self._repeat_prefixes(kept_only=True)
        return tuple(issue for issue in self.issues if not (kept and issue.startswith(kept)))

    def summary(self) -> dict[str, int]:
        counts = {decision: 0 for decision in DECISIONS}
        limited = 0
        waiting = 0
        for row in self.rows:
            if row.limited:
                limited += 1
            else:
                counts[row.decision] += 1
                waiting += int(row.waiting and row.writes)
        # A repeat of an account inside the import stays in the plan (Skip / Keep both), so its
        # "same account as row N; skipped." notice is not a source row that went missing.
        in_plan = self._repeat_prefixes()
        skipped = sum(1 for issue in self.issues
                      if issue.rstrip().endswith("skipped.") and not issue.startswith(in_plan or ("\0",)))
        result = {"total": len(self.rows), **counts, "limited": limited, "skipped_rows": skipped}
        if self.waiting_mode:
            result["waiting"] = waiting
        return result

    def review(self) -> ImportPlan:
        if self.cancelled:
            raise ImportCancelled(t("importWorkflow.importPlanWasCancelled"))
        self.reviewed = True
        return self

    approve = review
    confirm = review

    def cancel(self) -> None:
        self.cancelled = True
        self.reviewed = False
        self.wipe()

    def wipe(self) -> None:
        for row in self.rows:
            row.record.wipe()
        for group in self.groups:
            group.wipe()

    def find(self, row: int | ImportRowPlan) -> ImportRowPlan:
        if isinstance(row, ImportRowPlan):
            return row
        target = next((item for item in self.rows if item.row == row), None)
        if target is None:
            raise ImportWorkflowError("Unknown import row")
        return target

    def set_decision(self, row: int | ImportRowPlan, decision: str, *, fields: Mapping[str, str] | None = None) -> None:
        target = self.find(row)
        decision = str(decision).casefold()
        if decision == "update":
            decision = "replace"
        if decision in {"keep-both", "keepboth", "both"}:
            decision = "keep_both"
        if decision not in DECISIONS or decision == "pick":
            raise ImportWorkflowError("Unknown import decision")
        if target.group is not None:
            # A row of a conflict group decided on its own: the whole group goes back to per-row decisions.
            group = self.group(target.group)
            if group.decision != "rows":
                group.decision = "rows"
                group.decided = True
                for member in self._group_rows(group):
                    member.decision, member.pick_role = member.legacy_decision, ""
        if decision == "add" and target.status != "new":
            raise ImportWorkflowError("An existing account cannot be added without an explicit merge")
        if decision in {"replace", "merge", "keep_both"} and target.status == "new":
            raise ImportWorkflowError("Only an existing account can be replaced, merged or kept alongside")
        if target.in_import_duplicate and decision not in {"skip", "keep_both"}:
            raise ImportWorkflowError("A duplicate row inside the import can only be skipped or kept as a copy")
        target.decision = decision
        if fields is not None:
            selected = {str(key): str(value).casefold() for key, value in fields.items()}
            if any(key not in MERGE_FIELDS or value not in {"import", "keep"} for key, value in selected.items()):
                raise ImportWorkflowError("Unsupported field merge decision")
            target.field_decisions = {key: selected.get(key, "keep") for key in MERGE_FIELDS}
        elif decision in {"replace", "merge"}:
            target.field_decisions = {key: "import" for key in MERGE_FIELDS}
        self.recompute_limits()

    choose = set_decision

    def set_all(self, decision: str, *, statuses: Iterable[str] | None = None) -> int:
        """Apply ``decision`` to every row (optionally only rows with the given statuses)."""
        wanted = set(statuses) if statuses is not None else None
        count = 0
        for row in self.rows:
            if wanted is not None and row.status not in wanted:
                continue
            if row.group is not None and self.group(row.group).decision != "rows":
                continue  # conflict groups have their own choice ("Use newest for all")
            if decision == "add" and row.status != "new":
                continue
            if decision in {"replace", "merge"} and (row.status == "new" or row.in_import_duplicate):
                continue
            if decision == "keep_both" and row.status == "new":
                continue
            self.set_decision(row, decision)
            count += 1
        self.recompute_limits()
        return count

    def apply(self, session: Any, *, cancel: Callable[[], bool] | None = None) -> int:
        return _iw.apply_import_plan(session, self, cancel=cancel)


def _session_items(session: Any) -> list[dict[str, Any]]:
    """Typed items to match rows against, items waiting for Pro included (a re-import updates them, L4)."""
    items = getattr(session, "items", None)
    if items is None:
        return []
    opt_in = {"allow_locked": True} if waiting_items.stored_ids(session) else {}
    result = []
    for summary in items.list_items():
        item = items.get_item(str(summary.get("id")), include_protected=True, **opt_in)
        if item is not None:
            result.append(item)
    return result


def vault_entries_for_import(session: Any) -> list[dict[str, Any]]:
    """Every login to match rows against, logins waiting for Pro included (their secrets never leave the plan)."""
    if waiting_items.stored_ids(session):
        return list(session.all_entries(allow_locked=True))
    return list(session.all_entries())


def _totp_kept_as_is(record: ImportedRecord) -> bool:
    """The record's two-factor key cannot be kept as a hidden field (no room, or a link over the 4,096 limit)."""
    return bool(record.totp_uri) and (len(record.custom_fields) >= _MAX_FIELDS or len(record.totp_uri) > 4096)


def _totp_needs_field(session: Any) -> bool:
    allowed = getattr(session, "pro_features", None)
    return allowed is not None and "totp" not in allowed


def keep_totp_as_field(row: ImportRowPlan) -> bool:
    """Move one login row's two-factor key into the hidden field "Two-factor key (needs Pro)"; True when moved."""
    record = row.record
    if row.kind != "login" or not record.totp_uri:
        return False
    if _totp_kept_as_is(record):
        row.totp_kept_as_is = True
        return False
    record.custom_fields.append({"name": "Two-factor key (needs Pro)", "value": record.totp_uri, "hidden": True})
    record.totp_uri = ""
    return True


def _keep_totp_as_fields(session: Any, rows: list[ImportRowPlan], *, convert: bool = True) -> list[str]:
    """On the free plan, keep imported two-factor keys as hidden custom fields.

    Two-factor codes are Pro-only.  The key is never dropped: it moves into a
    hidden field the user can paste into the two-factor field after upgrading.
    A login that already has the most custom fields, or whose link is longer
    than a field holds, is left unchanged and keeps the key as its two-factor
    key (Ruling B, as on Android and iPhone); ``_apply_login`` writes it.

    ``convert=False`` (waiting mode): only marks Ruling B rows and counts the keys for the notice; apply converts
    the rows that take free places, and rows that wait for Pro keep their key ("Use this item" converts it).
    """
    if not _totp_needs_field(session):
        return []
    kept = 0
    for row in rows:
        record = row.record
        if row.kind != "login" or not record.totp_uri:
            continue
        if not convert:
            if _totp_kept_as_is(record):
                row.totp_kept_as_is = True
            elif row.writes and not row.waiting:
                kept += 1
            continue
        kept += int(keep_totp_as_field(row))
    if not kept:
        return []
    return [t("importWorkflow.twoFactorKeysKeptHidden", count=kept)]


def plan_records(session: Any, records: Iterable[ImportedRecord], *, source: SourceInspection | None = None,
                 diagnostics: Iterable[str] = (), conflicts: bool | None = None, waiting: bool = False) -> ImportPlan:
    """Plan an in-memory record list against the unlocked ``session``.

    ``conflicts`` (default: on for a file ``source``) groups logins with the same site and username but
    different passwords into conflict groups with one "which password is current?" decision each.

    ``waiting`` (the app's file import, 2026-12-01): on the free plan rows beyond the free places are imported to
    wait for Pro instead of being left out. Off for QR account import and the legacy preview (spec L11).
    """
    if not getattr(session, "is_unlocked", False):
        raise VaultLockedError(t("controller.vaultIsLocked"))
    rows, issues = normalise_records(records)
    # Per-row messages are capped (first 50 plus "and N more") so a crafted
    # source cannot push thousands of strings into the review screen.
    issues = cap_diagnostics(issues)
    if not waiting:
        issues += _keep_totp_as_fields(session, rows)
    entries = vault_entries_for_import(session)
    revisions = classify_rows(rows, entries, _session_items(session))
    listed = waiting_items.waiting_set(session)
    for row in rows:
        row.target_waiting = bool(row.target_id) and str(row.target_id) in listed
    grouping = source is not None if conflicts is None else conflicts
    groups = build_conflict_groups(rows, entries, listed) if grouping else []
    del entries
    all_issues = tuple(cap_diagnostics(diagnostics) + issues)
    if groups:
        # The "different password; kept as a copy" notices are replaced by the group's own choice.
        grouped = {row.row for row in rows if row.group is not None}
        prefixes = tuple(t("importWorkflow.rowSameWebsiteAndUsername", number=number, first="\0").split("\0", 1)[0]
                         for number in grouped)
        all_issues = tuple(issue for issue in all_issues if not issue.startswith(prefixes))
    plan = ImportPlan(source, rows, _profile_generation(session), revisions, source.path if source else None, all_issues)
    plan.groups = groups
    for group in groups:
        plan._sync_group(group)
    plan.free_slots = free_item_slots(session)
    plan.item_limit = getattr(session, "item_limit", None) if plan.free_slots is not None else None
    plan.waiting_mode = bool(waiting) and plan.free_slots is not None
    plan.recompute_limits()
    if waiting:
        notice = _keep_totp_as_fields(session, rows, convert=False)
        if notice:
            plan.issues = (*plan.issues, *notice)
    return plan


def build_import_plan(session: Any, path: Path | str, *, password: str | None = None,
                      keyfile: bytes | Path | str | None = None, source_format: str | None = None,
                      column_mapping: Mapping[str, str] | None = None, waiting: bool = False) -> ImportPlan:
    """Load a file with the format importers and plan it; nothing is applied.

    Raises :class:`localvault.importers.ImportPasswordRequired` when an
    encrypted source is opened without ``password``/``keyfile``, the
    importer's :class:`ImportPasswordError` for a wrong password and
    :class:`ImportFormatError` for malformed input.
    """
    if not getattr(session, "is_unlocked", False):
        raise VaultLockedError(t("controller.vaultIsLocked"))
    path = Path(path)
    source = inspect_source(path, source_format=source_format)
    result: ImportResult = load_records(path, password=password, keyfile=keyfile, source_format=source.source_format,
                                        column_mapping=column_mapping)
    try:
        return plan_records(session, result.records, source=source, diagnostics=result.diagnostics, waiting=waiting)
    finally:
        result.records = []


preview_import = build_import_plan
create_import_plan = build_import_plan
stage_import = build_import_plan
