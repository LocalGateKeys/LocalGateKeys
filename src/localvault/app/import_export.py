"""Import and export for the WebView UI.

The pure helpers moved here from ``feature_ui`` (re-exported there), plus the
services the bridge calls. Every path comes from a Python dialog; passwords
are used for one call and dropped; review rows are masked.
"""
from __future__ import annotations

from typing import Any

from ..export import EXPORT_FORMATS
from ..i18n import t
from ..importers.chrome import MAPPING_TARGETS
from ..secret_text import SecretText, as_secret, secrets_match
from .ui_port import confirm_action

EXPORT_MIN_PASSWORD = 12
_MAPPING_NONE = "importExport.notImported"
_MAPPING_LABELS = {
    "title": "importSheet.colName", "url": "typed.identity.website", "username": "loginEditor.username", "password": "typed.field.wifi.password", "notes": "typed.field.purchase.notes",
    "totp": "importExport.oneTimePassword", "folder": "importExport.folderCollection", "favorite": "typedEditor.favorite",
}


def import_decision_for(status: str, mode: str) -> str:
    """Map a toolbar choice onto the decision the plan accepts for ``status``."""
    if mode == "skip":
        return "skip"
    if mode == "keep_both":
        return "skip" if status == "new" else "keep_both"
    if status == "new":
        return "add"
    if status == "conflict":
        return "merge" if mode == "merge" else "replace"
    return "skip"


def import_mapping_defaults(source: Any) -> dict[str, str]:
    """``{target: column}`` for the column-mapping step, prefilled from the guess."""
    guessed = {}
    for pair in getattr(source, "mapping", ()) or ():
        target, _sep, column = str(pair).partition(":")
        guessed[target] = column
    return {target: guessed.get(target, "") for target in MAPPING_TARGETS}


def _log_after_import(exc: BaseException) -> None:
    try:
        from ..error_log import log_exception

        log_exception("import-report", exc)
    except Exception:  # noqa: BLE001, S110 - logging must not fail a finished import
        pass


def import_summary_text(plan: Any, written: int) -> str:
    counts = plan.summary()
    lines = [t("importExport.recordsWritten", count=written),
             t("importExport.countsSummary", add=counts.get('add', 0), replace=counts.get('replace', 0),
               merge=counts.get('merge', 0), keepBoth=counts.get('keep_both', 0), skip=counts.get('skip', 0),
               total=counts.get('total', 0))]
    if counts.get("limited") or counts.get("waiting"):
        note = plan.limit_note() if callable(getattr(plan, "limit_note", None)) else ""
        lines.append(f"{note}." if note else t("importExport.rowsNeedPro", count=counts.get('limited', 0)))
    if counts.get("skipped_rows"):
        lines.append(t("importExport.sourceRowsUnreadable", count=counts['skipped_rows']))
    conflicts = conflict_report_line(getattr(plan, "conflict_stats", None))
    if conflicts:
        lines.append(conflicts)
    diagnostics = tuple(getattr(plan, "diagnostics", ()) or ())
    if diagnostics:
        lines.append("")
        lines.append(t("importExport.diagnosticsHeading"))
        lines.extend(f"• {line}" for line in diagnostics[:40])
        if len(diagnostics) > 40:
            lines.append(t("importExport.diagnosticsMore", count=len(diagnostics) - 40))
    return "\n".join(lines)


def _secret_length(value: str | SecretText | None) -> int:
    if isinstance(value, SecretText):
        return value.char_count
    return len(value or "")


def export_request_issue(export_format: str, password: str | SecretText,
                         confirm_password: str | SecretText) -> str | None:
    """Validate the export form; ``None`` means the request can proceed."""
    if export_format not in EXPORT_FORMATS:
        return t("importExport.chooseAnExportFormat")
    if export_format != "kdbx":
        return None
    if _secret_length(password) < EXPORT_MIN_PASSWORD:
        return t("importExport.kdbxPasswordMin", min=EXPORT_MIN_PASSWORD)
    if not secrets_match(password or "", confirm_password or ""):
        return t("importExport.theKdbxPasswordsDoNot")
    return None


def _kdbx_password(password: str | SecretText) -> str:
    """The KDBX writer needs a ``str``; it is made from the wipeable buffer at the last moment."""
    secret, owned = as_secret(password)
    try:
        return secret.buffer.decode("utf-8")
    finally:
        if owned:
            secret.wipe()


def export_summary_text(summary: Any) -> str:
    lines = [t("importExport.exportRecordsWritten", count=summary.count, path=summary.path),
             t("importExport.exportFormat", label=getattr(summary, 'label', summary.format))]
    if getattr(summary, "skipped", 0):
        lines.append(t("importExport.exportSkipped", count=summary.skipped))
    if getattr(summary, "encrypted", False):
        lines.append(t("importExport.theFileIsEncryptedWith"))
    else:
        lines.append(t("importExport.theFileIsPlainText"))
    for warning in getattr(summary, "warnings", ()) or ():
        lines.append(str(warning))
    lines.extend(coverage_lines(getattr(summary, "left_out", None) or {}, getattr(summary, "partial", None) or {},
                                done=True))
    return "\n".join(lines)


def coverage_lines(left_out: dict[str, int], partial: dict[str, int], done: bool = False) -> list[str]:
    """One line per item kind the export leaves out or carries only partly (documents: details, no file).
    ``done`` words them for the result shown after the export; otherwise for the check before it."""
    from .catalog import kind_label

    left_key, part_key = (("importExport.coverageLeftOutDone", "importExport.coveragePartialDone") if done
                          else ("importExport.coverageLeftOut", "importExport.coveragePartial"))
    from ..export import TOTP_LOCKED_LEFT_OUT, TRAVEL_LEFT_OUT

    def line(kind: str, count: int) -> str:
        if kind == TRAVEL_LEFT_OUT:
            return t("travel.exportLeftOut", count=count)
        if kind == TOTP_LOCKED_LEFT_OUT:
            return t("totpLock.leftOut", count=count)
        return t(left_key, kind=kind_label(kind), count=count)

    lines = [line(kind, count) for kind, count in sorted(left_out.items()) if count > 0]
    lines += [t(part_key, kind=kind_label(kind), count=count)
              for kind, count in sorted(partial.items()) if count > 0]
    return lines


# ---------------------------------------------------------------- services
import secrets as _secrets  # noqa: E402
import threading as _threading  # noqa: E402
from pathlib import Path as _Path  # noqa: E402

from ..api.result import ApiError  # noqa: E402

IMPORT_SUBTITLE = ("importExport.recordsLocalOnlyNothingIs")
EXPORT_INTRO = ("importExport.writesACopyOfEvery")


# Reader messages that only make sense to a developer (they stay frozen in the shared import vectors, so the
# page shows a plain sentence instead and the exact reason goes to the error log; audit M9).
_TECHNICAL_IMPORT_KEYS = (
    "bitwarden.invalidJson", "bitwarden.decryptedExportIsNotValid", "bitwarden.expectedABitwardenJsonExport",
    "bitwarden.expectedABitwardenJsonExport2", "bitwarden.bitwardenEncryptionStringIsMalformed",
    "bitwarden.encryptedExportKdfParametersAre", "onepassword.exportDataIsNotValid",
    "protonpass.dataJsonIsEncryptedOr", "protonpass.protonPassDataJsonIs2", "detect.theFileLooksLikeJson",
    "detect.unsupportedJsonDocument",
)


def _import_unavailable(exc: BaseException, label: str | None = None) -> ApiError:
    """The page's error for an import file that could not be read: plain words for a technical reason."""
    text = str(exc)
    if text and any(text == t(key) for key in _TECHNICAL_IMPORT_KEYS):
        _log_after_import(exc)
        message = t("importExport.fileNotReadable", label=label) if label else t("importExport.fileNotReadableAny")
        return ApiError("import_unavailable", message, error_log=True)
    return ApiError("import_unavailable", text)


def _session_lease(controller: Any) -> tuple[Any, Any]:
    if not controller.is_unlocked():
        raise ApiError("locked", t("error.lockedProfile"))
    lease = controller.guard.lease()
    controller.require_lease(lease)
    return controller.session, lease


def _summary_line(plan: Any) -> str:
    counts = plan.summary()
    note = plan.limit_note()
    return (t("importExport.planSummary", add=counts['add'], replace=counts['replace'], merge=counts['merge'],
              keepBoth=counts.get('keep_both', 0), skip=counts['skip'], total=counts['total'])
            + (t("importExport.unreadableRows", count=counts['skipped_rows']) if counts.get("skipped_rows") else "")
            + (f" · {note}" if note else ""))


_REVIEW_WORDS = {"importExport.status": ("new", "duplicate", "conflict"),
                 "importExport.decision": ("add", "replace", "merge", "keep_both", "skip")}


def _label(prefix: str, value: str) -> str:
    """The review table's status or decision in the app language; an unknown value is shown as it is."""
    return t(f"{prefix}.{value}") if value in _REVIEW_WORDS[prefix] else value


def _review_row(row: Any, kind_label: Any) -> dict[str, Any]:
    """One review table row. A row that waits for Pro keeps its decision picker (it is imported) and shows the lock."""
    waiting = bool(getattr(row, "waiting", False)) and row.decision != "skip"
    if getattr(row, "limited", False):
        decision = t("importExport.needsPro")
    else:
        decision = _label("importExport.decision", row.decision)
    view = {"row": row.row, "name": row.label, "website": row.origin, "username": row.username,
            "kind": kind_label("web" if row.kind == "login" else row.kind),
            "status": _label("importExport.status", row.status), "decision": decision}
    if waiting:
        view["waiting"] = True
        view["state"] = t("importExport.waitsForPro")
    return view


def _conflict_groups(plan: Any) -> list[dict[str, Any]]:
    views = plan.conflict_views() if callable(getattr(plan, "conflict_views", None)) else []
    for view in views:
        for option in view["options"]:
            option["sources"] = [t("importConflicts.yourVault") if source == "vault"
                                 else t("importConflicts.thisFile") if source == "import" else source
                                 for source in option["sources"]]
    return views


def conflict_report_line(stats: Any) -> str:
    """"N logins: kept the password you chose, M other passwords saved in history" (empty when N is 0)."""
    logins = int((stats or {}).get("logins", 0) or 0)
    if not logins:
        return ""
    return t("importConflicts.reportLine", count=logins, history=int(stats.get("history", 0) or 0))


class ImportService:
    def __init__(self, controller: Any, port: Any, dialogs: Any, bus: Any) -> None:
        self._controller = controller
        self._port = port
        self._dialogs = dialogs
        self._bus = bus
        self._pending: dict[str, dict[str, Any]] = {}
        self._lock = _threading.Lock()
        from ..import_report import UndoStore

        self._undo = UndoStore()  # whole-import undo records: memory only, dropped on lock
        controller.on_lock.append(self._drop_all)
        controller.on_lock.append(self._undo.clear)

    def _drop_all(self) -> None:
        with self._lock:
            pending, self._pending = self._pending, {}
        for entry in pending.values():
            entry["cancel"].set()
            plan = entry.get("plan")
            if plan is not None:
                try:
                    plan.cancel()
                except Exception:  # noqa: BLE001, S110
                    pass

    def _entry(self, handle: str) -> dict[str, Any]:
        entry = self._pending.get(str(handle))
        if entry is None:
            raise ApiError("expired", t("importExport.thisImportWasClosedStart"))
        return entry

    def open(self) -> dict[str, Any]:
        from ..import_workflow import ImportWorkflowError, inspect_source
        from ..importers import ImporterError
        from ..vault import VaultError

        _session_lease(self._controller)
        path = self._dialogs.open_file(t("importSheet.titleStart"))
        if not path:
            raise ApiError("cancelled", t("recovery.noFileWasChosen"))
        try:
            source = inspect_source(_Path(path))
        except (ImporterError, ImportWorkflowError, VaultError, OSError, ValueError) as exc:
            raise _import_unavailable(exc) from None
        handle = _secrets.token_urlsafe(12)
        with self._lock:
            self._pending[handle] = {"path": _Path(path), "source": source, "plan": None,
                                     "cancel": _threading.Event(), "applying": False}
        mapping = None
        if source.is_csv and source.unmapped:
            defaults = import_mapping_defaults(source)
            mapping = {"subtitle": (t("importExport.pickColumns", label=source.label, columns=len(source.fields), rows=source.row_count)),
                       "targets": [{"key": target, "label": t(_MAPPING_LABELS[target]) if target in _MAPPING_LABELS else target.title(),
                                    "value": defaults.get(target) or ""} for target in MAPPING_TARGETS],
                       "columns": list(source.fields), "none": t(_MAPPING_NONE),
                       "unmapped": t("importExport.notRecognisedAutomatically") + ", ".join(source.unmapped)}
        return {"handle": handle, "label": source.label, "needs_password": bool(source.needs_password),
                "password_text": t("importExport.sourceEncrypted", label=source.label), "mapping": mapping}

    def plan(self, handle: str, password: str | None, mapping: dict[str, str] | None) -> dict[str, Any]:
        from ..import_workflow import ImportWorkflowError, build_import_plan
        from ..importers import (
            ImporterError,
            ImportFormatError,
            ImportPasswordError,
            ImportPasswordRequired,
        )
        from ..session_guard import StaleSession
        from ..vault import VaultError

        session, lease = _session_lease(self._controller)
        entry = self._entry(handle)
        source = entry["source"]
        column_mapping = None
        if mapping is not None:
            column_mapping = {k: v for k, v in mapping.items() if v and k in MAPPING_TARGETS}
            if "password" not in column_mapping and "notes" not in column_mapping:
                raise ApiError("invalid", t("importExport.chooseThePasswordColumnOr"))
            if len(set(column_mapping.values())) != len(column_mapping):
                raise ApiError("invalid", t("importExport.eachCsvColumnCanFeed"))
            if any(v not in source.fields for v in column_mapping.values()):
                raise ApiError("invalid", t("importExport.chooseColumnsFromThisFile"))
        try:
            # waiting=True: on the free plan rows beyond the free places are imported to wait for Pro (2026-12-01).
            plan = build_import_plan(session, entry["path"], password=password or None,
                                     source_format=source.source_format, column_mapping=column_mapping, waiting=True)
        except ImportPasswordRequired:
            raise ApiError("password_required", t("importExport.enterThePasswordThatOpens")) from None
        except ImportPasswordError as exc:
            raise ApiError("wrong_password", t("importExport.tryPasswordAgain", error=exc)) from None
        except StaleSession:
            raise ApiError("session_changed", t("importExport.sessionChangedOrExpiredImport")) from None
        except (ImportFormatError, ImporterError, ImportWorkflowError, VaultError, OSError, ValueError) as exc:
            raise _import_unavailable(exc, source.label) from None
        finally:
            password = ""
        with self._lock:
            still_open = self._pending.get(str(handle)) is entry
            if still_open:
                entry["plan"] = plan
        if not still_open:
            plan.cancel()  # the import was closed while this plan was built: drop it now
            raise ApiError("expired", t("importExport.thisImportWasClosedStart"))
        self._controller.require_lease(lease)
        return self.review(handle)

    def review(self, handle: str) -> dict[str, Any]:
        from .catalog import kind_label

        entry = self._entry(handle)
        plan = entry["plan"]
        if plan is None:
            raise ApiError("invalid", t("importExport.prepareTheImportFirst"))
        source = entry["source"]
        return {
            "handle": handle,
            "subtitle": t(IMPORT_SUBTITLE, label=source.label, count=len(plan.rows)),
            # Rows of a conflict group are decided in the conflicts panel, not in the table (spec 2026-11-21).
            "rows": [_review_row(r, kind_label) for r in plan.rows if getattr(r, "group", None) is None],
            "conflicts": _conflict_groups(plan),
            "summary": _summary_line(plan), "diagnostics": list(plan.diagnostics or ()),
            "applying": entry["applying"],
            # Rows the free plan leaves out: the page says so plainly before anything is written (audit M14).
            "limited": sum(1 for r in plan.rows if getattr(r, "limited", False)),
            # Rows imported to wait for Pro (free plan): written, shown with the lock and "Waits for Pro" (L9).
            "waiting": plan.waiting_count() if callable(getattr(plan, "waiting_count", None)) else 0,
        }

    def decide(self, handle: str, rows: list[int], mode: str) -> dict[str, Any]:
        from ..import_workflow import ImportWorkflowError

        if mode not in {"skip", "apply", "merge", "keep_both"}:
            raise ApiError("invalid", t("importExport.unknownDecision"))
        entry = self._entry(handle)
        plan = entry["plan"]
        if plan is None or entry["applying"]:
            raise ApiError("invalid", t("importExport.thisImportCannotBeChanged"))
        wanted = {int(r) for r in rows}
        for row in plan.rows:
            if row.row in wanted:
                try:
                    plan.set_decision(row, import_decision_for(row.status, mode))
                except ImportWorkflowError:
                    continue
        return self.review(handle)

    def decide_all(self, handle: str, action: str) -> dict[str, Any]:
        presets = {"add-new": ("add", ("new",)), "replace-conflicts": ("replace", ("conflict",)),
                   "skip-all": ("skip", None)}
        if action not in presets:
            raise ApiError("invalid", t("importExport.unknownDecision"))
        entry = self._entry(handle)
        plan = entry["plan"]
        if plan is None or entry["applying"]:
            raise ApiError("invalid", t("importExport.thisImportCannotBeChanged"))
        decision, statuses = presets[action]
        plan.set_all(decision, statuses=statuses)
        return self.review(handle)

    def _open_plan(self, handle: str) -> Any:
        entry = self._entry(handle)
        plan = entry["plan"]
        if plan is None or entry["applying"]:
            raise ApiError("invalid", t("importExport.thisImportCannotBeChanged"))
        return plan

    def conflicts(self, handle: str) -> dict[str, Any]:
        """The conflict groups of a review: same site and username, different passwords (masked)."""
        return {"handle": handle, "groups": _conflict_groups(self._open_plan(handle))}

    def decide_group(self, handle: str, group: str, decision: str, option: int | None) -> dict[str, Any]:
        """One decision for a conflict group: ``pick`` (with the option), ``keep_both`` or ``skip``."""
        from ..import_workflow import ImportWorkflowError

        plan = self._open_plan(handle)
        try:
            plan.set_group_decision(group, decision, option)
        except ImportWorkflowError as exc:
            raise ApiError("invalid", str(exc) or t("importExport.unknownDecision")) from None
        return self.review(handle)

    def use_newest(self, handle: str) -> dict[str, Any]:
        """"Use newest for all": every conflict group back to its newest password."""
        self._open_plan(handle).use_newest()
        return self.review(handle)

    def reveal(self, handle: str, group: str, option: int) -> dict[str, Any]:
        """One option's password for the Show toggle (on request only; never logged)."""
        from ..import_workflow import ImportWorkflowError

        plan = self._open_plan(handle)
        try:
            return {"password": plan.reveal(group, option)}
        except ImportWorkflowError as exc:
            raise ApiError("invalid", str(exc)) from None

    def _upgrade(self, limit: Any) -> None:
        self._port.show_upgrade(limit=limit.limit, message=str(limit), on_enter=lambda: None)

    def apply(self, handle: str) -> dict[str, Any]:
        from ..import_workflow import ImportCancelled, ImportWorkflowError, item_limit_cause
        from ..importers import ImporterError
        from ..session_guard import StaleSession
        from ..vault import VaultError
        from .transfer_controller import notify_item_limit

        session, lease = _session_lease(self._controller)
        entry = self._entry(handle)
        plan = entry["plan"]
        if plan is None or entry["applying"]:
            raise ApiError("invalid", t("importExport.thisImportCannotBeApplied"))
        count = sum(bool(getattr(r, "writes", r.decision != "skip" and not r.limited)) for r in plan.rows)
        limited = plan.summary()["limited"]
        if not count and limited:
            notify_item_limit(self._upgrade, plan.limit_summary())
            raise ApiError("item_limit", plan.limit_note() or t("importExport.theFreePlanIsFull"))
        if not count:
            raise ApiError("nothing_selected", t("importExport.chooseAddReplaceOrMerge"))
        extra = t("importExport.limitedExtra", count=limited) if limited else ""
        if plan.summary().get("waiting"):
            # Rows that wait for Pro are written too: no "item_limit" refusal, the confirm says which wait (L9).
            extra = f" {plan.limit_note()}."
        if not self._port.confirm(t("importExport.applyImport"), t("importExport.writeRecords", count=count, extra=extra)):
            raise ApiError("cancelled", t("error.cancelled"))
        self._controller.require_lease(lease)
        with self._lock:
            if self._pending.get(str(handle)) is not entry or entry["cancel"].is_set():
                raise ApiError("import_cancelled", t("importExport.importCancelledNothingWasWritten"))
            entry["applying"] = True
        self._bus.emit("import.progress", {"handle": handle, "text": t("importExport.importingYouCanCancelUntil")})
        from ..import_report import build_report, census, landed, prepare_undo, row_facts

        try:
            # Inside the try: a malformed row or a vault read error here must not leave the import "applying".
            facts = row_facts(plan)
            before, changed_entries, changed_items = prepare_undo(session, facts)
            plan.review()
            written = plan.apply(session, cancel=lambda: entry["cancel"].is_set()
                                 or not self._controller.guard.valid(lease))
        except ImportCancelled:
            self.close(handle)
            raise ApiError("import_cancelled", t("importExport.importCancelledNothingWasWritten")) from None
        except Exception as exc:  # noqa: BLE001 - mapped below; never leaks a traceback
            limit = item_limit_cause(exc)
            if limit is not None:
                self._upgrade(limit)
                raise ApiError("item_limit", str(limit)) from None
            if isinstance(exc, StaleSession):
                raise ApiError("session_changed", t("importExport.sessionChangedOrExpiredImport")) from None
            if isinstance(exc, (ImportWorkflowError, ImporterError, VaultError, OSError, ValueError)):
                raise ApiError("import_failed", str(exc) or t("importExport.importFailed")) from None
            raise ApiError("import_failed", t("importExport.importFailed")) from None
        finally:
            entry["applying"] = False
            self._bus.emit("import.progress", {"handle": handle, "text": ""})
        # The records are committed: a failure in the report or undo bookkeeping below must not tell the user
        # the import failed (live test 2026-11-15: "Import failed" while the record had been saved).
        status = t("importExport.importedRecords", count=written)
        try:
            text = import_summary_text(plan, written)
            limits = plan.limit_summary()
            arrived = landed(before, census(session))
            notes = plan.report_notes() if hasattr(plan, "report_notes") else tuple(plan.diagnostics or ())
            report = build_report(facts, arrived, written, notes, entry["source"].label,
                                  plan.summary().get("skipped_rows", 0),
                                  waiting=len(getattr(plan, "waiting_ids", ()) or ()))
            undo = self._undo.add(_undo_scope(session), arrived, changed_entries, changed_items,
                                  written=getattr(plan, "written", None))
            report["undo"] = undo.token if (arrived or changed_entries or changed_items) else None
            report["conflicts"] = conflict_report_line(getattr(plan, "conflict_stats", None))
        except Exception as exc:  # noqa: BLE001 - logged; the import itself succeeded
            _log_after_import(exc)
            self.close(handle)
            self._controller.touch()
            self._bus.emit("items.changed", {})
            return {"title": t("importExport.importComplete"), "message": status, "status": status}
        self.close(handle)
        self._controller.touch()
        self._bus.emit("items.changed", {})
        try:
            notify_item_limit(self._upgrade, limits)
        except Exception as exc:  # noqa: BLE001
            _log_after_import(exc)
        return {"title": t("importExport.importComplete"), "message": text, "status": status, "report": report}

    def undo(self, token: str) -> dict[str, Any]:
        """Take a whole import back: what it added goes to the Trash, what it changed gets its old values."""
        from ..import_report import UndoError, undo_import
        from ..session_guard import StaleSession
        from ..vault import VaultError

        session, lease = _session_lease(self._controller)
        try:
            record = self._undo.take(token, _undo_scope(session))
        except UndoError as exc:
            raise ApiError("expired", str(exc)) from None
        if not confirm_action(self._port, t("switchReport.undoTitle"), t("switchReport.undoConfirm"), confirm_label=t("confirm.undoImport"), cancel_label=t("common.cancel")):
            raise ApiError("cancelled", t("error.cancelled"))
        self._controller.require_lease(lease)
        try:
            result = undo_import(session, record)
        except UndoError as exc:
            raise ApiError("expired", str(exc)) from None
        except StaleSession:
            raise ApiError("session_changed", t("importExport.sessionChangedOrExpiredImport")) from None
        except (VaultError, OSError, ValueError) as exc:
            raise ApiError("undo_failed", str(exc) or t("switchReport.undoFailed")) from None
        finally:
            self._undo.drop(token)
        self._controller.touch()
        self._bus.emit("items.changed", {})
        message = t("switchReport.undoDone", trashed=result["trashed"], restored=result["restored"])
        if result["missed"]:
            message += "\n" + t("switchReport.undoMissed", names=", ".join(result["missed"][:20]))
        return {"message": message, **result}

    def cancel(self, handle: str) -> dict[str, Any]:
        with self._lock:
            entry = self._pending.get(str(handle))
            applying = entry is not None and entry["applying"]
            if applying and entry is not None:
                entry["cancel"].set()
        if applying:
            return {"text": t("importExport.cancelling")}
        self.close(handle)
        return {}

    def close(self, handle: str) -> dict[str, Any]:
        with self._lock:
            entry = self._pending.pop(str(handle), None)
        if entry is not None:
            entry["cancel"].set()
            plan = entry.get("plan")
            if plan is not None:
                try:
                    plan.cancel()
                except Exception:  # noqa: BLE001, S110
                    pass
        return {}


CXF_KINDS = frozenset({"web", "desktop", "note", "passkey"})
CXF_RELEASE_INTENT = "user-selected CXF export of passkeys"


class PasskeyReleaseDeclined(PermissionError):
    """The user declined to let passkey private keys leave the vault for a CXF export."""


def _undo_scope(session: Any) -> str:
    """Undo records belong to this unlocked session object (a relock or another profile is a new one)."""
    return f"{id(session)}:{getattr(session, 'path', '')}"


class ExportService:
    def __init__(self, controller: Any, port: Any, dialogs: Any) -> None:
        from .secrets import SecretService

        self._controller = controller
        self._port = port
        self._dialogs = dialogs
        self._auth = SecretService(controller, port)

    @staticmethod
    def formats(fmt: str = "kdbx", include_totp: bool = False) -> dict[str, Any]:
        from ..export import ExportWarning

        return {"intro": t(EXPORT_INTRO),
                # The password-protected KDBX file first: it is the recommended choice (audit H6).
                "formats": [{"key": k, "label": t(v), "recommended": k == "kdbx", "protected": k == "kdbx"}
                            for k, v in sorted(EXPORT_FORMATS.items(), key=lambda kv: kv[0] != "kdbx")],
                "warnings": list(ExportWarning.for_format(fmt, include_totp=include_totp))
                if fmt in EXPORT_FORMATS else [],
                "min_password": EXPORT_MIN_PASSWORD}

    def coverage(self) -> dict[str, Any]:
        """What an export of the whole vault leaves out or carries only partly, per item kind (counts only)."""
        from ..export import export_coverage

        session, _lease = _session_lease(self._controller)
        counts = export_coverage(session)
        return {"left_out": counts["left_out"], "partial": counts["partial"],
                "lines": coverage_lines(counts["left_out"], counts["partial"])}

    def items(self) -> dict[str, Any]:
        """The items a CXF export can hold (logins, notes, passkeys): ids, titles and kinds only, no secrets."""
        from ..travel import hidden_id_set
        from .catalog import _summary_title, kind_label

        session, _lease = _session_lease(self._controller)
        hidden = hidden_id_set(session)
        rows = [{"id": str(summary.id), "title": _summary_title(summary) or t("secrets.thisItem"),
                 "kind": kind_label(str(summary.kind))}
                for summary in session.item_service.all_metadata_summaries()
                if str(summary.kind) in CXF_KINDS and str(summary.id) not in hidden]
        rows.sort(key=lambda row: row["title"].casefold())
        return {"items": rows}

    def _passkey_release(self, session: Any, lease: Any) -> Any:
        """Release passkey private keys for a CXF export through the protected-field path.

        Runs after the master-password re-authentication of :meth:`export`, under the same lease, and asks the
        user once more because these keys sign in as them; declining raises :class:`PasskeyReleaseDeclined`."""
        def release(item_ids: list[str]) -> dict[str, str]:
            self._controller.require_lease(lease)
            if not self._port.confirm(t("importExport.cxfReleasePasskeys"), t("importExport.cxfReleasePasskeysText")):
                raise PasskeyReleaseDeclined()
            self._controller.require_lease(lease)
            # A passkey waiting for Pro is exported too (L4: export is always allowed).
            return {item_id: session.item_service.reveal_secret(item_id, "private_key", intent=CXF_RELEASE_INTENT,
                                                                allow_locked=True)
                    for item_id in item_ids}
        return release

    def export(self, fmt: str, include_totp: bool, password: str | SecretText,
               confirm: str | SecretText, ids: list[str] | None = None) -> dict[str, Any]:
        """Export the vault. The KDBX password may be a ``SecretText`` (the bridge passes one and wipes it);
        it becomes a ``str`` only inside the KDBX writer call, which needs one. A CXF export writes only
        ``ids`` (the items the user selected)."""
        from ..export import EXPORT_SUFFIXES, ExportError, ExportWarning, export_records
        from ..session_guard import StaleSession
        from ..vault import VaultError

        session, lease = _session_lease(self._controller)
        try:
            issue = export_request_issue(fmt, password, confirm)
            if issue:
                raise ApiError("invalid", issue)
            if fmt == "cxf":
                # Travel mode: hidden items are never exported, however the ids were chosen (finding W-L8).
                from ..travel import hidden_id_set

                hidden = hidden_id_set(session)
                ids = [str(item_id) for item_id in ids or () if str(item_id) not in hidden]
            if fmt == "cxf" and not ids:
                raise ApiError("invalid", t("export.cxfChooseItems"))
            # Every format writes every secret (a KDBX password protects the file, not this vault), so the
            # master password is asked each time: no Windows Hello, no routine grace window.
            self._auth.reauthenticate(t("importExport.confirmToExportPasswords"), lease, allow_hello=False)
            self._controller.require_lease(lease)
            suffix = EXPORT_SUFFIXES[fmt]
            target = self._dialogs.save_file(t("importExport.saveExportAs"), f"localgatekeys-export{suffix}")
            if not target:
                raise ApiError("cancelled", t("recovery.noFileWasChosen"))
            path = _Path(target)
            if path.suffix.lower() != suffix:
                path = path.with_suffix(suffix)
            # The save dialog's overwrite question covered the name the user typed, not one with a new suffix.
            overwrite = path == _Path(target)
            warnings = "\n\n".join(ExportWarning.for_format(fmt, include_totp=include_totp))
            if fmt != "cxf":
                gaps = self.coverage()["lines"]
                if gaps:
                    warnings += "\n\n" + "\n".join(gaps)
            # An unprotected file gets a red "Export unprotected file" button, never a plain Allow.
            if not confirm_action(self._port, t("importExport.exportNow"),
                                  warnings + "\n\n" + t("importExport.writeFileQuestion", name=path.name),
                                  confirm_label=t("confirm.export" if fmt == "kdbx" else "confirm.exportUnprotected"),
                                  cancel_label=t("common.cancel"), danger=fmt != "kdbx"):
                raise ApiError("cancelled", t("error.cancelled"))
            self._controller.require_lease(lease)
            extra: dict[str, Any] = {}
            if fmt == "cxf":
                extra = {"ids": list(ids or ()), "release_private_keys": self._passkey_release(session, lease)}
            try:
                summary = export_records(session, path, fmt, include_totp=include_totp,
                                         password=_kdbx_password(password) if fmt == "kdbx" else None,
                                         overwrite=overwrite, **extra)
            except PasskeyReleaseDeclined:
                raise ApiError("cancelled", t("importExport.cxfReleaseDeclined")) from None
            except (ExportError, StaleSession, VaultError, OSError, ValueError) as exc:
                raise ApiError("export_failed", str(exc) or t("importExport.exportFailed")) from None
        finally:
            password = confirm = ""
        self._controller.touch()
        return {"title": t("importExport.exportComplete"), "message": export_summary_text(summary),
                "status": t("importExport.exportedRecords", count=summary.count)}
