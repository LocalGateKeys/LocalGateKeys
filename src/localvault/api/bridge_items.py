"""Page calls for items, logins, typed items, documents, codes and the editor tools. Mixed into ``bridge.Api``."""
from __future__ import annotations

from typing import Any

from ..i18n import t
from .bridge_common import (
    _BACKUP_PASSWORD_LIMIT as _BACKUP_PASSWORD_LIMIT,
)
from .bridge_common import (  # noqa: F401 (re-exported: callers and tests use bridge.<name>)
    MAX_PASSWORD_LENGTH as MAX_PASSWORD_LENGTH,
)
from .bridge_common import (
    PageSecret as PageSecret,
)
from .bridge_common import (
    WindowOps as WindowOps,
)
from .bridge_common import (
    _dict as _dict,
)
from .bridge_common import (
    _ids as _ids,
)
from .bridge_common import (
    _int as _int,
)
from .bridge_common import (
    _NoDialogs as _NoDialogs,
)
from .bridge_common import (
    _nothing as _nothing,
)
from .bridge_common import (
    _optional_text as _optional_text,
)
from .bridge_common import (
    _ref as _ref,
)
from .bridge_common import (
    _secret as _secret,
)
from .bridge_common import (
    _text as _text,
)
from .bridge_core import _ApiCore
from .result import ApiError, fail, guarded, ok

MAX_BULK_ITEMS = 20_000  # the vault holds at most this many items


def _refs(value: Any) -> list[dict[str, str]]:
    """A list of item references for a bulk call: 1..MAX_BULK_ITEMS, no repeats."""
    if not isinstance(value, list) or not 0 < len(value) <= MAX_BULK_ITEMS:
        raise ApiError("invalid", t("bridge.invalidSelection"))
    refs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in value:
        ref = _ref(raw)
        key = (ref["source"], ref["id"])
        if key not in seen:
            seen.add(key)
            refs.append(ref)
    return refs


class _ItemCalls(_ApiCore):

    @guarded
    def items_list(self, filter_kind: Any = None, chip: Any = None, query: Any = "") -> dict[str, Any]:
        return ok(**self._home.items(_optional_text(filter_kind, "filter", 256), _optional_text(chip, "chip", 32),
                                     _text(query or "", "search", 512)))

    @guarded
    def items_sort_set(self, option: Any = None, favorites_first: Any = True) -> dict[str, Any]:
        return ok(**self._home.set_sort(option, favorites_first))

    @guarded
    def notes_formatting_get(self) -> dict[str, Any]:
        return ok(enabled=bool(getattr(self._controller.settings, "notes_show_formatting", True)))

    @guarded
    def notes_formatting_set(self, enabled: Any = True) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ApiError("invalid", t("bridge.invalid", name="formatting"))
        settings = self._controller.settings
        settings.notes_show_formatting = enabled
        try:
            settings.save()
        except OSError:
            pass  # kept until the app closes
        return ok(enabled=enabled)

    @guarded
    def quick_search(self, query: Any = "", kind: Any = "") -> dict[str, Any]:
        try:
            return ok(**self._home.quick_search(_text(query or "", "search", 512), _text(kind or "", "type", 32)))
        except ValueError as exc:
            raise ApiError("invalid", str(exc)) from exc

    @guarded
    def overview_get(self) -> dict[str, Any]:
        return ok(**self._home.overview())

    @guarded
    def overview_collapsed_set(self, collapsed: Any = False) -> dict[str, Any]:
        return ok(**self._home.set_overview_collapsed(collapsed))

    @guarded
    def codes_list(self) -> dict[str, Any]:
        return ok(**self._home.codes())

    @guarded
    def codes_collapsed_set(self, collapsed: Any = False) -> dict[str, Any]:
        return ok(**self._home.set_codes_collapsed(collapsed))

    # ----------------------------------------------------------------- items
    @guarded
    def item_detail(self, ref: Any) -> dict[str, Any]:
        ref = _ref(ref)
        detail = self._secrets.detail(ref)
        if detail.get("locked"):
            return ok(**detail)  # waits for Pro: metadata and the allowed actions only
        if ref.get("source") == "credential" and self._controller.is_unlocked():
            session = self._controller.session
            record = session.credential_detail(ref["id"])
            if record is not None:
                try:
                    detail["access"] = self._access.banner(session, record)
                finally:
                    record.clear()
            try:
                enabled = bool(self._autotype.settings_get().get("enabled"))
            except Exception:  # noqa: BLE001 - a damaged settings file reads as off
                enabled = False
            if enabled:
                actions = detail.get("actions")
                detail["actions"] = [*actions, "autotype"] if isinstance(actions, list) else ["autotype"]
        return ok(**detail)

    @guarded
    def item_reveal(self, ref: Any) -> dict[str, Any]:
        return ok(**self._secrets.reveal_password(_ref(ref)))

    @guarded
    def item_copy(self, ref: Any, field: Any) -> dict[str, Any]:
        return ok(**self._secrets.copy(_ref(ref), _text(field, "field", 16)))

    @guarded
    def item_totp(self, ref: Any) -> dict[str, Any]:
        return ok(**self._secrets.totp(_ref(ref)))

    @guarded
    def item_favorite(self, ref: Any, value: Any) -> dict[str, Any]:
        result = self._secrets.set_favorite(_ref(ref), bool(value))
        self._changed()
        return ok(**result)

    @guarded
    def item_trash(self, ref: Any) -> dict[str, Any]:
        result = self._secrets.trash(_ref(ref))
        self._changed()
        return ok(**result)

    @guarded
    def items_favorite(self, refs: Any, value: Any) -> dict[str, Any]:
        """Favorite or unfavorite many items with one vault save; per-item results in ``results``."""
        result = self._secrets.bulk_favorite(_refs(refs), bool(value))
        self._changed()
        return ok(**result)

    @guarded
    def items_trash(self, refs: Any) -> dict[str, Any]:
        """Move many items to Recently deleted after one question, with one vault save."""
        result = self._secrets.bulk_trash(_refs(refs))
        self._changed()
        return ok(**result)

    @guarded
    def item_use_free_place(self, ref: Any) -> dict[str, Any]:
        """"Use this item": an item waiting for Pro takes one of the free places left."""
        result = self._secrets.use_free_place(_ref(ref))
        self._changed()
        return ok(**result)

    @guarded
    def item_open_website(self, ref: Any) -> dict[str, Any]:
        return ok(**self._secrets.open_website(_ref(ref)))

    # ---------------------------------------------------------------- editor
    @guarded
    def login_new(self) -> dict[str, Any]:
        return ok(**self._editor.open_new())

    @guarded
    def login_open(self, ref: Any) -> dict[str, Any]:
        return ok(**self._editor.open(_ref(ref)))

    @guarded
    def login_update(self, draft_id: Any, changes: Any) -> dict[str, Any]:
        return ok(**self._editor.update(_text(draft_id, "editor", 64), _dict(changes, "changes")))

    @guarded
    def login_regenerate(self, draft_id: Any, chip: Any) -> dict[str, Any]:
        chip = _text(chip, "chip", 16)
        if chip not in ("Passphrase", "Random", "PIN"):
            raise ApiError("invalid", t("bridge.invalidChip"))
        return ok(**self._editor.regenerate(_text(draft_id, "editor", 64), chip))

    @guarded
    def login_save(self, draft_id: Any) -> dict[str, Any]:
        draft_id = _text(draft_id, "editor", 64)
        try:
            result = self._editor.save(draft_id)
        except ApiError as exc:
            if exc.code == "invalid":
                try:
                    view = self._editor.view(draft_id)
                except ApiError:
                    raise exc from None
                return {**fail(exc.code, exc.message), "view": view}
            raise
        self._changed()
        return ok(**result)

    @guarded
    def login_copy_password(self, draft_id: Any) -> dict[str, Any]:
        return ok(**self._editor.copy_password(_text(draft_id, "editor", 64)))

    @guarded
    def login_close(self, draft_id: Any) -> dict[str, Any]:
        self._editor.close(_text(draft_id, "editor", 64))
        return ok()

    # ----------------------------------------------------------------- tools
    @guarded
    def generator_get(self) -> dict[str, Any]:
        return ok(**self._generator.get())

    @guarded
    def generator_generate(self, options: Any = None) -> dict[str, Any]:
        return ok(**self._generator.generate(_dict(options or {}, "options")))

    @guarded
    def generator_username(self, style: Any = "word") -> dict[str, Any]:
        return ok(**self._generator.username(_text(style, "style", 16)))

    @guarded
    def generator_copy(self, value: Any) -> dict[str, Any]:
        return ok(**self._generator.copy(_text(value, "password", 4096)))

    # Recently generated passwords (contract 2026-12-01, G5): the list never carries values; reveal and copy
    # take one entry by id. Locked: the usual ``locked`` error. A duress session uses the duress vault's list.
    @guarded
    def generator_history(self) -> dict[str, Any]:
        return ok(**self._generator.history())

    @guarded
    def generator_history_reveal(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._generator.history_reveal(_text(entry_id, "id", 16)))

    @guarded
    def generator_history_copy(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._generator.history_copy(_text(entry_id, "id", 16)))

    @guarded
    def generator_history_delete(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._generator.history_delete(_text(entry_id, "id", 16)))

    @guarded
    def generator_history_clear(self) -> dict[str, Any]:
        return ok(**self._generator.history_clear())

    # ----------------------------------------------------------- typed items
    @guarded
    def typed_schema(self) -> dict[str, Any]:
        return ok(**self._typed.schema())

    @guarded
    def typed_detail(self, ref: Any) -> dict[str, Any]:
        return ok(**self._typed.detail(_ref(ref)))

    @guarded
    def typed_open(self, ref: Any) -> dict[str, Any]:
        return ok(**self._typed.open_edit(_ref(ref)))

    @guarded
    def typed_save(self, ref: Any, kind: Any, data: Any) -> dict[str, Any]:
        result = self._typed.save(None if ref is None else _ref(ref), _text(kind, "kind", 32), _dict(data, "item"))
        self._changed()
        return ok(**result)

    @guarded
    def typed_reveal(self, ref: Any, field: Any) -> dict[str, Any]:
        return ok(**self._typed.reveal(_ref(ref), _text(field, "field", 64)))

    @guarded
    def typed_wifi_qr(self, ref: Any) -> dict[str, Any]:
        return ok(**self._typed.wifi_qr(_ref(ref)))

    @guarded
    def typed_copy(self, ref: Any, field: Any) -> dict[str, Any]:
        return ok(**self._typed.copy(_ref(ref), _text(field, "field", 64)))

    # -------------------------------------------------------------- documents
    @guarded
    def doc_create(self, title: Any = "", description: Any = "") -> dict[str, Any]:
        result = self._documents.create(_text(title or "", "title", 512), _text(description or "", "description", 2048))
        self._changed()
        return ok(**result)

    @guarded
    def doc_replace(self, ref: Any) -> dict[str, Any]:
        result = self._documents.replace(_ref(ref))
        self._changed()
        return ok(**result)

    @guarded
    def doc_info(self, ref: Any) -> dict[str, Any]:
        return ok(**self._documents.info(_ref(ref)))

    @guarded
    def doc_preview(self, ref: Any) -> dict[str, Any]:
        return ok(**self._documents.preview(_ref(ref)))

    @guarded
    def doc_open(self, ref: Any) -> dict[str, Any]:
        return ok(**self._documents.open_externally(_ref(ref)))

    @guarded
    def doc_save_copy(self, ref: Any) -> dict[str, Any]:
        return ok(**self._documents.save_copy(_ref(ref)))

    # ------------------------------------------------------------------ trash
    @guarded
    def trash_list(self) -> dict[str, Any]:
        return ok(**self._trash.list())

    @guarded
    def trash_restore(self, ids: Any) -> dict[str, Any]:
        result = self._trash.restore(_ids(ids))
        self._changed()
        return ok(**result)

    @guarded
    def trash_purge(self, ids: Any) -> dict[str, Any]:
        result = self._trash.purge(_ids(ids))
        self._changed()
        return ok(**result)

    @guarded
    def trash_empty(self) -> dict[str, Any]:
        result = self._trash.empty()
        self._changed()
        return ok(**result)

    # ----------------------------------------------------------- login extras
    @guarded
    def history_list(self, ref: Any) -> dict[str, Any]:
        return ok(**self._extras.history(_ref(ref)))

    @guarded
    def history_copy(self, ref: Any, index: Any, changed_at: Any) -> dict[str, Any]:
        return ok(**self._extras.history_copy(_ref(ref), _int(index, "row"), _int(changed_at, "row")))

    @guarded
    def history_restore(self, ref: Any, index: Any, changed_at: Any) -> dict[str, Any]:
        result = self._extras.history_restore(_ref(ref), _int(index, "row"), _int(changed_at, "row"))
        self._changed()
        return ok(**result)

    @guarded
    def fields_get(self, ref: Any, reveal: Any = False) -> dict[str, Any]:
        return ok(**self._extras.custom_fields(_ref(ref), reveal=bool(reveal)))

    @guarded
    def fields_save(self, ref: Any, fields: Any, removed: Any = None) -> dict[str, Any]:
        if not isinstance(fields, list) or len(fields) > 50 or not all(isinstance(f, dict) for f in fields):
            raise ApiError("invalid", t("bridge.atMost50CustomFields"))
        removed = [] if removed is None else removed
        if not isinstance(removed, list) or len(removed) > 50:
            raise ApiError("invalid", t("bridge.invalidRemovedFields"))
        return ok(**self._extras.custom_fields_save(_ref(ref), fields,
                                                    removed=[_int(i, t("bridge.removedField")) for i in removed]))

    @guarded
    def ga_parse(self, text: Any, label: Any = "", origin: Any = "") -> dict[str, Any]:
        return ok(**self._extras.ga_parse(_text(text, "export", 65536), label=_text(label or "", "label", 512),
                                          origin=_text(origin or "", "origin", 2048)))

    @guarded
    def ga_apply(self, draft_id: Any, token: Any, index: Any) -> dict[str, Any]:
        return ok(**self._extras.ga_apply(_text(draft_id, "editor", 64), _text(token, "import", 64), _int(index, "account")))

    @guarded
    def qr_scan_image(self, draft_id: Any, image: Any) -> dict[str, Any]:
        return ok(**self._qr.scan_image(_text(draft_id, "editor", 64), _text(image, "image", 17 * 1024 * 1024)))

    @guarded
    def qr_scan_camera(self, draft_id: Any) -> dict[str, Any]:
        return ok(**self._qr.scan_camera(_text(draft_id, "editor", 64)))

    # The Scan sheet: a QR code without an open editor (picture file, pasted snip, dropped file or webcam).
    @guarded
    def qr_sheet_scan_image(self, image: Any, token: Any = None) -> dict[str, Any]:
        return ok(**self._qr.sheet_scan_image(_text(image, "image", 17 * 1024 * 1024),
                                              None if token is None else _text(token, "scan", 64)))

    @guarded
    def qr_sheet_scan_camera(self, token: Any = None) -> dict[str, Any]:
        return ok(**self._qr.sheet_scan_camera(None if token is None else _text(token, "scan", 64)))

    @guarded
    def qr_sheet_open(self, token: Any, index: Any, target: Any = None) -> dict[str, Any]:
        return ok(**self._qr_accounts.open(_text(token, "scan", 64), _int(index, "account"),
                                           None if not target else _text(target, "login", 128)))

    @guarded
    def qr_sheet_add(self, token: Any, choices: Any) -> dict[str, Any]:
        return ok(**self._qr_accounts.add(_text(token, "scan", 64), choices))

    @guarded
    def qr_sheet_discard(self, token: Any) -> dict[str, Any]:
        return ok(**self._qr_accounts.discard(_text(token, "scan", 64)))

    @guarded
    def qr_cancel(self) -> dict[str, Any]:
        return ok(**self._qr.cancel())

    @guarded
    def qr_switch_camera(self) -> dict[str, Any]:
        return ok(**self._qr.switch_camera())

    @guarded
    def health_report(self, filter_key: Any = None) -> dict[str, Any]:
        return ok(**self._health.report(_optional_text(filter_key, "filter", 16)))

    @guarded
    def health_scan(self, ids: Any = None) -> dict[str, Any]:
        return ok(**self._health.scan(None if ids is None else _ids(ids)))

    @guarded
    def health_cancel(self) -> dict[str, Any]:
        return ok(**self._health.cancel())

    @guarded
    def item_history_list(self, ref: Any) -> dict[str, Any]:
        return ok(**self._item_history.list(_ref(ref)))

    @guarded
    def item_history_diff(self, ref: Any, snapshot_id: Any, reveal: Any = False) -> dict[str, Any]:
        return ok(**self._item_history.diff(_ref(ref), _text(snapshot_id, "version", 64), reveal is True))

    @guarded
    def item_history_restore_field(self, ref: Any, snapshot_id: Any, field: Any) -> dict[str, Any]:
        result = self._item_history.restore_field(_ref(ref), _text(snapshot_id, "version", 64),
                                                  _text(field, "field", 512))
        self._changed()
        return ok(**result)

    @guarded
    def hygiene_scan(self) -> dict[str, Any]:
        return ok(**self._hygiene.scan())

    @guarded
    def hygiene_merge_preview(self, keeper_ref: Any, other_ref: Any) -> dict[str, Any]:
        return ok(**self._hygiene.merge_preview(_ref(keeper_ref), _ref(other_ref)))

    @guarded
    def hygiene_merge(self, keeper_ref: Any, other_ref: Any) -> dict[str, Any]:
        result = self._hygiene.merge(_ref(keeper_ref), _ref(other_ref))
        self._changed()
        return ok(**result)

    @guarded
    def hygiene_merge_all(self) -> dict[str, Any]:
        result = self._hygiene.merge_all()
        self._changed()
        return ok(**result)

    @guarded
    def hygiene_delete(self, refs: Any) -> dict[str, Any]:
        if not isinstance(refs, list) or not refs or len(refs) > 5000:
            raise ApiError("invalid", t("hygiene.none"))
        result = self._hygiene.delete([_ref(r) for r in refs])
        self._changed()
        return ok(**result)

    @guarded
    def hygiene_undo(self) -> dict[str, Any]:
        result = self._hygiene.undo()
        self._changed()
        return ok(**result)

    # ------------------------------------------------------------- connections
    @guarded
    def passkey_doctor_view(self) -> dict[str, Any]:
        return ok(**self._passkey_doctor.view())

    @guarded
    def passkey_doctor_status(self) -> dict[str, Any]:
        return ok(**self._passkey_doctor.status_line())

    @guarded
    def passkey_doctor_open_settings(self) -> dict[str, Any]:
        return ok(**self._passkey_doctor.open_settings())

    @guarded
    def secret_scan_choose_folder(self) -> dict[str, Any]:
        folder = self._dialogs.choose_folder(t("secret_scan.chooseFolder"))
        if not folder:
            raise ApiError("cancelled", t("error.noFolderChosen"))
        return ok(folder=str(folder))

    @guarded
    def secret_scan_start(self, roots: Any = None) -> dict[str, Any]:
        return ok(**self._secret_scan.start(roots))

    @guarded
    def secret_scan_cancel(self) -> dict[str, Any]:
        return ok(**self._secret_scan.cancel())

    @guarded
    def secret_scan_import(self, ids: Any) -> dict[str, Any]:
        return ok(**self._secret_scan.import_findings(_ids(ids)))

    @guarded
    def secret_scan_rewrite_preview(self, finding_id: Any) -> dict[str, Any]:
        return ok(**self._secret_scan.rewrite_preview(_text(finding_id, "finding", 32)))

    @guarded
    def secret_scan_rewrite_apply(self, finding_id: Any, token: Any) -> dict[str, Any]:
        return ok(**self._secret_scan.rewrite_apply(_text(finding_id, "finding", 32), _text(token, "token", 128)))

    @guarded
    def change_password_open(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._power.change_password_open(_text(entry_id, "id", 128)))

    @guarded
    def health_report_print(self, page: Any = "a4") -> dict[str, Any]:
        return ok(**self._power.health_print(_text(page, "page", 16)))

    # --------------------------------------------------------------- workspace
    @guarded
    def reminders_list(self) -> dict[str, Any]:
        return ok(**self._reminders.list())

    @guarded
    def reminders_complete(self, reminder_id: Any) -> dict[str, Any]:
        return ok(**self._reminders.complete(_text(reminder_id, "reminder", 128)))

    @guarded
    def reminders_snooze(self, reminder_id: Any) -> dict[str, Any]:
        return ok(**self._reminders.snooze(_text(reminder_id, "reminder", 128)))

    @guarded
    def activity_list(self) -> dict[str, Any]:
        return ok(**self._activity.list())

    @guarded
    def activity_verify(self) -> dict[str, Any]:
        return ok(**self._activity.verify())

    @guarded
    def activity_export(self) -> dict[str, Any]:
        return ok(**self._activity.export())

    @guarded
    def item_collections_get(self, ref: Any) -> dict[str, Any]:
        return ok(**self._item_collections.get(_ref(ref)))

    @guarded
    def item_collections_set(self, ref: Any, collection_ids: Any, revision: Any = None) -> dict[str, Any]:
        ids = _ids(collection_ids)
        if len(ids) > 64:
            raise ApiError("invalid", t("bridge.invalidSelection"))
        return ok(**self._item_collections.set(_ref(ref), ids, _optional_text(revision, "revision", 64)))

    @guarded
    def items_collections_move(self, refs: Any, collection_id: Any) -> dict[str, Any]:
        """Move many items to one collection with one vault save; per-item results in ``results``."""
        return ok(**self._item_collections.move(_refs(refs), _text(collection_id, "collection", 128)))

    @guarded
    def item_icon_get(self, ref: Any) -> dict[str, Any]:
        return ok(**self._item_icon.get(_ref(ref)))

    @guarded
    def item_icon_set(self, ref: Any, choice: Any) -> dict[str, Any]:
        item = _ref(ref)
        if choice is not None:
            shapes = {"image": ("data", 90_000), "logo": ("slug", 128), "glyph": ("name", 32)}
            kind = choice.get("type") if isinstance(choice, dict) else None
            if kind not in shapes or set(choice) != {"type", shapes[kind][0]}:
                raise ApiError("invalid", t("itemIcon.err.unknown"))
            field, limit = shapes[kind]
            choice = {"type": kind, field: _text(choice[field], field, limit)}
        return ok(**self._item_icon.set(item, choice))

    @guarded
    def catalog_status(self) -> dict[str, Any]:
        return ok(**self._catalog.status())

    @guarded
    def catalog_update(self) -> dict[str, Any]:
        return ok(**self._catalog.update())
