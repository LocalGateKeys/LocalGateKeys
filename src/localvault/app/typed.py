"""Typed items for the WebView UI: per-kind schema, detail, edit, save, reveal and copy.

Behaviour follows the Tk ``TypedItemEditor`` / ``typed_item_details``.
Protected
values never leave Python except through an explicit, re-authenticated
``reveal``. Bookmark URL/notes and identity fields are shown in the detail view
without re-auth, exactly as the Tk app does. A secure note's body is hidden: it
is shown, copied or opened for editing only after the master password.
"""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any, cast

from ..api.result import ApiError
from ..i18n import catalog, t
from ..item_schema import (
    CUSTOM_FIELD_KINDS,
    IDENTITY_FIELDS,
    MAX_CUSTOM_FIELD_NAME,
    MAX_CUSTOM_FIELD_VALUE,
    MAX_CUSTOM_FIELDS,
    PROTECTED_FIELDS_BY_KIND,
    ItemSchemaError,
)
from ..jwt_view import decode_jwt
from ..shell.overview_model import age_text
from ..totp import TotpError, generate_totp, normalize_secret, parse_otpauth_uri
from ..totp_lock import TotpLocked, TotpShareMulti
from ..vault import ItemLimitReached, ProFeatureRequired, VaultError
from .licence_view import pro_required
from .setting_links import clipboard_result
from .typed_schema import (
    IDENTITY_LABELS,
    KIND_LABELS,
    PURCHASE_LIKE,
    SECRET_FORM_HIDDEN_FIELDS,
    SECRET_KIND_CHOICES,
    SECRET_KIND_FIELDS,
    SECRET_KIND_NOTES,
    kind_title,
)

PARITY_PLAIN_KINDS = frozenset({"note", "bookmark", "identity"})
# Fields that stay editable in plain view but are hidden in the detail view behind the master password.
MASTER_HIDDEN_FIELDS = {"note": frozenset({"body"})}
REVEAL_SECONDS = 30
# Kinds whose payload holds a 2FA key (``totp``): entered as a setup key or otpauth:// link, shown as a live code.
TOTP_KINDS = frozenset({"app_login"})


def totp_from_text(text: str) -> dict[str, Any] | None:
    """A typed 2FA key as stored (the web login editor's ``totp_config``), or None when blank.

    Raises ``ApiError`` when the text is not a valid setup key or otpauth:// link.
    """
    text = str(text or "").strip()
    if not text:
        return None
    try:
        if text.lower().startswith("otpauth:"):
            parsed = parse_otpauth_uri(text)
            config: dict[str, Any] = {"secret": parsed["secret"], "algorithm": str(parsed["algorithm"]).upper(),
                                      "digits": int(parsed["digits"]), "period": int(parsed["period"])}
        else:
            config = {"secret": normalize_secret(text), "algorithm": "SHA1", "digits": 6, "period": 30}
        generate_totp(**config)  # validates the key, digits, period and algorithm
    except (TotpError, ValueError, TypeError, KeyError):
        raise ApiError("invalid", t("secrets.invalidSetupKey")) from None
    return config
# Custom fields (contract 2026-11-18 F5): every typed kind the editor creates or edits but documents and passkeys.
# Rows travel as ``{index, name, value, hidden}``; a hidden value is never sent to the page (``value`` None) and is
# released only through ``reveal``/``copy`` of ``custom:<index>``, behind the same re-authentication as the kind's
# other secrets (a note's: the master password, as its body).
FIELD_EDIT_KINDS = CUSTOM_FIELD_KINDS | {"note"}
CUSTOM_PREFIX = "custom:"
_CONTROL_TYPES = {"text": "text", "multiline": "multiline", "choice": "select", "bool": "checkbox"}

_SAFE_FIELDS: dict[str, tuple[tuple[str, str, str], ...]] = {
    "note": (("body", "typed.field.note.body", "multiline"),),
    "bookmark": (("url", "typed.field.bookmark.url", "text"), ("notes", "typed.field.bookmark.notes", "multiline")),
    "document": (("description", "typed.field.document.description", "text"),),
    "license": (
        ("product", "typed.field.license.product", "text"), ("vendor", "typed.field.license.vendor", "text"),
        ("license_value", "typed.field.license.license_value", "text"),
        ("purchase_date", "typed.field.license.purchase_date", "date"),
        ("expiration_date", "typed.field.license.expiration_date", "date"), ("notes", "typed.field.license.notes", "multiline"),
    ),
}
_PURCHASE_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("product", "typed.field.purchase.product", "text"), ("vendor", "typed.field.purchase.vendor", "text"), ("provider", "typed.field.purchase.provider", "text"),
    ("purchase_date", "typed.field.purchase.purchase_date", "date"),
    ("expiration_date", "typed.field.purchase.expiration_date", "date"),
    ("renewal_date", "typed.field.purchase.renewal_date", "date"),
    ("amount_minor", "typed.field.purchase.amount_minor", "number"), ("currency", "typed.field.purchase.currency", "text"),
    ("active", "typed.field.purchase.active", "checkbox"), ("notes", "typed.field.purchase.notes", "multiline"),
)
_KIND_NOTES = {
    **SECRET_KIND_NOTES,
    "bookmark": "typed.note.bookmark",
    "identity": "typed.note.identity",
    "document": "typed.note.document",
}


def _fields_for(kind: str, *, short: bool = False) -> list[dict[str, Any]]:
    """Field descriptors with labels in the active language (``short``: the detail view's label)."""
    protected = set(PROTECTED_FIELDS_BY_KIND.get(kind, ()))
    if kind in SECRET_KIND_FIELDS:
        rows = [(name, label, _CONTROL_TYPES.get(control, "text")) for name, label, control in SECRET_KIND_FIELDS[kind]]
        rows.append(("notes", "typed.field.notes", "multiline"))
        if kind == "card":
            rows.append(("billing_address_id", "typed.field.card.billing_address_id", "identity_ref"))
    elif kind == "identity":
        rows = [(name, IDENTITY_LABELS.get(name, name), "text") for name in sorted(IDENTITY_FIELDS)]
    elif kind in PURCHASE_LIKE:
        rows = list(_PURCHASE_FIELDS)
    else:
        rows = list(_SAFE_FIELDS.get(kind, ()))
    out = []
    for name, label, control in rows:
        text = t(label + ".short") if short and (label + ".short") in catalog() else t(label)
        field: dict[str, Any] = {
            "name": name, "label": text, "type": control,
            # Parity: note/bookmark/identity values are protected at rest but editable in plain view.
            "protected": name in protected and kind not in PARITY_PLAIN_KINDS,
        }
        if control == "select":
            field["options"] = list(SECRET_KIND_CHOICES.get(name, ()))
        out.append(field)
    return out


def _rows_for_page(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Custom field rows as the page sees them: a hidden value is never sent (``value`` None)."""
    rows = payload.get("fields") if isinstance(payload, dict) else None
    out = []
    for index, row in enumerate(rows if isinstance(rows, list) else []):
        if not isinstance(row, dict):
            continue
        hidden = row.get("hidden", False) is True
        out.append({"index": index, "name": str(row.get("name", "")),
                    "value": None if hidden else str(row.get("value", "")), "hidden": hidden})
    return out


class TypedService:
    def __init__(self, controller: Any, port: Any) -> None:
        from .secrets import SecretService

        self._controller = controller
        self._port = port
        self._auth = SecretService(controller, port)

    # ---------------------------------------------------------------- schema
    def schema(self) -> dict[str, Any]:
        return {"kinds": [{"kind": kind, "label": kind_title(kind), "fields": _fields_for(kind),
                           "new_title": t(f"typed.title.new.{kind}"), "edit_title": t(f"typed.title.edit.{kind}"),
                           "note": t(_KIND_NOTES[kind]) if kind in _KIND_NOTES else "",
                           "custom_fields": kind in FIELD_EDIT_KINDS}
                          for kind in KIND_LABELS],
                "custom_field_limits": {"rows": MAX_CUSTOM_FIELDS, "name": MAX_CUSTOM_FIELD_NAME,
                                        "value": MAX_CUSTOM_FIELD_VALUE}}

    # ---------------------------------------------------------------- helpers
    def _session(self) -> Any:
        if not self._controller.is_unlocked():
            raise ApiError("locked", t("typed.err.unlockFirst"))
        return self._controller.session

    @staticmethod
    def _typed_ref(ref: dict[str, Any]) -> str:
        if ref.get("source") != "typed":
            raise ApiError("invalid", t("typed.err.chooseTyped"))
        return ref["id"]

    def _item(self, session: Any, item_id: str, *, protected: bool) -> dict[str, Any]:
        from .secrets import refuse_travel_hidden, refuse_waiting

        refuse_travel_hidden(session, item_id)
        if protected:
            refuse_waiting(session, item_id)  # values, edit, Wi-Fi QR of an item waiting for Pro: refused (L4)
        item = session.item_service.get_item(item_id, include_protected=protected)
        if item is None:
            raise ApiError("not_found", t("typed.err.itemGone"))
        return item

    # ---------------------------------------------------------------- detail
    def detail(self, ref: dict[str, Any]) -> dict[str, Any]:
        session = self._session()
        item_id = self._typed_ref(ref)
        kind = None
        item = self._item(session, item_id, protected=False)
        kind = str(item.get("kind"))
        hidden = MASTER_HIDDEN_FIELDS.get(kind, frozenset())
        plain = (self._item(session, item_id, protected=True)
                 if kind in PARITY_PLAIN_KINDS or kind in FIELD_EDIT_KINDS else None)
        try:
            payload = ((plain if kind in PARITY_PLAIN_KINDS else None) or item).get("payload") or {}
            fields = []
            for field in _fields_for(kind, short=True):
                name = field["name"]
                if kind in TOTP_KINDS and name == "totp":
                    continue  # shown as the live code above the details (has_totp), as a web login's
                if name in hidden:
                    if payload.get(name):
                        fields.append({"name": name, "label": field["label"], "value": None,
                                       "protected": True, "present": True})
                elif field["protected"]:
                    present = bool(item["payload"].get(f"{name}_present") or item["payload"].get(name))
                    fields.append({"name": name, "label": field["label"], "value": None, "protected": True,
                                   "present": present})
                else:
                    value = payload.get(name)
                    if value in (None, ""):
                        continue
                    fields.append({"name": name, "label": field["label"],
                                   "value": value if isinstance(value, (bool, int, float)) else str(value),
                                   "protected": False, "present": True})
            result = {"kind": kind, "title": str(item.get("title") or "Untitled"),
                      "subtitle": self._subtitle(item, kind), "fields": fields,
                      "tags": [str(t) for t in item.get("tags") or []], "favorite": bool(item.get("favorite")),
                      "revision": item.get("revision")}
            if kind in TOTP_KINDS:
                result["has_totp"] = bool(item["payload"].get("totp_present"))
                if result["has_totp"]:
                    from ..totp_lock import locked_state

                    raw = plain if plain is not None else self._item(session, item_id, protected=True)
                    found = raw.get("payload") if isinstance(raw, dict) else None
                    raw_payload: dict[str, Any] = found if isinstance(found, dict) else {}
                    # 2FA lock: the page shows "2FA locked" with an Unlock button instead of a code.
                    result["totp_locked"] = locked_state(session, raw_payload.get("totp"))
                    governed_by = getattr(session, "totp_lock_collection", None)
                    cid = governed_by(raw) if governed_by is not None and isinstance(raw, dict) else None
                    if cid:
                        # Governed by a shared collection's 2FA lock (spec section 8): Unlock opens its prompt.
                        result["totp_lock_collection"] = cid
                        result["totp_lock_collection_name"] = session.totp_collection_name(cid)
                    if raw is not plain:
                        raw_payload.clear()
            if kind in FIELD_EDIT_KINDS:
                result["custom_fields"] = _rows_for_page((plain or {}).get("payload") or {})
            if kind == "document":
                try:
                    record = session.documents.attachment_for(item_id)
                    result["document"] = {"name": record.get("name"), "mime": record.get("mime_type"),
                                          "size": record.get("size")}
                except Exception as exc:  # noqa: BLE001 - shown as the Tk text does
                    result["document"] = {"error": f"Attachment unavailable: {exc}"}
            return result
        finally:
            if plain is not None:
                (plain.get("payload") or {}).clear()

    @staticmethod
    def _subtitle(item: dict[str, Any], kind: str) -> str:
        parts = [kind_title(kind)]
        updated = int(item.get("updated_at") or 0)
        if updated:
            parts.append(t("detail.updatedAgo", age=age_text(max(0.0, time.time() - updated))))
        return " · ".join(parts)

    # ------------------------------------------------------------------ edit
    def open_edit(self, ref: dict[str, Any]) -> dict[str, Any]:
        from .secrets import refuse_waiting

        session = self._session()
        item_id = self._typed_ref(ref)
        refuse_waiting(session, item_id)  # before any prompt: an item waiting for Pro is not edited (L4)
        if str(self._item(session, item_id, protected=False).get("kind")) in MASTER_HIDDEN_FIELDS:
            lease = self._controller.guard.lease()
            self._auth.reauthenticate(t("typed.confirmEditNote"), lease, allow_hello=False)
            self._controller.require_lease(lease)
        item = self._item(session, item_id, protected=True)
        try:
            kind = str(item.get("kind"))
            payload = item.get("payload") or {}
            schema = _fields_for(kind)
            values = {f["name"]: payload.get(f["name"]) for f in schema
                      if not f["protected"] and payload.get(f["name"]) not in (None, "")}
            present = {f["name"]: bool(payload.get(f["name"])) for f in schema if f["protected"]}
            result = {"kind": kind, "title": str(item.get("title") or ""), "tags": list(item.get("tags") or []),
                      "favorite": bool(item.get("favorite")), "collection_ids": list(item.get("collection_ids") or []),
                      "revision": item.get("revision"), "values": values, "protected_present": present}
            if kind in FIELD_EDIT_KINDS:
                result["custom_fields"] = _rows_for_page(payload)
            if kind in TOTP_KINDS:
                from ..totp_lock import is_sealed

                # A sealed key shows "2FA set up (locked)": kept unless replaced or removed (spec section 4).
                result["totp_sealed"] = is_sealed(payload.get("totp"))
            return result
        finally:
            (item.get("payload") or {}).clear()

    def save(self, ref: dict[str, Any] | None, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        session = self._session()
        if kind not in KIND_LABELS or kind == "document" and ref is None:
            raise ApiError("invalid", t("typed.err.chooseSupported"))
        title = str(data.get("title") or "").strip()
        if not title:
            raise ApiError("invalid", t("typed.err.titleEmpty"))
        if ref is not None:
            from .secrets import refuse_waiting

            refuse_waiting(session, self._typed_ref(ref))  # an item waiting for Pro is not edited (L4)
        lease = self._controller.guard.lease()
        self._controller.require_lease(lease)
        schema = {f["name"]: f for f in _fields_for(kind)}
        values = {k: v for k, v in dict(data.get("values") or {}).items() if k in schema and not schema[k]["protected"]}
        protected = {k: str(v) for k, v in dict(data.get("protected") or {}).items()
                     if k in schema and schema[k]["protected"] and v not in (None, "")}
        cleared = {k: "" for k in data.get("clear") or [] if k in schema and schema[k]["protected"]}
        payload = self._coerce(kind, {**values, **protected, **cleared}, creating=ref is None)
        if kind in TOTP_KINDS and "totp" in payload:
            # A setup key or otpauth:// link becomes the stored key; cleared ("") removes it.
            payload["totp"] = totp_from_text(payload["totp"])
            if payload["totp"] is None and ref is None:
                payload.pop("totp")
        metadata = {"favorite": bool(data.get("favorite")), "tags": [str(t) for t in data.get("tags") or []]}
        items = session.item_service
        custom = None
        if kind in FIELD_EDIT_KINDS and "custom_fields" in data:
            # Absent: the stored rows stay as they are (a save from elsewhere, such as a JWT expiry, never drops them).
            custom = self._custom_rows(session, ref, kind, data.get("custom_fields"),
                                       data.get("custom_fields_removed"), lease)
            if kind not in ("note", "bookmark"):
                payload["fields"] = custom
        try:
            if ref is None:
                item_id = self._create(items, kind, title, payload, metadata, custom)
            else:
                item_id = self._typed_ref(ref)
                current = self._item(session, item_id, protected=False)
                expected = data.get("revision")
                if isinstance(expected, bool) or not isinstance(expected, int):
                    # An update without the revision the page edited would overwrite blindly.
                    raise ApiError("changed", t("typed.err.changed"))
                if str(current.get("kind")) != kind:
                    raise ApiError("invalid", t("typed.err.typeFixed"))
                if kind in PURCHASE_LIKE and "amount_minor" not in payload and current.get("payload", {}).get("currency"):
                    raise ApiError("invalid", t("typed.err.amountKept"))
                if kind == "note":
                    ok = items.update_item(item_id, title=title, body=payload.get("body"), fields=custom,
                                           expected_revision=expected, **metadata)
                elif kind == "bookmark":
                    ok = items.update_item(item_id, title=title, url=payload.get("url"), notes=payload.get("notes"),
                                           fields=custom, expected_revision=expected, **metadata)
                else:
                    if kind in SECRET_FORM_HIDDEN_FIELDS:
                        payload = {k: v for k, v in payload.items() if k not in SECRET_FORM_HIDDEN_FIELDS[kind]}
                    ok = items.update_typed_item(item_id, payload=payload, title=title,
                                                 expected_revision=expected, **metadata)
                if not ok and session.item_service.get_item(item_id) is None:
                    raise ApiError("not_found", t("typed.err.itemGone"))
                # ok False with the item still there: nothing changed, which is a successful save.
        except ItemLimitReached as exc:
            self._port.show_upgrade(limit=exc.limit, message=str(exc), on_enter=lambda: None)
            raise ApiError("item_limit", str(exc)) from None
        except ProFeatureRequired as exc:
            raise pro_required(self._port, exc) from None
        except (ItemSchemaError, ValueError) as exc:
            raise ApiError("invalid", str(exc)) from None
        except (TotpLocked, TotpShareMulti):
            raise  # guarded answers totp_locked (with the collection) / totp_share_multi
        except VaultError as exc:
            message = str(exc)
            code = "changed" if "revision" in message.lower() or "changed" in message.lower() else "vault_error"
            raise ApiError(code, message) from None
        finally:
            payload.clear()
            protected.clear()
            if custom is not None:
                custom.clear()
        self._controller.touch()
        return {"ref": {"source": "typed", "id": item_id, "kind": kind}}

    def _custom_rows(self, session: Any, ref: dict[str, Any] | None, kind: str, rows: Any, removed: Any,
                     lease: Any) -> list[dict[str, Any]]:
        """The full custom field list a save writes, from the page's rows (the login editor's rule).

        A row sent with ``value: None`` keeps the stored value of its ``index`` (hidden values are
        write-only); every stored row must be sent with its index or listed in *removed*, so a page that
        never loaded the rows cannot wipe them.  Unticking Hidden on a kept hidden value would show it, so
        that asks for the same re-authentication as revealing it.
        """
        if not isinstance(rows, list) or len(rows) > MAX_CUSTOM_FIELDS or not all(isinstance(r, dict) for r in rows):
            raise ApiError("invalid", t("customFields.tooMany", max=MAX_CUSTOM_FIELDS))
        removed = [] if removed is None else removed
        if not isinstance(removed, list) or len(removed) > MAX_CUSTOM_FIELDS:
            raise ApiError("invalid", t("customFields.changed"))
        stored: list[tuple[str, bool]] = []
        if ref is not None:
            plain = self._item(session, self._typed_ref(ref), protected=True)
            try:
                for row in (plain.get("payload") or {}).get("fields") or []:
                    stored.append((str(row.get("value", "")), row.get("hidden", False) is True))
            finally:
                (plain.get("payload") or {}).clear()
        kept = {r.get("index") for r in rows if type(r.get("index")) is int}
        if set(range(len(stored))) - kept - {i for i in removed if type(i) is int}:
            stored.clear()
            raise ApiError("changed", t("customFields.changed"))
        merged: list[dict[str, Any]] = []
        unhides = False
        try:
            for row in rows:
                name = row.get("name")
                name = name.strip() if isinstance(name, str) else ""
                if not name:
                    raise ApiError("invalid", t("customFields.nameRequired"))
                if len(name) > MAX_CUSTOM_FIELD_NAME:
                    raise ApiError("invalid", t("customFields.nameTooLong", max=MAX_CUSTOM_FIELD_NAME))
                hidden = row.get("hidden", True) is True
                value = row.get("value")
                if value is None:
                    index = row.get("index")
                    if type(index) is not int or not 0 <= index < len(stored):
                        raise ApiError("changed", t("customFields.changed"))
                    value, was_hidden = stored[index]
                    unhides = unhides or (was_hidden and not hidden)
                elif not isinstance(value, str) or len(value) > MAX_CUSTOM_FIELD_VALUE:
                    raise ApiError("invalid", t("customFields.valueTooLong", max=MAX_CUSTOM_FIELD_VALUE))
                merged.append({"name": name, "value": value, "hidden": hidden})
        except ApiError:
            merged.clear()
            raise
        finally:
            stored.clear()
        if unhides:
            self._auth.reauthenticate(t("loginExtras.confirmToRevealHiddenFields"), lease,
                                      allow_hello=kind not in MASTER_HIDDEN_FIELDS)
            self._controller.require_lease(lease)
        return merged

    @staticmethod
    def _coerce(kind: str, payload: dict[str, Any], *, creating: bool = True) -> dict[str, Any]:
        out = dict(payload)
        if kind in PURCHASE_LIKE:
            amount = str(out.pop("amount_minor", "") or "").strip()
            currency = str(out.get("currency", "") or "").strip()
            if amount or currency:
                try:
                    out["amount_minor"] = int(amount or "0")
                except ValueError:
                    raise ApiError("invalid", t("typed.err.amountWhole")) from None
                out["currency"] = currency or "XXX"
            else:
                out.pop("currency", None)
            if "active" in out:
                out["active"] = bool(out["active"])
        if kind == "wifi" and "hidden" in out:
            out["hidden"] = bool(out["hidden"])
        if kind == "identity" and creating:
            # Updates keep blanks: the payload is merged, so "" is how a field is cleared.
            out = {k: v for k, v in out.items() if str(v).strip()}
        return out

    @staticmethod
    def _create(items: Any, kind: str, title: str, payload: dict[str, Any], metadata: dict[str, Any],
                custom: list[dict[str, Any]] | None = None) -> str:
        if kind == "note":
            return items.create_note(title, payload.get("body", ""), fields=custom, **metadata)
        if kind == "bookmark":
            return items.create_bookmark(title, payload.get("url", ""), notes=payload.get("notes", ""),
                                         fields=custom, **metadata)
        if kind == "license":
            return items.create_license(title, **payload, **metadata)
        return items.create_typed(kind, title, payload, **metadata)

    # --------------------------------------------------------- reveal/copy
    def _release(self, ref: dict[str, Any], field: str, verb: str) -> str:
        session = self._session()
        item_id = self._typed_ref(ref)
        from .secrets import refuse_waiting

        refuse_waiting(session, item_id)  # before any prompt: nothing of an item waiting for Pro is released (L4)
        item = self._item(session, item_id, protected=False)
        kind = str(item.get("kind"))
        schema = {f["name"]: f for f in _fields_for(kind)}
        if field.startswith(CUSTOM_PREFIX):
            return self._release_custom(session, item_id, kind, field, verb)
        if field in MASTER_HIDDEN_FIELDS.get(kind, ()):
            lease = self._controller.guard.lease()
            self._auth.reauthenticate(t("typed.confirmRevealNote" if verb == "reveal" else "typed.confirmCopyNote"), lease, allow_hello=False)
            self._controller.require_lease(lease)
            plain = self._item(session, item_id, protected=True)
            try:
                return str((plain.get("payload") or {}).get(field) or "")
            finally:
                (plain.get("payload") or {}).clear()
        if field not in schema or not schema[field]["protected"] or (kind in TOTP_KINDS and field == "totp"):
            # A 2FA key is never released as text: its code is shown and copied (item_totp / item_copy "totp").
            raise ApiError("invalid", t("typed.err.unsupportedField"))
        lease = self._controller.guard.lease()
        self._auth.reauthenticate(t("typed.confirmRevealField" if verb == "reveal" else "typed.confirmCopyField", field=field), lease, allow_hello=True)
        self._controller.require_lease(lease)
        intent = f"user-selected protected field {verb}"
        try:
            if kind == "license":
                getter = session.item_service.reveal_license_value if verb == "reveal" else session.item_service.copy_license_value
                return getter(item_id, intent=f"user-selected license {verb}")
            getter = session.item_service.reveal_secret if verb == "reveal" else session.item_service.copy_secret
            return getter(item_id, field, intent=intent)
        except (VaultError, ItemSchemaError, ValueError) as exc:
            raise ApiError("vault_error", str(exc)) from None

    def _release_custom(self, session: Any, item_id: str, kind: str, field: str, verb: str) -> str:
        """One custom field's value (``custom:<index>``); a hidden one only after re-authentication."""
        index_text = field[len(CUSTOM_PREFIX):]
        if kind not in FIELD_EDIT_KINDS or not index_text.isascii() or not index_text.isdigit():
            raise ApiError("invalid", t("typed.err.unsupportedField"))
        index = int(index_text)

        def row() -> tuple[str, str, bool]:
            plain = self._item(session, item_id, protected=True)
            try:
                rows = (plain.get("payload") or {}).get("fields") or []
                if not 0 <= index < len(rows):
                    raise ApiError("changed", t("customFields.changed"))
                found = rows[index]
                return str(found.get("name", "")), str(found.get("value", "")), found.get("hidden", False) is True
            finally:
                (plain.get("payload") or {}).clear()

        name, _unused, hidden = row()
        if hidden:
            lease = self._controller.guard.lease()
            if kind in MASTER_HIDDEN_FIELDS:  # a note: the master password, as for its body
                self._auth.reauthenticate(t("typed.confirmRevealNote" if verb == "reveal" else "typed.confirmCopyNote"),
                                          lease, allow_hello=False)
            else:
                self._auth.reauthenticate(t("typed.confirmRevealField" if verb == "reveal" else "typed.confirmCopyField",
                                            field=name), lease, allow_hello=True)
            self._controller.require_lease(lease)
        again, value, _hidden = row()
        if again != name:
            raise ApiError("changed", t("customFields.changed"))
        return value

    def reveal(self, ref: dict[str, Any], field: str) -> dict[str, Any]:
        value = self._release(ref, field, "reveal")
        self._controller.touch()
        result: dict[str, Any] = {"value": value, "mask_after": REVEAL_SECONDS}
        token = self._token_block(ref, field, value)
        if token is not None:
            result["token"] = token
        return result

    def _token_block(self, ref: dict[str, Any], field: str, value: str) -> dict[str, Any] | None:
        """Read-only decode of a revealed API-key value that is a JWT. Only reached after a successful reveal."""
        if field not in ("key", "secret"):
            return None
        item = self._item(self._session(), self._typed_ref(ref), protected=False)
        if item.get("kind") != "api_key":
            return None
        info = decode_jwt(value)
        if info is None:
            return None

        def text(claim: Any) -> str:
            return claim[:200] if isinstance(claim, str) else ""

        def when(stamp: int | None, fmt: str = "%Y-%m-%d %H:%M") -> str:
            # A date the platform cannot format is dropped; it must never stop the reveal.
            try:
                return "" if stamp is None else datetime.fromtimestamp(stamp).astimezone().strftime(fmt)
            except (OSError, OverflowError, ValueError):
                return ""

        audience = info.claims.get("aud")
        audiences = [text(a) for a in audience] if isinstance(audience, list) else [text(audience)]
        has_expires = bool((item.get("payload") or {}).get("expires"))
        return {"alg": info.alg or "", "typ": text(info.header.get("typ")), "iss": text(info.claims.get("iss")),
                "sub": text(info.claims.get("sub")), "aud": [a for a in audiences if a][:10],
                "iat": when(info.issued), "nbf": when(info.not_before), "exp": when(info.expires),
                "expired": info.expired(int(time.time())),
                "set_expiry_date": "" if has_expires else when(info.expires, "%Y-%m-%d")}

    def wifi_qr(self, ref: dict[str, Any]) -> dict[str, Any]:
        """PNG QR for a Wi-Fi item, released through the same gate as revealing its password."""
        import base64
        import io

        import segno

        from ..wifi_qr import wifi_qr_text

        session = self._session()
        from .secrets import refuse_waiting

        refuse_waiting(session, self._typed_ref(ref))  # no Wi-Fi QR for an item waiting for Pro (L4)
        item = self._item(session, self._typed_ref(ref), protected=False)
        if item.get("kind") != "wifi":
            raise ApiError("invalid", t("typed.err.unsupportedField"))
        payload = item.get("payload") or {}
        security = str(payload.get("security") or "wpa2")
        ssid = str(payload.get("ssid") or "")
        hidden = bool(payload.get("hidden"))
        if wifi_qr_text(ssid, "", security, hidden) is None:
            raise ApiError("not_supported", t("detail.wifi.enterprise_no_qr"))
        password = self._release(ref, "password", "reveal") if security != "none" else ""
        text = wifi_qr_text(ssid, password, security, hidden)
        out = io.BytesIO()
        segno.make(cast(str, text), error="m", micro=False, boost_error=False).save(out, kind="png", scale=6, border=4)
        self._controller.touch()
        return {"png_data_url": "data:image/png;base64," + base64.b64encode(out.getvalue()).decode("ascii"),
                "ssid": ssid}

    def copy(self, ref: dict[str, Any], field: str) -> dict[str, Any]:
        value = self._release(ref, field, "copy")
        self._controller.clipboard.copy(value)
        self._controller.touch()
        label = t("customFields.field") if field.startswith(CUSTOM_PREFIX) else field.replace('_', ' ').capitalize()
        return clipboard_result(f"{label} copied.", self._controller.clipboard)
