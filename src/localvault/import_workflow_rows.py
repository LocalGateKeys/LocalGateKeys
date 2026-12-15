"""Normalising and classifying imported rows (re-exported by import_workflow)."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .i18n import t
from .import_workflow_source import (
    _LOOPBACK_HOSTS,
    _MAX_FIELD_NAME,
    _MAX_FIELD_VALUE,
    _MAX_FIELDS,
    _MAX_TAG_LENGTH,
    _MAX_TAGS,
    _MAX_TITLE,
    _MAX_WEB_URLS,
    MASK,
    MAX_IMPORT_ROWS,
    MERGE_FIELDS,
    ImportWorkflowError,
)
from .importers import (
    ImportedRecord,
)
from .item_schema import (
    IDENTITY_FIELD_LIMITS,
    IDENTITY_MAX_TOTAL,
    MAX_NOTE_BODY,
    ItemSchemaError,
    validate_card_fields,
    validate_passkey_fields,
)
from .origin import OriginError, canonicalize_origin, normalize_url, origin_of
from .totp import TotpError, parse_otpauth_uri


# --------------------------------------------------------------------------- record normalisation
def canonical_origin_for(value: str) -> str:
    """Canonical origin for a URL; rejects embedded credentials.

    Raises only :class:`OriginError`: ``urlsplit`` signals malformed brackets
    (``https://[::1``) with a bare ``ValueError``.
    """
    text = str(value).strip()
    try:
        parsed = urlsplit(text)
        parsed.port  # noqa: B018 - an out-of-range or non-numeric port raises here
    except ValueError as exc:
        raise OriginError("Invalid IPv6 URL" if "[" in text or "]" in text else "URL is malformed") from exc
    if parsed.username or parsed.password:
        raise OriginError("URLs containing embedded credentials are unsupported")
    return canonicalize_origin(f"{parsed.scheme}://{parsed.netloc}")


def _web_url(value: str) -> tuple[str, bool]:
    """Return (canonical origin, upgraded-from-http) for a website URL, or ("", False).

    Bare hosts (``example.com/login``) get ``https://``; plain ``http://``
    sites are upgraded to ``https://`` because the vault only fills over
    HTTPS (loopback hosts keep HTTP).  Anything else (app links, ``ftp://``,
    malformed text) is not a website.
    """
    text = str(value).strip()
    if not text or any(ch.isspace() for ch in text) or len(text) > 2048:
        return "", False
    if "://" not in text:
        host = text.split("/", 1)[0]
        if "." not in host or host.startswith(".") or "@" in host:
            return "", False
        text = "https://" + text
    upgraded = False
    try:
        parts = urlsplit(text)
        if parts.username is not None or parts.password is not None:
            return "", False
        if parts.scheme.casefold() == "http" and (parts.hostname or "").casefold() not in _LOOPBACK_HOSTS:
            text = "https://" + text.split("://", 1)[1]
            upgraded = True
        return canonical_origin_for(origin_of(text)), upgraded
    except (ValueError, OriginError):
        return "", False


def _first_origin(record: ImportedRecord) -> str:
    for url in record.urls:
        origin, _upgraded = _web_url(url)
        if origin:
            return origin
    return ""


def _web_page(value: str, origin: str) -> str:
    """The full page address of an imported website URL, or "" when it is just the site.

    Same rules as ``_web_url`` (bare hosts get ``https://``, public ``http://``
    becomes ``https://``); the result is ``normalize_url`` (no fragment) and is
    kept only when it has a path or query beyond ``origin``.
    """
    text = str(value).strip()
    if "://" not in text:
        text = "https://" + text
    if text[:7].casefold() == "http://" and not origin.startswith("http://"):
        text = "https://" + text.split("://", 1)[1]
    try:
        page = normalize_url(text)
        if canonical_origin_for(origin_of(page)) != origin:
            return ""
    except (ValueError, OriginError):
        return ""
    return "" if page in (origin, origin + "/") else page


def _web_rows(record: ImportedRecord) -> tuple[str, list[dict[str, str]], list[str], bool]:
    """Split ``record.urls`` into (primary origin, URL rows, non-web URLs, any upgraded).

    Every website gives an ``exact_origin`` row (these come first, so
    ``urls[0]`` is the primary origin and matching is unchanged).  A URL with
    a page path also gives a ``starts_with`` row after them that keeps the
    full address; it matches only pages its own exact-origin row already
    matches, so autofill is neither broader nor narrower.
    """
    rows: list[dict[str, str]] = []
    pages: list[dict[str, str]] = []
    other: list[str] = []
    upgraded_any = False
    for url in record.urls:
        origin, upgraded = _web_url(url)
        if not origin:
            other.append(str(url))
            continue
        upgraded_any = upgraded_any or upgraded
        row = {"url": origin, "match": "exact_origin"}
        if row not in rows:
            rows.append(row)
        page = _web_page(url, origin)
        if page and {"url": page, "match": "starts_with"} not in pages:
            pages.append({"url": page, "match": "starts_with"})
    if len(rows) > _MAX_WEB_URLS:
        other.extend(row["url"] for row in rows[_MAX_WEB_URLS:])
        rows = rows[:_MAX_WEB_URLS]
    rows.extend(pages[:_MAX_WEB_URLS - len(rows)])
    return (rows[0]["url"] if rows else ""), rows, other, upgraded_any


def _add_field(record: ImportedRecord, name: str, value: str, *, hidden: bool = False) -> bool:
    if not value:
        return True
    # Kept whole: _fit_fields later splits a long value and moves fields past the limit into the notes.
    record.custom_fields.append({"name": name[:100], "value": value, "hidden": hidden})
    return True


def _fit_notes(record: ImportedRecord, number: int, issues: list[str], limit: int = MAX_NOTE_BODY) -> None:
    """Keep notes longer than the vault limit by moving the overflow into custom fields."""
    if len(record.notes) <= limit:
        return
    overflow = record.notes[limit:]
    record.notes = record.notes[:limit]
    part = 1
    while overflow and len(record.custom_fields) < _MAX_FIELDS:
        record.custom_fields.append({"name": f"Notes (continued {part})", "value": overflow[:_MAX_FIELD_VALUE],
                                     "hidden": False})
        overflow = overflow[_MAX_FIELD_VALUE:]
        part += 1
    if overflow:
        issues.append(t("importWorkflow.rowNotesAreLongerThan", number=number, v2=len(overflow)))


def _say(key: str, default: str, **params: Any) -> str:
    """A translated message, or the English default while the key is not in the catalog yet."""
    text = t(key, **params)
    return default.format(**params) if text == key else text


def _fit_fields(record: ImportedRecord, number: int, issues: list[str]) -> None:
    """Hold custom fields to the vault's item_schema limits (50 fields, 100-character names, 4,096-character values)
    without losing a value: a long value is split over numbered fields, and fields that do not fit move into
    the notes. Each case is reported."""
    if record.dropped_fields:
        issues.append(_say("importWorkflow.rowCustomFieldsDropped",
                           "Row {number}: {count} custom field(s) were too large or too many to import.",
                           number=number, count=record.dropped_fields))
        record.field_events["dropped"] = record.field_events.get("dropped", 0) + record.dropped_fields
        record.dropped_fields = 0
    clean: list[dict[str, Any]] = []
    spill: list[str] = []
    for field_value in record.custom_fields:
        name = str(field_value.get("name", ""))[:_MAX_FIELD_NAME]
        value = str(field_value.get("value", ""))
        parts = [value[i:i + _MAX_FIELD_VALUE] for i in range(0, len(value), _MAX_FIELD_VALUE)] or [""]
        if len(clean) + len(parts) <= _MAX_FIELDS:
            if len(parts) > 1:
                issues.append(_say("importWorkflow.rowCustomFieldSplit",
                                   "Row {number}: custom field \"{name}\" is longer than {limit} characters and "
                                   "was split over {count} fields.",
                                   number=number, name=name, limit=_MAX_FIELD_VALUE, count=len(parts)))
                record.field_events["split"] = record.field_events.get("split", 0) + 1
            for index, part in enumerate(parts):
                label = name if index == 0 else f"{name} (part {index + 1})"[:_MAX_FIELD_NAME]
                clean.append({**field_value, "name": label, "value": part})
        else:
            spill.append(f"{name}:\n{value}")
    record.custom_fields = clean
    if spill:
        issues.append(_say("importWorkflow.rowCustomFieldsMovedToNotes",
                           "Row {number}: {count} custom field(s) did not fit and were added to the notes.",
                           number=number, count=len(spill)))
        record.field_events["moved"] = record.field_events.get("moved", 0) + len(spill)
        record.notes = "\n\n".join(part for part in (record.notes, *spill) if part)
        _fit_notes(record, number, issues)


def _has_null(record: ImportedRecord) -> bool:
    values = [record.title, record.username, record.password, record.notes, record.totp_uri, record.folder,
              *record.urls, *record.identity.values(), *record.card.values()]
    for field_value in record.custom_fields:
        values.extend((str(field_value.get("name", "")), str(field_value.get("value", ""))))
    return any("\x00" in str(value) for value in values)


def _seconds(value: Any) -> int | None:
    """A source timestamp as Unix seconds (milliseconds are scaled down), or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    number = int(value)
    return number // 1000 if number > 10_000_000_000 else number


def _folder_tag(folder: str) -> str:
    text = " / ".join(part.strip() for part in str(folder).replace("\\", "/").split("/") if part.strip())
    return text[-_MAX_TAG_LENGTH:].strip()


def _clean_tags(tags: Iterable[str]) -> list[str]:
    result: list[str] = []
    for tag in tags:
        text = str(tag).strip()[:_MAX_TAG_LENGTH]
        if text and text not in result:
            result.append(text)
    return result[:_MAX_TAGS]


def _title(record: ImportedRecord, number: int, fallback: str = "") -> str:
    text = (record.title or fallback or record.username or record.url or f"Imported row {number}").strip()
    return text[:_MAX_TITLE] or f"Imported row {number}"


def totp_dict(uri: str) -> dict[str, Any] | None:
    """Vault ``totp`` mapping for an ``otpauth://`` URI, or ``None`` if invalid."""
    if not uri:
        return None
    try:
        parsed = parse_otpauth_uri(uri)
    except (TotpError, ValueError):
        return None
    return {"secret": parsed["secret"], "digits": int(parsed["digits"]), "period": int(parsed["period"]),
            "algorithm": str(parsed["algorithm"])}


def _login_as_note(record: ImportedRecord, number: int, *, title: str = "") -> ImportedRecord:
    """A secure note that keeps every value of a login (or a login copy)."""
    fields = []
    for index, url in enumerate(record.urls):
        fields.append({"name": "Website" if index == 0 else f"Website {index + 1}", "value": str(url),
                       "hidden": False})
    if record.username:
        fields.append({"name": "Username", "value": record.username, "hidden": False})
    if record.password:
        fields.append({"name": "Password", "value": record.password, "hidden": True})
    if record.totp_uri:
        fields.append({"name": "One-time password (otpauth)", "value": record.totp_uri,
                       "hidden": True})
    fields.extend(record.custom_fields)
    return ImportedRecord(kind="note", title=title or _title(record, number), notes=record.notes,
                          custom_fields=list(fields), folder=record.folder, favorite=record.favorite,
                          tags=record.tags, created=record.created, modified=record.modified,
                          source_row=record.source_row)


def _card_as_note(record: ImportedRecord, number: int) -> ImportedRecord:
    labels = (("cardholder", "Cardholder", False), ("number", "Card number", True), ("expiry", "Expiry", False),
              ("cvv", "Security code", True), ("pin", "PIN", True), ("brand", "Brand", False))
    fields = [{"name": label, "value": record.card[key], "hidden": hidden}
              for key, label, hidden in labels if record.card.get(key)]
    fields.extend(record.custom_fields)
    return ImportedRecord(kind="note", title=_title(record, number), notes=record.notes,
                          custom_fields=list(fields), folder=record.folder, favorite=record.favorite,
                          tags=record.tags, created=record.created, modified=record.modified,
                          source_row=record.source_row)


def card_payload(record: ImportedRecord) -> dict[str, Any]:
    """The validated vault ``card`` payload for a card record (raises ItemSchemaError)."""
    card = record.card
    expiry = card.get("expiry", "")
    month, _sep, year = expiry.partition("/")
    if len(year) == 4:
        expiry = f"{month}/{year[2:]}" if year.startswith("20") else expiry
    return validate_card_fields({
        "cardholder": card.get("cardholder", ""), "number": card.get("number", ""), "expiry": expiry,
        "cvv": card.get("cvv", ""), "pin": card.get("pin", ""), "notes": record.notes,
    })


_PASSKEY_KEYS = ("relying_party_id", "user_handle", "credential_id", "private_key", "algorithm", "user_name",
                 "user_display_name", "created")


def passkey_payload(record: ImportedRecord) -> dict[str, Any]:
    """The validated vault ``passkey`` payload for a passkey record (raises ItemSchemaError)."""
    values = {f["name"]: f["value"] for f in record.custom_fields if f.get("name") in _PASSKEY_KEYS}
    payload = validate_passkey_fields({**values, "notes": record.notes})
    payload.pop("template_id", None)
    return payload


def _companion(record: ImportedRecord, title: str, fields: list[dict[str, Any]], notes: str = "") -> ImportedRecord | None:
    """A secure note holding values a typed item cannot store (identity extras, card extras)."""
    if not fields and not notes:
        return None
    return ImportedRecord(kind="note", title=f"{title} (extra details)"[:_MAX_TITLE], notes=notes,
                          custom_fields=list(fields), folder=record.folder, tags=record.tags,
                          source_row=record.source_row)


def _item_digest(item: Mapping[str, Any]) -> str:
    payload = {"id": str(item.get("id", "")), "kind": str(item.get("kind", "")), "title": str(item.get("title", "")),
               "updated_at": int(item.get("updated_at", 0) or 0), "payload": item.get("payload", {})}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _target_digest(entry: Mapping[str, Any]) -> str:
    """Stable guard for a web credential without putting the password into diagnostics."""
    fields = {
        "id": str(entry.get("id", "")), "kind": str(entry.get("kind", "")),
        "origin": str(entry.get("scope", {}).get("origin", "")) if isinstance(entry.get("scope"), dict) else "",
        "username": str(entry.get("username", "")), "label": str(entry.get("label", "")),
        "password": str(entry.get("password", "")), "updated_at": int(entry.get("updated_at", 0) or 0),
    }
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _profile_generation(session: Any) -> str:
    value = getattr(session, "workspace_session_generation", None)
    if not isinstance(value, str) or not value:
        value = getattr(session, "profile_generation", None)
    if not isinstance(value, str) or not value:
        value = f"session:{id(session)}"
    return value


@dataclass
class ImportRowPlan:
    """One normalised record in a reviewed plan; secrets are never repr'd.

    ``kind`` is ``login`` (a website credential), ``note``, ``identity``,
    ``card`` or ``passkey``.  ``status`` is ``new``, ``duplicate`` (same data already
    present, or a repeat inside the import when ``target_id`` is ``None``) or
    ``conflict``.  ``web_urls`` are the login's URL rows; ``extra`` is a
    companion secure note for values the typed item cannot hold.
    """

    row: int
    kind: str
    record: ImportedRecord = field(repr=False)
    origin: str = ""
    status: str = "new"
    decision: str = "skip"
    target_id: str | None = None
    target_revision: str | None = None
    field_decisions: dict[str, str] = field(default_factory=dict)
    target_label: str = ""
    target_password_present: bool = False
    web_urls: list[dict[str, str]] = field(default_factory=list)
    extra: ImportedRecord | None = field(default=None, repr=False)
    limited: bool = False
    #: Free plan, items waiting for Pro (2026-12-01): the row is written and what it creates (or the waiting item it
    #: updates) waits for Pro. Set by ``ImportPlan.recompute_limits`` in waiting mode, where no row is ``limited``.
    waiting: bool = False
    #: The vault record this row matched is an item waiting for Pro (a replace or merge keeps it waiting).
    target_waiting: bool = False
    #: Free plan: the login's two-factor key could not be kept as a field, so it stays its key (Ruling B).
    totp_kept_as_is: bool = False
    #: Import conflicts (2026-11-21): the id of the login's conflict group, if any. With the group's ``pick``
    #: decision one row (``pick_role="carrier"``) writes the login and the others are ``"consumed"``.
    group: str | None = None
    pick_role: str = ""
    #: The decision the row had before it joined a group (restored when the group is decided row by row).
    legacy_decision: str = ""

    @property
    def modified(self) -> int | None:
        """When the source says this row's password last changed (Unix seconds), or None."""
        return _seconds(self.record.modified)

    @property
    def writes(self) -> bool:
        """The row writes a record when applied (a consumed row of a picked conflict group does not)."""
        return self.decision != "skip" and not self.limited and self.pick_role != "consumed"

    @property
    def new_items(self) -> int:
        """Live items this row's decision creates (the free plan slots it needs).

        Adds and keep-both copies create the record, plus a card's or
        identity's "extra details" note.  Replace and merge update an existing
        record and need a slot only for an extra details note they bring.
        """
        if self.decision == "skip":
            return 0
        if self.decision == "pick":
            return 1 if self.pick_role == "carrier" and not self.target_id else 0
        extra = 1 if self.extra is not None else 0
        if self.decision in {"add", "keep_both"}:
            return 1 + (extra if self.kind != "login" else 0)
        if self.kind != "login" and self.field_decisions.get("details") == "import":
            return extra
        return 0

    @property
    def state(self) -> str:
        """The decision as shown in the preview: ``limited`` when the free plan has no slot for it, ``waiting``
        when it is imported to wait for Pro (and is not skipped)."""
        if self.limited:
            return "limited"
        return "waiting" if self.waiting and self.decision != "skip" else self.decision

    @property
    def label(self) -> str:
        return self.record.title

    @property
    def title(self) -> str:
        return self.record.title

    @property
    def username(self) -> str:
        return self.record.username

    @property
    def password(self) -> str:
        return self.record.password

    @property
    def masked_password(self) -> str:
        return MASK if self.record.password else ""

    @property
    def password_mask(self) -> str:
        return self.masked_password

    @property
    def has_totp(self) -> bool:
        return bool(self.record.totp_uri)

    @property
    def in_import_duplicate(self) -> bool:
        return self.status == "duplicate" and self.target_id is None

    @property
    def changes(self) -> tuple[str, ...]:
        return tuple(sorted(key for key, value in self.field_decisions.items() if value == "import"))

    def review_view(self) -> dict[str, Any]:
        target_password = MASK if self.target_password_present else ""
        selected = {key: self.field_decisions.get(key) == "import" for key in MERGE_FIELDS}
        return {
            "row": self.row, "kind": self.kind, "label": self.label, "origin": self.origin, "username": self.username,
            "status": self.status, "decision": self.decision, "limited": self.limited, "state": self.state,
            "waiting": self.waiting and self.decision != "skip", "target_id": self.target_id,
            "password": self.masked_password, "target_password": target_password, "has_totp": self.has_totp,
            "folder": self.record.folder, "group": self.group, "modified": self.modified,
            "fields": {
                "label": {"source": self.label, "target": self.target_label, "selected": selected["label"]},
                "password": {"source": self.masked_password, "target": target_password, "selected": selected["password"]},
                "details": {"source": self._details_summary(), "target": "", "selected": selected["details"]},
            },
        }

    def _details_summary(self) -> str:
        parts = []
        if self.record.notes:
            parts.append("notes")
        if self.record.totp_uri:
            parts.append("one-time password")
        if self.record.custom_fields:
            parts.append(f"{len(self.record.custom_fields)} custom fields")
        if self.record.identity:
            parts.append(f"{len(self.record.identity)} identity fields")
        if self.record.card:
            parts.append("card details")
        if self.kind == "passkey":
            parts = ["passkey"]
        sites = sum(1 for row in self.web_urls if row.get("match") == "exact_origin")
        if sites > 1:
            parts.append(f"{sites} websites")
        if self.extra is not None:
            parts.append("extra details note")
        if self.record.tags:
            parts.append("tags")
        return ", ".join(parts)

    def __repr__(self) -> str:
        return (f"ImportRowPlan(row={self.row!r}, kind={self.kind!r}, label={self.label!r}, origin={self.origin!r}, "
                f"username={self.username!r}, status={self.status!r}, decision={self.decision!r})")


def normalise_records(records: Iterable[ImportedRecord]) -> tuple[list[ImportRowPlan], list[str]]:
    """Turn records into unclassified rows (all ``new``) plus diagnostics.

    Website logins keep ``kind="login"``; notes, identities and cards become
    catalog item rows.  Logins without a usable website or password, and
    cards that fail validation, become secure notes so no value is lost.  A
    repeated website account inside the import is ``duplicate``: skipped when
    identical, kept as a secure-note copy (``keep_both``) when it differs.
    """
    rows: list[ImportRowPlan] = []
    issues: list[str] = []
    seen: dict[tuple[str, str], tuple[int, str]] = {}
    upgraded_rows: list[int] = []
    for index, record in enumerate(records, 1):
        if not isinstance(record, ImportedRecord):
            raise ImportWorkflowError("Import sources must yield ImportedRecord objects")
        if len(rows) >= MAX_IMPORT_ROWS:
            raise ImportWorkflowError(t("importWorkflow.atMostRecordsPerImport", MAX_IMPORT_ROWS=MAX_IMPORT_ROWS))
        number = record.source_row if record.source_row is not None else index
        if _has_null(record):
            issues.append(t("importWorkflow.rowNullCharactersInFields", number=number))
            continue
        if record.folder:
            record.folder = record.folder.replace("\\", "/").strip("/ ")
        record.tags = _clean_tags(record.tags)
        _fit_fields(record, number, issues)
        if record.kind == "login":
            origin, web_rows, other_urls, upgraded = _web_rows(record)
            reason = ""
            if not origin:
                reason = "importWorkflow.rowLoginHasNoWebsite" if not record.urls else "importWorkflow.rowLoginHasNoUsableWebsite"
            elif not record.password:
                reason = "importWorkflow.rowLoginHasNoPassword"
            elif len(record.password) > 4096 or len(record.username) > 512:
                reason = "importWorkflow.rowPasswordOrUsernameIs"
            if reason == "importWorkflow.rowPasswordOrUsernameIs":
                issues.append(_say("importWorkflow.rowLoginTooLongKeptAsNote",
                                   "Row {number}: password or username is longer than the vault allows; "
                                   "kept as a secure note.", number=number))
            elif reason:
                issues.append(t(reason, number=number))
            if reason:
                note = _login_as_note(record, number)
                _fit_notes(note, number, issues)
                rows.append(ImportRowPlan(number, "note", note, decision="add"))
                continue
            if upgraded:
                upgraded_rows.append(number)
            for url in other_urls:
                # A URL with embedded credentials stays hidden like a password.
                hidden = "@" in url.split("://", 1)[-1].split("/", 1)[0]
                if not _add_field(record, "Other website or app", url, hidden=hidden):
                    issues.append(t("importWorkflow.rowTooManyCustomFields", number=number))
            if record.totp_uri and totp_dict(record.totp_uri) is None:
                issues.append(t("importWorkflow.rowOneTimePasswordSecret", number=number))
                _add_field(record, "One-time password (unrecognised)", record.totp_uri, hidden=True)
                record.totp_uri = ""
            folder_tag = _folder_tag(record.folder)
            if folder_tag:
                record.tags = _clean_tags([*record.tags, folder_tag])
            _fit_notes(record, number, issues)
            record.title = _title(record, number, origin)
            row = ImportRowPlan(number, "login", record, origin=origin, decision="add", web_urls=web_rows)
            key = (origin, record.username)
            if key in seen:
                first, password = seen[key]
                row.status = "duplicate"
                if password == record.password:
                    row.decision = "skip"
                    issues.append(t("importWorkflow.rowSameAccountAsRow", number=number, first=first))
                else:
                    row.decision = "keep_both"
                    issues.append(t("importWorkflow.rowSameWebsiteAndUsername", number=number, first=first))
            else:
                seen[key] = (number, record.password)
            rows.append(row)
            continue
        if record.kind == "card":
            if record.card:
                try:
                    card_payload(record)
                except ItemSchemaError as exc:
                    issues.append(t("importWorkflow.rowCardDetailsCouldNot", number=number, exc=exc))
                    note = _card_as_note(record, number)
                    _fit_notes(note, number, issues)
                    rows.append(ImportRowPlan(number, "note", note, decision="add"))
                    continue
                record.title = _title(record, number)
                row = ImportRowPlan(number, "card", record, decision="add")
                row.extra = _companion(record, record.title, record.custom_fields)
                record.custom_fields = []
                rows.append(row)
                continue
            record = _card_as_note(record, number)
        if record.kind == "passkey":
            try:
                passkey_payload(record)
            except ItemSchemaError as exc:
                issues.append(t("importWorkflow.rowPasskeyCouldNotBe", number=number, exc=exc))
                continue
            record.title = _title(record, number)
            rows.append(ImportRowPlan(number, "passkey", record, decision="add"))
            continue
        if record.kind == "identity":
            extra_fields: list[dict[str, Any]] = []
            kept: dict[str, str] = {}
            total = 0
            for field_name, value in record.identity.items():
                limit = IDENTITY_FIELD_LIMITS.get(field_name)
                if limit is None or len(value) > limit or total + len(value) > IDENTITY_MAX_TOTAL:
                    extra_fields.append({"name": field_name.replace("_", " ").capitalize(),
                                         "value": value, "hidden": False})
                    continue
                kept[field_name] = value
                total += len(value)
            if extra_fields:
                names = ", ".join(sorted({item["name"].casefold() for item in extra_fields}))
                issues.append(t("importWorkflow.rowIdentityValuesWithoutA", number=number, names=names))
            record.identity = kept
            record.title = _title(record, number)
            row = ImportRowPlan(number, "identity", record, decision="add")
            row.extra = _companion(record, record.title, extra_fields + record.custom_fields, record.notes)
            if row.extra is not None:
                _fit_notes(row.extra, number, issues)
            rows.append(row)
            continue
        if record.kind != "note":
            record = ImportedRecord(kind="note", title=record.title, notes=record.notes, custom_fields=record.custom_fields,
                                    folder=record.folder, favorite=record.favorite, tags=record.tags, created=record.created,
                                    modified=record.modified, source_row=record.source_row)
        _fit_notes(record, number, issues)
        record.title = _title(record, number)
        rows.append(ImportRowPlan(number, "note", record, decision="add"))
    for row in rows:
        # Notes built above (card and login conversions, companions) carry
        # values that were never fitted; the preview must only accept rows
        # that apply_import_plan can write.
        _fit_fields(row.record, row.row, issues)
        if row.extra is not None:
            _fit_fields(row.extra, row.row, issues)
    if upgraded_rows:
        shown = ", ".join(str(number) for number in upgraded_rows[:10]) + (" ..." if len(upgraded_rows) > 10 else "")
        issues.append(t("importWorkflow.loginsUsedPlainHttp", count=len(upgraded_rows), shown=shown))
    return rows, issues


def _passkey_key(payload: Any) -> tuple[str, str] | None:
    """(relying party, credential ID) of a passkey payload, or None when either is missing."""
    if not isinstance(payload, Mapping):
        return None
    rp_id = str(payload.get("relying_party_id", "") or "").strip().casefold()
    credential_id = str(payload.get("credential_id", "") or "")
    return (rp_id, credential_id) if rp_id and credential_id else None


def classify_rows(rows: Iterable[ImportRowPlan], entries: Iterable[Mapping[str, Any]],
                  items: Iterable[Mapping[str, Any]] = ()) -> dict[str, str]:
    """Set status/target against existing web credentials and catalog items; return target revisions."""
    existing = {(entry.get("scope", {}).get("origin"), entry.get("username")): entry
                for entry in entries if entry.get("kind") == "web" and isinstance(entry.get("scope"), dict)}
    catalog: dict[tuple[str, str], Mapping[str, Any]] = {}
    # Passkeys are matched by credential, never by title: two accounts on one
    # site share a title, and replacing the other account's key would lose it.
    passkeys: dict[tuple[str, str], Mapping[str, Any]] = {}
    for known in items:
        if str(known.get("kind")) == "passkey":
            key = _passkey_key(known.get("payload"))
            if key is not None:
                passkeys.setdefault(key, known)
            continue
        catalog.setdefault((str(known.get("kind")), str(known.get("title", "")).casefold()), known)
    revisions: dict[str, str] = {}
    for row in rows:
        if row.in_import_duplicate:
            continue
        if row.kind == "login":
            entry = existing.get((row.origin, row.username))
            if entry is None:
                continue
            row.target_id = str(entry["id"])
            row.target_revision = _target_digest(entry)
            row.target_label = str(entry.get("label", ""))
            row.target_password_present = bool(entry.get("password"))
            row.status = "duplicate" if entry.get("password") == row.password else "conflict"
        else:
            if row.kind == "passkey":
                try:
                    key = _passkey_key(passkey_payload(row.record))
                except ItemSchemaError:
                    key = None
                item = passkeys.get(key) if key is not None else None
            else:
                item = catalog.get((row.kind, row.record.title.casefold()))
            if item is None:
                continue
            raw_payload = item.get("payload")
            payload: Mapping[str, Any] = raw_payload if isinstance(raw_payload, dict) else {}
            if row.kind == "note":
                same = payload.get("body", "") == row.record.notes and (payload.get("fields") or []) == row.record.custom_fields
            elif row.kind == "card":
                try:
                    wanted = card_payload(row.record)
                except ItemSchemaError:
                    wanted = {}
                same = all(payload.get(key, "") == wanted.get(key, "") for key in ("number", "expiry", "cardholder"))
            elif row.kind == "passkey":
                try:
                    wanted = passkey_payload(row.record)
                except ItemSchemaError:
                    wanted = {}
                same = all(payload.get(key, "") == wanted.get(key, "")
                           for key in ("relying_party_id", "credential_id", "user_handle"))
            else:
                same = {k: v for k, v in payload.items() if k != "template_id"} == row.record.identity
            row.target_id = str(item["id"])
            row.target_revision = _item_digest(item)
            row.target_label = str(item.get("title", ""))
            row.status = "duplicate" if same else "conflict"
        row.decision = "skip"
        row.field_decisions = {"label": "keep", "password": "keep", "details": "keep"}
        revisions[row.target_id] = row.target_revision
    return revisions
