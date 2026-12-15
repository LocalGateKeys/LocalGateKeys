"""NordPass CSV importer (*Settings > Export items*).

Columns: ``name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,
zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields``.
``type`` is ``password``, ``note``, ``credit_card``, ``identity`` or ``folder`` (a folder row, skipped).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import (
    UNNAMED_FIELD,
    ImportedRecord,
    ImportResult,
    add_custom_field,
    card_expiry,
    enforce_record_limit,
    totp_uri_from_secret,
)
from ._source import (
    decode_text,
    keep_extra_columns,
    normalize_header,
    pick,
    read_csv_table,
    read_source_bytes,
)

NORDPASS_KEYS = frozenset({"name", "url", "additional urls", "username", "password", "note", "folder", "type"})
_IDENTITY_FIELDS = (("full_name", "Full name"), ("email", "Email"), ("phone_number", "Phone"),
                    ("address1", "Address line 1"), ("address2", "Address line 2"), ("city", "City"),
                    ("state", "State"), ("zipcode", "ZIP code"), ("country", "Country"))


def is_nordpass_header(header: list[str]) -> bool:
    return NORDPASS_KEYS <= {normalize_header(cell) for cell in header}


def _text(value: Any) -> str:
    return "" if value is None or isinstance(value, (dict, list)) else str(value)


def _json_list(text: str) -> list[Any] | None:
    if not text.startswith("["):
        return None
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, list) else None


def additional_urls(text: str) -> list[str]:
    """``additional_urls``: a JSON array of strings, else a comma or line separated list."""
    text = text.strip()
    if not text:
        return []
    items = _json_list(text)
    if items is not None:
        return [item.strip() for item in items if isinstance(item, str) and item.strip()]
    return [part.strip() for part in text.replace("\n", ",").split(",") if part.strip()]


def add_custom_fields(record: ImportedRecord, text: str) -> None:
    """``custom_fields``: a JSON array of ``{label, type, value}``; anything else is kept as one field."""
    text = text.strip()
    if not text:
        return
    items = _json_list(text)
    if items is None:
        add_custom_field(record, "Custom fields", text)
        return
    for item in items:
        if isinstance(item, dict):
            name = _text(item.get("label")) or _text(item.get("name")) or UNNAMED_FIELD
            add_custom_field(record, name, _text(item.get("value")),
                             hidden=_text(item.get("type")).strip().casefold() == "hidden")


def load_nordpass_csv(source: Path | str | bytes) -> ImportResult:
    header, rows = read_csv_table(decode_text(read_source_bytes(source)))
    result = ImportResult("nordpass-csv", fields=tuple(header))
    for row in rows:
        number = int(row["__row__"])
        kind = pick(row, "type").strip().casefold()
        if kind == "folder":
            continue
        title = pick(row, "name")
        notes = pick(row, "note")
        folder = pick(row, "folder")
        if kind == "credit_card":
            record = ImportedRecord(kind="card", title=title or "Payment card", notes=notes, folder=folder,
                                    source_row=number, card={
                                        "cardholder": pick(row, "cardholdername"), "number": pick(row, "cardnumber"),
                                        "cvv": pick(row, "cvc"), "pin": pick(row, "pin"),
                                        "expiry": card_expiry(pick(row, "expirydate"))})
            if not record.card.get("expiry"):
                add_custom_field(record, "Expiry", pick(row, "expirydate"))  # unreadable: kept as written
            add_custom_field(record, "ZIP code", pick(row, "zipcode"))
        elif kind == "identity":
            record = ImportedRecord(kind="note", title=title, notes=notes, folder=folder, source_row=number)
            for column, name in _IDENTITY_FIELDS:
                add_custom_field(record, name, pick(row, column))
        else:
            url = pick(row, "url")
            urls = [url] if url else []
            for extra in additional_urls(pick(row, "additional_urls")):
                if extra not in urls:
                    urls.append(extra)
            username = pick(row, "username")
            password = pick(row, "password")
            if kind == "note" or not (urls or username or password):
                record = ImportedRecord(kind="note", title=title, notes=notes, folder=folder, source_row=number)
                # A note row that also has sign-in values keeps them, the password hidden.
                add_custom_field(record, "Username", username)
                add_custom_field(record, "Password", password, hidden=True)
            else:
                record = ImportedRecord(kind="login", title=title or (urls[0] if urls else ""), username=username,
                                        password=password, urls=urls, notes=notes, folder=folder,
                                        totp_uri=totp_uri_from_secret(pick(row, "totp"), label=title),
                                        source_row=number)
        add_custom_fields(record, pick(row, "custom_fields"))
        result.records.append(record)
    keep_extra_columns(result.records, rows)
    result.records = enforce_record_limit(result.records)
    return result


__all__ = ["NORDPASS_KEYS", "additional_urls", "is_nordpass_header", "load_nordpass_csv"]
