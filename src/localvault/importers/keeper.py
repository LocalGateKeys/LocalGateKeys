"""Keeper importers: the JSON export and the CSV export (*Settings > Export*).

The CSV has no header row: ``folder,title,login,password,url,notes,shared folder`` followed by custom fields as
``name,value`` pairs.  The one-time password is the custom field ``TFC:Keeper`` (an ``otpauth://`` URI).
The JSON export is ``{"shared_folders": [...], "records": [{title, login, password, login_url, notes,
custom_fields: {name: value}, folders: [{folder} | {shared_folder, folder}]}]}``; newer exports name custom fields
``$type:label:n`` and keep the one-time password under ``$oneTimeCode``.
"""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from ..i18n import t
from . import (
    TOTP_NOTE_FIELD,
    UNNAMED_FIELD,
    ImportedRecord,
    ImportFormatError,
    ImportResult,
    add_custom_field,
    check_record_count,
    enforce_record_limit,
    totp_uri_from_secret,
)
from ._source import decode_text, normalize_header, read_source_bytes

KEEPER_TOTP_FIELD = "TFC:Keeper"
# A first row holding any of these is a header, so the file is not a (header-less) Keeper CSV.
_HEADER_WORDS = frozenset({"password", "pass", "pwd", "url", "website", "web site", "username", "user name", "login",
                           "login name", "title", "name", "notes", "note", "folder", "group"})
_HIDDEN_PREFIXES = ("$secret", "$pinCode", "$password")


def _text(value: Any) -> str:
    return "" if value is None or isinstance(value, (dict, list)) else str(value)


def _field_text(value: Any) -> str:
    """A custom field value: text and numbers as they are, a list joined with ", ", objects skipped."""
    if isinstance(value, list):
        return ", ".join(part for part in (_text(item) for item in value) if part)
    return _text(value)


def _folder_path(*parts: str) -> str:
    out: list[str] = []
    for part in parts:
        out.extend(piece for piece in part.replace("\\", "/").split("/") if piece.strip())
    return "/".join(out)


def _rows(text: str) -> list[list[str]]:
    if "\x00" in text:
        raise ImportFormatError("CSV contains null characters")
    try:
        rows = [row for row in csv.reader(io.StringIO(text, newline=""), delimiter=",")
                if row and any(cell.strip() for cell in row)]
    except csv.Error as exc:
        raise ImportFormatError("CSV is malformed") from exc
    check_record_count(len(rows))
    return rows


def looks_like_keeper_csv(text: str) -> bool:
    """A header-less CSV whose rows all have at least six cells and a URL (or nothing) in the fifth."""
    try:
        rows = _rows(text)
    except ImportFormatError:
        return False
    if not rows or {normalize_header(cell) for cell in rows[0]} & _HEADER_WORDS:
        return False
    for row in rows[:200]:
        if len(row) < 6:
            return False
        url = row[4].strip()
        if url and "://" not in url and "." not in url:
            return False
    return True


def _apply_totp(record: ImportedRecord, secret: str) -> None:
    uri = totp_uri_from_secret(secret, label=record.title)
    if not uri:
        return
    if record.kind == "login":
        record.totp_uri = uri
    else:
        add_custom_field(record, TOTP_NOTE_FIELD, uri, hidden=True)


def _record(title: str, username: str, password: str, url: str, notes: str, folder: str,
            number: int) -> ImportedRecord:
    if url or username or password:
        return ImportedRecord(kind="login", title=title or url, username=username, password=password,
                              urls=[url] if url else [], notes=notes, folder=folder, source_row=number)
    return ImportedRecord(kind="note", title=title, notes=notes, folder=folder, source_row=number)


def load_keeper_csv(source: Path | str | bytes) -> ImportResult:
    rows = _rows(decode_text(read_source_bytes(source)))
    result = ImportResult("keeper-csv")
    for number, row in enumerate(rows, 1):
        cells = row + [""] * (7 - len(row)) if len(row) < 7 else row
        folder = _folder_path(cells[0]) or _folder_path(cells[6])
        record = _record(cells[1], cells[2], cells[3], cells[4].strip(), cells[5], folder, number)
        totp = ""
        for index in range(7, len(cells), 2):
            name = cells[index]
            value = cells[index + 1] if index + 1 < len(cells) else ""
            if name == KEEPER_TOTP_FIELD and not totp:
                totp = value
                continue
            add_custom_field(record, name or UNNAMED_FIELD, value)
        _apply_totp(record, totp)
        result.records.append(record)
    result.records = enforce_record_limit(result.records)
    return result


def _json_folder(folders: Any) -> str:
    for entry in folders if isinstance(folders, list) else []:
        if isinstance(entry, dict):
            path = _folder_path(_text(entry.get("shared_folder")), _text(entry.get("folder")))
            if path:
                return path
    return ""


def _field_name(key: str) -> str:
    """``$text:Security question:1`` -> ``Security question``; ``$email::1`` -> ``email``."""
    if not key.startswith("$"):
        return key
    parts = key[1:].split(":")
    return parts[1] if len(parts) > 1 and parts[1] else parts[0]


def load_keeper_json(source: Path | str | bytes) -> ImportResult:
    try:
        document = json.loads(decode_text(read_source_bytes(source)))
    except (ValueError, RecursionError) as exc:
        raise ImportFormatError(t("detect.theFileLooksLikeJson")) from exc
    if not isinstance(document, dict) or not isinstance(document.get("records"), list):
        raise ImportFormatError(t("detect.thisJsonFileIsNot"))
    items = document["records"]
    check_record_count(len(items))
    result = ImportResult("keeper-json")
    for number, item in enumerate(items, 1):
        if not isinstance(item, dict):
            continue
        record = _record(_text(item.get("title")), _text(item.get("login")), _text(item.get("password")),
                         _text(item.get("login_url")).strip(), _text(item.get("notes")),
                         _json_folder(item.get("folders")), number)
        totp = ""
        fields = item.get("custom_fields")
        for key, value in (fields.items() if isinstance(fields, dict) else []):
            text = _field_text(value)
            if not text:
                continue
            if (key == KEEPER_TOTP_FIELD or key.startswith("$oneTimeCode")) and not totp:
                totp = text
                continue
            add_custom_field(record, _field_name(key) or UNNAMED_FIELD, text, hidden=key.startswith(_HIDDEN_PREFIXES))
        _apply_totp(record, totp)
        result.records.append(record)
    result.records = enforce_record_limit(result.records)
    return result


__all__ = ["KEEPER_TOTP_FIELD", "load_keeper_csv", "load_keeper_json", "looks_like_keeper_csv"]
