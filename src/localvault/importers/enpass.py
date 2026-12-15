"""Enpass JSON importer (*File > Export > .json*).

``{"folders": [{uuid, title, parent_uuid}], "items": [{title, note, category, favorite, trashed, folders: [uuid],
createdAt, updated_at, fields: [{label, type, value, sensitive, deleted}]}]}``.  Field types ``username``,
``email``, ``password``, ``url`` and ``totp`` fill the login; every other field becomes a custom field.  Items in
the Enpass trash are left out.
"""
from __future__ import annotations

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
from ._source import decode_text, parse_timestamp, read_source_bytes

_HIDDEN_TYPES = frozenset({"password", "pin", "totp"})


def _text(value: Any) -> str:
    return "" if value is None or isinstance(value, (dict, list)) else str(value)


def is_enpass_document(document: dict[str, Any]) -> bool:
    """An ``items`` list whose entries carry a text ``category`` (Bitwarden and CXF items have none)."""
    items = document.get("items")
    if not isinstance(items, list):
        return False
    return any(isinstance(item, dict) and isinstance(item.get("category"), str) for item in items[:50])


def _folders(document: dict[str, Any]) -> dict[str, str]:
    """uuid -> folder path (parents first, at most 10 levels)."""
    entries: dict[str, tuple[str, str]] = {}
    folders = document.get("folders")
    for folder in folders if isinstance(folders, list) else []:
        if isinstance(folder, dict) and isinstance(folder.get("uuid"), str):
            entries[folder["uuid"]] = (_text(folder.get("title")), _text(folder.get("parent_uuid")))
    paths: dict[str, str] = {}
    for uuid in entries:
        parts: list[str] = []
        current = uuid
        for _ in range(10):
            if current not in entries:
                break
            title, parent = entries[current]
            if title:
                parts.insert(0, title)
            current = parent
        paths[uuid] = "/".join(parts)
    return paths


def load_enpass_json(source: Path | str | bytes) -> ImportResult:
    try:
        document = json.loads(decode_text(read_source_bytes(source)))
    except (ValueError, RecursionError) as exc:
        raise ImportFormatError(t("detect.theFileLooksLikeJson")) from exc
    if not isinstance(document, dict) or not isinstance(document.get("items"), list):
        raise ImportFormatError(t("detect.thisJsonFileIsNot"))
    items = document["items"]
    check_record_count(len(items))
    folders = _folders(document)
    result = ImportResult("enpass-json")
    for number, item in enumerate(items, 1):
        if not isinstance(item, dict) or item.get("trashed"):
            continue
        title = _text(item.get("title"))
        username = password = totp = email = ""
        urls: list[str] = []
        extra: list[tuple[str, str, bool]] = []
        fields = item.get("fields")
        for field in fields if isinstance(fields, list) else []:
            if not isinstance(field, dict) or field.get("deleted"):
                continue
            kind = _text(field.get("type")).casefold()
            value = _text(field.get("value"))
            if not value or kind == "section":
                continue
            if kind == "username" and not username:
                username = value
            elif kind == "email" and not email:
                email = value
            elif kind == "password" and not password:
                password = value
            elif kind == "url":
                if value not in urls:
                    urls.append(value)
            elif kind == "totp" and not totp:
                totp = value
            else:
                name = _text(field.get("label")) or kind or UNNAMED_FIELD
                extra.append((name, value, bool(field.get("sensitive")) or kind in _HIDDEN_TYPES))
        if email:
            if username:
                extra.insert(0, ("E-mail", email, False))
            else:
                username = email
        folder_ids = item.get("folders")
        folder = ""
        for folder_id in folder_ids if isinstance(folder_ids, list) else []:
            if isinstance(folder_id, str) and folders.get(folder_id):
                folder = folders[folder_id]
                break
        is_login = _text(item.get("category")).casefold() != "note" and bool(username or password or urls)
        record = ImportedRecord(kind="login" if is_login else "note", title=title or (urls[0] if urls else ""),
                                username=username if is_login else "", password=password if is_login else "",
                                urls=urls if is_login else [], notes=_text(item.get("note")), folder=folder,
                                favorite=bool(item.get("favorite")), created=parse_timestamp(item.get("createdAt")),
                                modified=parse_timestamp(item.get("updated_at")), source_row=number)
        if not is_login:
            add_custom_field(record, "Username", username)
            add_custom_field(record, "Password", password, hidden=True)
            for url in urls:
                add_custom_field(record, "URL", url)
        for name, value, hidden in extra:
            add_custom_field(record, name, value, hidden=hidden)
        uri = totp_uri_from_secret(totp, label=title)
        if is_login:
            record.totp_uri = uri
        else:
            add_custom_field(record, TOTP_NOTE_FIELD, uri, hidden=True)
        result.records.append(record)
    result.records = enforce_record_limit(result.records)
    return result


__all__ = ["is_enpass_document", "load_enpass_json"]
