"""RoboForm CSV importer (*Options > Data & Sync > Export*): ``Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2``."""
from __future__ import annotations

from pathlib import Path

from . import ImportedRecord, ImportResult, add_custom_field, enforce_record_limit
from ._source import (
    decode_text,
    keep_extra_columns,
    normalize_header,
    pick,
    read_csv_table,
    read_source_bytes,
)

ROBOFORM_COLUMNS = ("Name", "Url", "MatchUrl", "Login", "Pwd", "Note", "Folder", "RfFieldsV2")
#: Hidden field that keeps RoboForm's extra form fields (its own encoded list) as exported.
ROBOFORM_FIELDS = "RoboForm fields"


def is_roboform_header(header: list[str]) -> bool:
    return {"name", "url", "login", "pwd"} <= {normalize_header(cell) for cell in header}


def folder_path(folder: str) -> str:
    """``/Work/Sub`` -> ``Work/Sub``."""
    return "/".join(part for part in folder.replace("\\", "/").split("/") if part.strip())


def load_roboform_csv(source: Path | str | bytes) -> ImportResult:
    header, rows = read_csv_table(decode_text(read_source_bytes(source)))
    result = ImportResult("roboform-csv", fields=tuple(header))
    for row in rows:
        number = int(row["__row__"])
        title = pick(row, "name")
        url = pick(row, "url")
        match = pick(row, "matchurl")
        username = pick(row, "login")
        password = pick(row, "pwd")
        notes = pick(row, "note")
        folder = folder_path(pick(row, "folder"))
        if not (url or username or password):
            record = ImportedRecord(kind="note", title=title, notes=notes, folder=folder, source_row=number)
        else:
            urls = [url] if url else []
            if match and match not in urls:
                urls.append(match)
            record = ImportedRecord(kind="login", title=title or url, username=username, password=password, urls=urls,
                                    notes=notes, folder=folder, source_row=number)
        add_custom_field(record, ROBOFORM_FIELDS, pick(row, "rffieldsv2"), hidden=True)
        result.records.append(record)
    keep_extra_columns(result.records, rows)
    result.records = enforce_record_limit(result.records)
    return result


__all__ = ["ROBOFORM_COLUMNS", "ROBOFORM_FIELDS", "folder_path", "is_roboform_header", "load_roboform_csv"]
