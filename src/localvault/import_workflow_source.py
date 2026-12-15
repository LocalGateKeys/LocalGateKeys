"""Import limits, errors and reading the source file (re-exported by import_workflow)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .i18n import t
from .importers import (
    MAX_RECORDS,
    MAX_SOURCE_BYTES,
    ImporterError,
)
from .importers._source import decode_text, normalize_header, read_bounded, read_csv_table
from .importers.chrome import guess_mapping
from .importers.detect import (
    CSV_FORMATS,
    PASSWORD_FORMATS,
    SUPPORTED_FORMATS,
    detect_format,
    load_records,
)

MAX_IMPORT_ROWS = MAX_RECORDS
MASK = "********"
DECISIONS = ("skip", "add", "replace", "merge", "keep_both", "pick")
GROUP_DECISIONS = ("pick", "keep_both", "skip")
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_MAX_WEB_URLS = 20
_MAX_FIELDS, _MAX_FIELD_VALUE, _MAX_FIELD_NAME = 50, 4096, 100
_MAX_COLLECTION_NAME = 100
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]", "::1"})
MERGE_FIELDS = ("label", "password", "details")
_MAX_TAGS, _MAX_TAG_LENGTH, _MAX_TITLE = 20, 40, 512
_KNOWN_EXTRA_COLUMNS = frozenset({
    "type", "reprompt", "fields", "httprealm", "formactionorigin", "guid", "timecreated", "timelastused",
    "timepasswordchanged", "archived", "tags", "username2", "category", "otpurl", "otpauth", "fav", "notesplain",
    "last modified", "created", "modified", "last used", "icon", "modified time", "created time",
    "vault", "createtime", "modifytime", "username3", "otpsecret", "email",
})


class ImportWorkflowError(ImporterError):
    """A reviewed import cannot be planned or applied safely."""


class ImportCancelled(ImportWorkflowError):
    """The caller cancelled before the atomic transaction completed."""


# --------------------------------------------------------------------------- source inspection
def _read_source(path: Path) -> tuple[bytes, str]:
    """Read a bounded source: 8 MiB for text exports, 64 MiB for zip archives."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise ImportWorkflowError(t("importWorkflow.importFileExceeds64Mib"))
        with path.open("rb") as handle:
            data = read_bounded(handle, MAX_ARCHIVE_BYTES)
    except ImportWorkflowError:
        raise
    except OSError as exc:
        raise ImportWorkflowError(t("importWorkflow.couldNotReadTheImport")) from exc
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ImportWorkflowError(t("importWorkflow.importFileExceeds64Mib"))
    if len(data) > MAX_SOURCE_BYTES and data[:2] != b"PK":
        raise ImportWorkflowError(t("importWorkflow.importFileExceeds8Mib"))
    return data, hashlib.sha256(data).hexdigest()


def _csv_schema(data: bytes) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], int]:
    header, rows = read_csv_table(decode_text(data))
    mapping = guess_mapping(header)
    mapped = tuple(f"{target}:{column}" for target, column in mapping.items())
    unmapped = tuple(column for column in header
                     if column not in mapping.values() and normalize_header(column) not in _KNOWN_EXTRA_COLUMNS)
    return tuple(header), mapped, unmapped, len(rows)


@dataclass(frozen=True)
class SourceInspection:
    """Non-secret source information suitable for an ordinary preview."""

    path: Path | None
    source_format: str
    source_hash: str
    size_bytes: int
    fields: tuple[str, ...] = ()
    mapping: tuple[str, ...] = ()
    unmapped: tuple[str, ...] = ()
    row_count: int = 0
    issues: tuple[str, ...] = ()
    needs_password: bool = False

    @property
    def format(self) -> str:
        return self.source_format

    @property
    def hash(self) -> str:
        return self.source_hash

    @property
    def label(self) -> str:
        return SUPPORTED_FORMATS.get(self.source_format, self.source_format)

    @property
    def is_csv(self) -> bool:
        return self.source_format in CSV_FORMATS


def inspect_source(path: Path | str, *, source_format: str | None = None) -> SourceInspection:
    """Inspect a supported source without returning any source secret.

    Encrypted sources (``kdbx``, password-protected Bitwarden JSON) report
    ``needs_password`` and a ``row_count`` of 0; plain sources are parsed once
    so the row count matches what :func:`build_import_plan` will show.
    """
    path = Path(path)
    data, digest = _read_source(path)
    detection = detect_format(path, data)
    fmt = source_format or detection.format
    if fmt not in SUPPORTED_FORMATS:
        raise ImportWorkflowError(t("importWorkflow.unsupportedImportFormat", fmt=fmt))
    mapping: tuple[str, ...] = ()
    unmapped: tuple[str, ...] = ()
    fields, row_count = detection.fields, 0
    issues: list[str] = []
    if fmt in CSV_FORMATS:
        fields, mapping, unmapped, row_count = _csv_schema(data)
    elif fmt not in PASSWORD_FORMATS:
        result = load_records(path, source_format=fmt)
        row_count = len(result)
        issues.extend(result.diagnostics)
        result.wipe()
    if row_count > MAX_IMPORT_ROWS:
        raise ImportWorkflowError(t("importWorkflow.atMostRecordsPerImport", MAX_IMPORT_ROWS=MAX_IMPORT_ROWS))
    return SourceInspection(path, fmt, digest, len(data), fields, mapping, unmapped, row_count, tuple(issues),
                            needs_password=fmt in PASSWORD_FORMATS)
