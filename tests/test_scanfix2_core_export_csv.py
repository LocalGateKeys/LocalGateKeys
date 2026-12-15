"""Plain CSV export: free-text cells cannot run as spreadsheet formulas; sign-in values stay exact."""
from __future__ import annotations

import csv
import io

import pytest

from localvault.export import render_csv
from localvault.importers import ImportedRecord


@pytest.mark.parametrize("start", ["=", "+", "-", "@", "\t", "\r"])
def test_formula_starts_in_free_text_cells_are_quoted(start: str) -> None:
    record = ImportedRecord(kind="login", title=f"{start}HYPERLINK(1)", username=f"{start}4412345",
                            password=f"{start}secret!", notes=f"{start}note", folder=f"{start}folder",
                            urls=["https://example.com"])
    header, row = list(csv.reader(io.StringIO(render_csv([record], include_totp=False).decode("utf-8"))))
    cells = dict(zip(header, row, strict=True))
    assert cells["name"] == f"'{start}HYPERLINK(1)"
    assert cells["notes"] == f"'{start}note"
    assert cells["folder"] == f"'{start}folder"
    assert cells["login_username"] == f"{start}4412345"  # exact: it must still sign in
    assert cells["login_password"] == f"{start}secret!"


def test_ordinary_cells_are_unchanged() -> None:
    record = ImportedRecord(kind="login", title="Mail", username="me", password="pw", notes="a=b",
                            urls=["https://mail.example.com"])
    header, row = list(csv.reader(io.StringIO(render_csv([record], include_totp=False).decode("utf-8"))))
    cells = dict(zip(header, row, strict=True))
    assert (cells["name"], cells["notes"], cells["login_uri"]) == ("Mail", "a=b", "https://mail.example.com")
