"""Importers never drop values silently (scan 2026-11-19): CSV cells without a usable column, note/TOTP-only rows,
custom fields without a name."""

from __future__ import annotations

from localvault.importers import TOTP_NOTE_FIELD, UNNAMED_FIELD, ImportedRecord, add_custom_field
from localvault.importers._source import EXTRA_COLUMNS_FIELD, read_csv_table
from localvault.importers.chrome import load_browser_csv, load_generic_csv
from localvault.importers.dashlane import load_dashlane_csv
from localvault.importers.onepassword import load_1password_csv

SECRET = "JBSWY3DPEHPK3PXP"


def _field(record, name):
    return next((f for f in record.custom_fields if f["name"] == name), None)


def test_read_csv_table_collects_cells_it_cannot_place():
    header, rows = read_csv_table("name,url,,url\nA,https://a.example,lost1,https://b.example,over1,\n"
                                  "B,https://c.example,,,\n")
    assert header == ["name", "url", "", "url"]
    assert rows[0]["__extra__"] == "lost1\nurl: https://b.example\nover1"
    assert "__extra__" not in rows[1]  # empty cells are nothing to keep


def test_browser_csv_overflow_cell_kept_as_hidden_field():
    data = b"name,url,username,password,note\nShop,https://shop.example,me,pa,ss,word note\n"
    record = load_browser_csv(data).records[0]
    extra = _field(record, EXTRA_COLUMNS_FIELD)
    assert extra == {"name": EXTRA_COLUMNS_FIELD, "value": "word note", "hidden": True}


def test_browser_csv_note_or_totp_only_rows_are_kept():
    data = (b"Title,URL,Username,Password,Notes,OTPAuth\n"
            b"Only note,,,,remember this,\n"
            b"Only code,,,,,otpauth://totp/x?secret=" + SECRET.encode() + b"\n"
            b",,,,,\n")
    result = load_browser_csv(data)
    assert [(r.kind, r.title) for r in result.records] == [("note", "Only note"), ("note", "Only code")]
    assert result.records[0].notes == "remember this"
    totp = _field(result.records[1], TOTP_NOTE_FIELD)
    assert totp["hidden"] is True and SECRET in totp["value"]


def test_generic_csv_totp_only_row_kept():
    data = b"title,url,username,password,totp\nCode,,,," + SECRET.encode() + b"\n"
    result = load_generic_csv(data, column_mapping={"title": "title", "url": "url", "username": "username",
                                                    "password": "password", "totp": "totp"})
    assert len(result.records) == 1 and SECRET in _field(result.records[0], TOTP_NOTE_FIELD)["value"]


def test_1password_and_dashlane_note_rows_keep_totp():
    one = load_1password_csv(b"Title,Url,Username,Password,OTPAuth,Notes\nCode,,,," + SECRET.encode() + b",n\n")
    assert one.records[0].kind == "note" and SECRET in _field(one.records[0], TOTP_NOTE_FIELD)["value"]
    dash = load_dashlane_csv(b"username,title,password,note,url,category,otpSecret\n,Code,,n,,," + SECRET.encode()
                             + b"\n")
    assert dash.records[0].kind == "note" and SECRET in _field(dash.records[0], TOTP_NOTE_FIELD)["value"]


def test_custom_field_without_a_name_is_kept_under_a_placeholder():
    record = ImportedRecord(kind="login", custom_fields=[{"name": "", "value": "s3cret", "hidden": True},
                                                         {"name": None, "value": ""}])
    assert record.custom_fields == [{"name": UNNAMED_FIELD, "value": "s3cret", "hidden": True}]
    add_custom_field(record, "", "pin 1234", hidden=True)
    add_custom_field(record, "", "")
    assert record.custom_fields[-1] == {"name": UNNAMED_FIELD, "value": "pin 1234", "hidden": True}
    assert len(record.custom_fields) == 2 and record.dropped_fields == 0
