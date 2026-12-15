"""CSV import undoes exactly the export's formula guard (one ``'`` before ``= + - @``, tab or CR).

Same cases as Android ``CsvFormulaGuardTest``; only the free-text cells of the Safari layout and of this app's own
export layout are unguarded, never user names, passwords or one-time password cells.
"""
from __future__ import annotations

import pytest

from localvault.export import _FORMULA_STARTS, render_csv
from localvault.importers import ImportedRecord
from localvault.importers._source import _FORMULA_GUARDED, uninert
from localvault.importers.bitwarden import load_bitwarden_csv
from localvault.importers.chrome import load_browser_csv

GUARDED = ("=", "+", "-", "@", "\t", "\r")


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))


def test_the_import_guard_set_is_the_export_guard_set():
    assert frozenset(_FORMULA_STARTS) == _FORMULA_GUARDED == frozenset(GUARDED)


@pytest.mark.parametrize("value", ["=SUM(A1)", "+1", "-2", "@cmd", "\tx", "\rx", "="])
def test_one_quote_before_a_guarded_character_comes_off(value):
    assert uninert("'" + value) == value


@pytest.mark.parametrize("value", ["", "'", "''", "'a", "' =x", "=x", "a'=b", "\"'=x", "''=x", "'quoted"])
def test_anything_else_is_kept(value):
    assert uninert(value) == value


def test_only_the_safari_layout_title_url_and_notes_are_unguarded():
    safari = "Title,URL,Username,Password,Notes,OTPAuth\r\n'=t,https://a.test,'=u,'+p,'-n,\r\n"
    record = load_browser_csv(safari.encode()).records[0]
    assert (record.title, record.notes) == ("=t", "-n")
    assert (record.username, record.password) == ("'=u", "'+p")
    chrome = "name,url,username,password,note\r\n'=t,https://a.test,u,p,'-n\r\n"
    record = load_browser_csv(chrome.encode()).records[0]
    assert (record.title, record.notes) == ("'=t", "'-n")


def test_safari_url_is_unguarded_before_it_is_trimmed():
    safari = "Title,URL,Username,Password,Notes,OTPAuth\r\nT,'@https://a.test ,u,p,,\r\n"
    assert load_browser_csv(safari.encode()).records[0].urls == ["@https://a.test"]


def test_safari_note_only_row_is_unguarded_too():
    safari = "Title,URL,Username,Password,Notes,OTPAuth\r\n'+title,,,,'=note,\r\n"
    record = load_browser_csv(safari.encode()).records[0]
    assert record.kind == "note" and (record.title, record.notes) == ("+title", "=note")


def test_safari_one_time_password_cell_is_never_unguarded(monkeypatch):
    seen = []
    monkeypatch.setattr("localvault.importers.chrome.totp_uri_from_secret",
                        lambda secret, label="": seen.append(secret) or "")
    safari = "Title,URL,Username,Password,Notes,OTPAuth\r\nT,https://a.test,u,p,,'=JBSWY3DPEHPK3PXP\r\n"
    load_browser_csv(safari.encode())
    assert seen == ["'=JBSWY3DPEHPK3PXP"]


def test_firefox_layout_is_untouched():
    firefox = ("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,"
               "timePasswordChanged\r\n'=https://a.test,'=u,'+p,,,,,,\r\n")
    record = load_browser_csv(firefox.encode()).records[0]
    assert record.urls == ["'=https://a.test"] and (record.username, record.password) == ("'=u", "'+p")


def _login(start: str, **extra) -> ImportedRecord:
    record = ImportedRecord(kind="login", title=f"{start}title", username=f"'{start}user", password=f"'{start}pw",
                            urls=[f"{start}https://a.test/path"], notes=f"{start} note\nsecond line",
                            folder=f"{start}folder", **extra)
    record.custom_fields.append({"name": f"{start}field", "value": "v", "hidden": False})
    return record


@pytest.mark.parametrize("start", GUARDED)
def test_own_export_round_trip_keeps_free_text_byte_identical(start):
    record = _login(start)
    note = ImportedRecord(kind="note", title=f"{start}note title", notes=f"{start}body", folder=f"{start}f")
    loaded = load_bitwarden_csv(render_csv([record, note], include_totp=False)).records
    login, kept_note = loaded
    assert login.title == record.title and login.notes == record.notes and login.folder == record.folder
    assert kept_note.title == note.title and kept_note.notes == note.notes and kept_note.folder == note.folder
    # User names and passwords are exported exact and come back exact, quote included.
    assert (login.username, login.password) == (record.username, record.password)
    if start not in ("\t", "\r"):
        # URL cells are trimmed on import (leading tab or CR included), as before; the others come back exact.
        assert login.urls == record.urls
        assert [(f["name"], f["value"]) for f in login.custom_fields] == [(f"{start}field", "v")]


@pytest.mark.parametrize("value", ["'=x", "'+44 20 7946 0000", "'-", "'@x", "''=x", "'"])
def test_own_export_user_names_and_passwords_stay_exact(value):
    record = ImportedRecord(kind="login", title="T", username=value, password=value, urls=["https://a.test"])
    login = load_bitwarden_csv(render_csv([record], include_totp=False)).records[0]
    assert (login.username, login.password) == (value, value)


def test_own_export_totp_cell_is_never_unguarded(monkeypatch):
    seen = []
    monkeypatch.setattr("localvault.importers.bitwarden.totp_uri_from_secret",
                        lambda secret, label="": seen.append(secret) or "")
    header = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
    load_bitwarden_csv((header + ",,login,T,,,0,https://a.test,u,p,'=JBSWY3DPEHPK3PXP\n").encode())
    assert seen == ["'=JBSWY3DPEHPK3PXP"]


def test_own_export_cells_that_were_not_guarded_are_kept():
    header = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
    row = "'folder,,login,'quoted,' =x,,0,https://a.test,u,p,\n"
    login = load_bitwarden_csv((header + row).encode()).records[0]
    assert (login.folder, login.title, login.notes) == ("'folder", "'quoted", "' =x")
