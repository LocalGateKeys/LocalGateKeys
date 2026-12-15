"""Importers and the KeePass writer keep values whole: long CXF values, unreadable card expiry dates, the
sign-in values of a NordPass note row, and characters XML cannot hold."""
from __future__ import annotations

import json

from localvault.importers import ImportedRecord
from localvault.importers.cxf import parse_cxf
from localvault.importers.dashlane import load_dashlane_csv
from localvault.importers.kdbx import build_keepass_xml, load_kdbx, load_keepass_xml, write_kdbx
from localvault.importers.nordpass import load_nordpass_csv

KDBX_PASSWORD = "synthetic kdbx password"


def _field(record, name):
    return next((f for f in record.custom_fields if f["name"] == name), None)


def test_cxf_keeps_long_passwords_usernames_and_notes_whole():
    password, username, note = "p" * 5000, "u" * 700, "n" * 70_000
    document = {"items": [{"title": "Long", "credentials": [
        {"type": "basic-auth", "username": {"value": username}, "password": {"value": password}},
        {"type": "note", "content": {"value": note}},
    ]}]}
    records, _skipped = parse_cxf(json.dumps(document).encode())
    assert len(records) == 1
    assert records[0].password == password and records[0].username == username and records[0].notes == note


def test_dashlane_card_with_unreadable_expiry_keeps_it_as_a_field():
    data = (b"type,account_name,account_holder,cc_number,code,expiration_month,expiration_year\n"
            b"payment_card,Visa,Test Holder,4111111111111111,123,soon,later\n")
    record = load_dashlane_csv(data).records[0]
    assert record.kind == "card" and "expiry" not in record.card
    assert _field(record, "Expiry")["value"] == "soon/later"


def test_dashlane_card_with_a_good_expiry_adds_no_field():
    data = (b"type,account_name,account_holder,cc_number,code,expiration_month,expiration_year\n"
            b"payment_card,Visa,Test Holder,4111111111111111,123,04,2031\n")
    record = load_dashlane_csv(data).records[0]
    assert record.card["expiry"] and _field(record, "Expiry") is None


NORDPASS = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder,type\n"


def test_nordpass_card_with_unreadable_expiry_keeps_it_as_a_field():
    data = (NORDPASS + "Card,,,,,,Test Holder,4111111111111111,123,whenever,,,credit_card\n").encode()
    record = load_nordpass_csv(data).records[0]
    assert record.kind == "card" and "expiry" not in record.card
    assert _field(record, "Expiry")["value"] == "whenever"


def test_nordpass_note_row_keeps_username_and_password():
    data = (NORDPASS + "Memo,,,someone,s3cret-value,body,,,,,,,note\n").encode()
    record = load_nordpass_csv(data).records[0]
    assert record.kind == "note" and record.notes == "body"
    assert _field(record, "Username") == {"name": "Username", "value": "someone", "hidden": False}
    assert _field(record, "Password") == {"name": "Password", "value": "s3cret-value", "hidden": True}


def test_keepass_writers_drop_characters_xml_cannot_hold():
    bad = "a" + chr(0xFFFE) + "b" + chr(0xFFFF) + "c" + chr(0xD800) + "d"
    record = ImportedRecord(kind="login", title="T" + bad, username="u", password="pw" + bad,
                            urls=["https://example.test"], notes="note" + bad)
    loaded = load_keepass_xml(build_keepass_xml([record], protect=False).encode("utf-8")).records[0]
    assert loaded.password == "pwabcd" and loaded.notes == "noteabcd"
    kdbx = load_kdbx(write_kdbx([record], KDBX_PASSWORD, kdf_params={"memory": 8 * 1024 * 1024, "iterations": 1,
                                                                     "parallelism": 1}), KDBX_PASSWORD)
    assert kdbx.records[0].password == "pwabcd"
