"""NordPass, Keeper, Enpass and RoboForm importers (fixtures in tests/fixtures/imports, vectors in tests/vectors/import)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from localvault.importers import ImportFormatError
from localvault.importers.detect import detect_format, load_records

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "imports"
VECTORS = ROOT / "tests" / "vectors" / "import"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))


def _titles(result):
    return {record.title: record for record in result.records}


@pytest.mark.parametrize(("name", "fmt"), [
    ("nordpass.csv", "nordpass-csv"), ("roboform.csv", "roboform-csv"), ("keeper.csv", "keeper-csv"),
    ("keeper.json", "keeper-json"), ("enpass.json", "enpass-json"),
])
def test_detects_new_sources(name, fmt):
    assert detect_format(FIXTURES / name).format == fmt


def test_existing_fixtures_keep_their_detection():
    doc = json.loads((VECTORS / "detect.json").read_text(encoding="utf-8"))
    for entry in doc:
        path = ROOT / entry["input"]
        try:
            got = detect_format(path).format
        except Exception:  # noqa: BLE001 - refused inputs are pinned as null
            got = None
        assert got == entry["python_format"], entry["input"]


def test_vectors_match_python():
    from importlib import util
    spec = util.spec_from_file_location("gen", ROOT / "scripts" / "gen_mac_backup_vectors.py")
    gen = util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    for folder, name in (("nordPass", "nordpass.csv"), ("keeper", "keeper.csv"), ("keeper", "keeper.json"),
                         ("enpass", "enpass.json"), ("roboForm", "roboform.csv")):
        want = json.loads((VECTORS / folder / f"{name}.expected.json").read_text(encoding="utf-8"))
        rel = f"tests/fixtures/imports/{name}"
        got = json.loads(json.dumps(gen._load_case(ROOT / rel, rel, want["python_format"])))
        assert got == want, name


def test_nordpass_csv():
    result = load_records(FIXTURES / "nordpass.csv")
    records = _titles(result)
    assert len(result.records) == 5  # the folder row is skipped
    mail = records["Example mail"]
    assert (mail.kind, mail.username, mail.password, mail.folder) == ("login", "alex@example.com", "Correct-Horse-1", "Work")
    assert mail.urls == ["https://mail.example.com", "https://login.example.com"]
    assert {"name": "Recovery code", "value": "RC-1234", "hidden": True} in mail.custom_fields
    assert records["https://shop.example.test"].password == "s3cret!"
    assert records["Wi-Fi code"].kind == "note"
    card = records["Main card"]
    assert card.kind == "card"
    assert card.card == {"cardholder": "Alex Example", "number": "4111111111111111", "cvv": "123", "pin": "9999",
                         "expiry": "08/2027"}
    home = records["Home"]
    assert home.kind == "note" and {"name": "City", "value": "Exampleton", "hidden": False} in home.custom_fields


def test_roboform_csv():
    records = _titles(load_records(FIXTURES / "roboform.csv"))
    example = records["Example"]
    assert (example.username, example.password, example.folder) == ("alex", "Pw-RoboForm-1", "Personal/Web")
    assert example.urls == ["https://www.example.com/login", "https://www.example.com/"]
    assert example.custom_fields[0]["name"] == "RoboForm fields" and example.custom_fields[0]["hidden"]
    assert records["Bank"].urls == ["https://bank.example.test"]
    assert records["Door code"].kind == "note" and records["Door code"].notes == "Front door 2580"
    assert records["https://nameless.example.com"].username == "someone"


def test_keeper_csv():
    records = _titles(load_records(FIXTURES / "keeper.csv"))
    example = records["Example"]
    assert example.totp_uri.startswith("otpauth://totp/") and "JBSWY3DPEHPK3PXP" in example.totp_uri
    assert example.notes == "Line one\nline two" and example.folder == "Personal"
    assert example.custom_fields == [{"name": "Security question", "value": "First pet", "hidden": False}]
    assert records["Database"].folder == "Work/Servers"
    locker = records["Locker combination"]
    assert (locker.kind, locker.folder, locker.notes) == ("note", "Team Shared", "12-34-56")


def test_keeper_json():
    records = _titles(load_records(FIXTURES / "keeper.json"))
    example = records["Example"]
    assert example.totp_uri.startswith("otpauth://") and example.folder == "Personal"
    assert {"name": "pinCode", "value": "4321", "hidden": True} in example.custom_fields
    router = records["Router"]
    assert router.totp_uri == "otpauth://totp/Router?secret=JBSWY3DPEHPK3PXP"
    assert router.folder == "Team Shared/Network"
    assert {"name": "Ports", "value": "22, 443", "hidden": False} in router.custom_fields
    assert records["Locker"].kind == "note"


def test_enpass_json():
    result = load_records(FIXTURES / "enpass.json")
    records = _titles(result)
    assert "Deleted login" not in records  # trashed
    example = records["Example"]
    assert (example.username, example.password, example.folder, example.favorite) == ("alex", "Enp4ss-pass", "Work/Servers", True)
    assert example.totp_uri == "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"
    assert example.created == 1767225600
    assert {"name": "E-mail", "value": "alex@example.com", "hidden": False} in example.custom_fields
    assert not any(field["name"] == "Old PIN" for field in example.custom_fields)  # deleted field
    assert records["Shop"].username == "shop@example.com"
    visa = records["Visa"]
    assert visa.kind == "note" and {"name": "Number", "value": "4111111111111111", "hidden": True} in visa.custom_fields
    assert records["Secure note"].kind == "note"


def test_existing_formats_not_misdetected(tmp_path):
    generic = tmp_path / "generic.csv"
    generic.write_text("Label,Address,Email,Pwd,Comments,Group\nA,https://a.example.com,a@x,p,c,g\n", encoding="utf-8")
    assert detect_format(generic).format == "csv"
    chrome = tmp_path / "chrome.csv"
    chrome.write_text("name,url,username,password,note\nA,https://a.example.com,u,p,\n", encoding="utf-8")
    assert detect_format(chrome).format == "chrome-csv"
    bitwarden = tmp_path / "bw.json"
    bitwarden.write_text(json.dumps({"encrypted": False, "items": [{"type": 1, "name": "x", "login": {}}]}), encoding="utf-8")
    assert detect_format(bitwarden).format == "bitwarden-json"
    short = tmp_path / "short.csv"  # header-less but too few cells: not Keeper
    short.write_text("a,b,c\nd,e,f\n", encoding="utf-8")
    assert detect_format(short).format == "csv"


def test_keeper_json_without_records_is_refused(tmp_path):
    path = tmp_path / "k.json"
    path.write_text('{"shared_folders": []}', encoding="utf-8")
    with pytest.raises(ImportFormatError):
        load_records(path, source_format="keeper-json")
