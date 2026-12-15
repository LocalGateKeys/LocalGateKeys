"""Every password-manager importer, called directly (load_records would turn a parser leak into a clean error).

Each input is fed to every loader of its family; anything other than ImporterError/ImportWorkflowError escaping a
loader, an accepted result with more than MAX_RECORDS records, or a slow/huge parse is a finding.
"""
from __future__ import annotations

import io
import json
import warnings
import zipfile
from pathlib import Path

from engine import Target
from localvault.import_workflow import ImportWorkflowError
from localvault.import_workflow_rows import normalise_records
from localvault.importers import MAX_RECORDS, ImporterError
from localvault.importers import (bitwarden, chrome, cxf, dashlane, enpass, kdbx, keepass_csv, keeper, lastpass,
                                  nordpass, onepassword, protonpass, roboform)

REPO = Path(__file__).resolve().parents[3]
FIX = REPO / "tests" / "fixtures" / "imports"
CXF_SAMPLE = REPO / "tests" / "vectors" / "cxf" / "apple-passwords-sample.json"
OK = (ImporterError, ImportWorkflowError)


def _run_all(loaders, data: bytes) -> int:
    n = 0
    for loader in loaders:
        try:
            res = loader(data)
        except OK:
            continue
        if len(res.records) > MAX_RECORDS:
            raise AssertionError(f"{loader.__name__} returned {len(res.records)} records > {MAX_RECORDS}")
        try:
            normalise_records(res.records)
        except OK:
            pass
        n += 1
    return n


JSON_LOADERS = [bitwarden.load_bitwarden_json, protonpass.load_protonpass_json, enpass.load_enpass_json,
                keeper.load_keeper_json, cxf.import_cxf]
CSV_LOADERS = [bitwarden.load_bitwarden_csv, chrome.load_browser_csv, chrome.load_generic_csv,
               dashlane.load_dashlane_csv, keepass_csv.load_keepass_csv, keeper.load_keeper_csv,
               lastpass.load_lastpass_csv, nordpass.load_nordpass_csv, onepassword.load_1password_csv,
               protonpass.load_protonpass_csv, roboform.load_roboform_csv]


def _files(*names: str) -> list[bytes]:
    out = []
    for n in names:
        p = FIX / n
        if p.is_file():
            out.append(p.read_bytes())
    return out


def imp_json(data: bytes):
    return _run_all(JSON_LOADERS, data)


def _json_seeds():
    return _files("bitwarden.json", "enpass.json", "keeper.json", "protonpass/Proton Pass/data.json") + \
        [CXF_SAMPLE.read_bytes()]


def imp_csv(data: bytes):
    return _run_all(CSV_LOADERS, data)


def _csv_seeds():
    return _files("bitwarden.csv", "chrome.csv", "edge_legacy.csv", "firefox.csv", "keepass2.csv", "keepassxc.csv",
                  "keeper.csv", "lastpass.csv", "nordpass.csv", "onepassword.csv", "protonpass.csv", "roboform.csv",
                  "safari.csv", "dashlane/payments.csv")


def _zip(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for k, v in members.items():
                z.writestr(k, v)
    return out.getvalue()


def imp_zip(data: bytes):
    """Input is one member's content; the harness builds the archive each zip importer expects."""
    n = 0
    n += _run_all([onepassword.load_1pux], _zip({"export.attributes": b"{}", "export.data": data}))
    n += _run_all([protonpass.load_protonpass_json], _zip({"Proton Pass/data.json": data}))
    for name in ("credentials.csv", "securenotes.csv", "payments.csv", "ids.csv", "personalInfo.csv"):
        n += _run_all([dashlane.load_dashlane_zip], _zip({name: data}))
    return n


def _zip_seeds():
    return _files("onepassword/export.data", "protonpass/Proton Pass/data.json") + \
        [p.read_bytes() for p in sorted((FIX / "dashlane").glob("*.csv"))]


def imp_xml(data: bytes):
    return _run_all([kdbx.load_keepass_xml], data)


_KDBX: list[bytes] = []


def _kdbx_seeds():
    from localvault.importers import ImportedRecord
    recs = [ImportedRecord(title="t", username="u", password="p", urls=["https://a.example"],
                           totp_uri="otpauth://totp/x?secret=JBSWY3DP")]
    out = []
    for version, kdf, comp in ((3, "aes-kdf", True), (4, "aes-kdf", False), (4, "argon2id", True)):
        out.append(kdbx.write_kdbx(recs, "pw", version=version, kdf=kdf,
                                   kdf_params={"rounds": 100, "memory": 8 * 1024 * 1024, "iterations": 1,
                                               "parallelism": 1}, compress=comp))
    return out


def imp_kdbx(data: bytes):
    return _run_all([lambda d: kdbx.load_kdbx(d, "pw")], data)


TARGETS = {
    "imp_json": Target("imp_json", imp_json, _json_seeds, (), kind="json", max_len=256 * 1024),
    "imp_csv": Target("imp_csv", imp_csv, _csv_seeds, (), max_len=256 * 1024),
    "imp_zip": Target("imp_zip", imp_zip, _zip_seeds, (), kind="json", max_len=256 * 1024),
    "imp_xml": Target("imp_xml", imp_xml, lambda: _files("keepass.xml"), (), max_len=256 * 1024),
    "imp_kdbx": Target("imp_kdbx", imp_kdbx, _kdbx_seeds, ()),
}
