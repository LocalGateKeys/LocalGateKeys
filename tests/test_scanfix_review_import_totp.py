"""Free-plan import keeps a 2FA key as a hidden field; with no room for one (50 custom fields, or a link longer
than a field holds) the login keeps it as its two-factor key (Ruling B)."""
from __future__ import annotations

from pathlib import Path

import pytest

from localvault.import_workflow import (
    ImportedRecord,
    _totp_kept_as_is,
    apply_import_plan,
    plan_records,
)
from localvault.vault import ProFeatureRequired, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
URI = "otpauth://totp/ann?secret=JBSWY3DPEHPK3PXP"
LONG_URI = "otpauth://totp/" + "%E8%AA%9E" * 512 + "?secret=JBSWY3DPEHPK3PXP"  # longer than a field holds
KEPT_HIDDEN = "kept as hidden"


def _session(tmp_path: Path):
    session = create_vault(tmp_path / "vault.json", "synthetic import master 01", kdf_overrides=KDF)
    session.pro_features = frozenset()
    return session


def _record(fields: int, uri: str = URI) -> ImportedRecord:
    return ImportedRecord(kind="login", title="Full", username="ann", password="synthetic-pw-123",
                          urls=["https://full.test"], totp_uri=uri, notes="own notes",
                          custom_fields=[{"name": f"f{n}", "value": f"v{n}", "hidden": False} for n in range(fields)])


def _import(tmp_path: Path, fields: int, uri: str = URI, session=None) -> tuple[dict, tuple[str, ...]]:
    session = session or _session(tmp_path)
    plan = plan_records(session, [_record(fields, uri)])
    plan.reviewed = True
    assert apply_import_plan(session, plan) == 1
    return session._require_payload()["entries"][0], plan.issues


def test_with_no_room_for_a_field_the_login_keeps_its_key(tmp_path: Path) -> None:
    entry, issues = _import(tmp_path, 50)
    assert entry["totp"]["secret"] == "JBSWY3DPEHPK3PXP"
    assert entry["custom_fields"] == [{"name": f"f{n}", "value": f"v{n}", "hidden": False} for n in range(50)]
    assert entry["notes"] == "own notes"
    assert not any(KEPT_HIDDEN in issue for issue in issues)


def test_a_link_longer_than_a_field_is_never_made_a_field() -> None:
    # The otpauth parser refuses a label over 1,024 characters, so such a link never reaches this rule as a key
    # on the desktop (it is kept as an unrecognised hidden value); the guard still follows the shared rule.
    assert _totp_kept_as_is(_record(0, LONG_URI))
    assert _totp_kept_as_is(_record(50))
    assert not _totp_kept_as_is(_record(49))


def test_the_editor_still_refuses_a_new_key_on_the_free_plan(tmp_path: Path) -> None:
    session = _session(tmp_path)
    entry, _ = _import(tmp_path, 50, session=session)
    with pytest.raises(ProFeatureRequired):
        session.set_details(entry["id"], notes="own notes", totp={"secret": "GEZDGNBVGY3TQOJQ"},
                            custom_fields=entry["custom_fields"])


def test_a_merge_into_an_existing_login_keeps_the_key_too(tmp_path: Path) -> None:
    session = _session(tmp_path)
    entry_id = session.create_web_login(urls=[{"url": "https://full.test", "match": "exact_origin"}],
                                        username="ann", password="synthetic-pw-old", label="Full")
    plan = plan_records(session, [_record(50)])
    row = plan.rows[0]
    assert row.status == "conflict" and row.totp_kept_as_is
    plan.set_decision(row, "merge", fields={"details": "import"})
    plan.reviewed = True
    apply_import_plan(session, plan)
    entry = next(e for e in session._require_payload()["entries"] if e["id"] == entry_id)
    assert entry["totp"]["secret"] == "JBSWY3DPEHPK3PXP" and len(entry["custom_fields"]) == 50


@pytest.mark.parametrize("fields", [3, 49])
def test_key_is_appended_when_there_is_room(tmp_path: Path, fields: int) -> None:
    entry, issues = _import(tmp_path, fields)
    assert entry["custom_fields"][-1] == {"name": "Two-factor key (needs Pro)", "value": URI, "hidden": True}
    assert len(entry["custom_fields"]) == fields + 1 and entry["notes"] == "own notes" and not entry.get("totp")
    assert any(KEPT_HIDDEN in issue for issue in issues)
