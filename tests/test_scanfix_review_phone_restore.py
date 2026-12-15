"""Free-plan phone restore keeps a login whose new 2FA key cannot be kept as a hidden field (Ruling B)."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_sync_phone_restore import _backup
from test_sync_vault_bridge import NOW, FakeLease, _vault

from localvault.sync.phone_restore import plan_restore, restore

KEY = {"secret": "JBSWY3DPEHPK3PXP"}
LONG_NAME = "語" * 512  # its otpauth link percent-encodes to more than 4,096 characters


@pytest.fixture
def lease() -> FakeLease:
    return FakeLease()


def _phone_login(phone, fields: int, username: str = "me") -> str:
    entry_id = phone.upsert_web(origin="https://full.test", username=username, password="pw-123456")
    phone.set_entry_extras(entry_id, totp=dict(KEY),
                           custom_fields=[{"name": f"f{n}", "value": "v", "hidden": False} for n in range(fields)])
    return entry_id


def test_free_plan_restore_keeps_a_login_whose_two_factor_key_has_no_room(tmp_path: Path,
                                                                         lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = _phone_login(phone, 50)
    desk.pro_features = frozenset()

    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.totp_as_field, plan.skipped) == (1, 0, 0)

    report = restore(desk, lease, plan, now=NOW)
    assert (report.new, report.skipped) == (1, 0)
    stored = next(row for row in desk._payload["entries"] if row["id"] == entry_id)
    assert stored["totp"]["secret"] == KEY["secret"] and len(stored["custom_fields"]) == 50


def test_free_plan_restore_keeps_a_key_whose_link_is_longer_than_a_field(tmp_path: Path,
                                                                        lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = _phone_login(phone, 0, username=LONG_NAME)
    desk.pro_features = frozenset()

    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.totp_as_field, plan.skipped) == (1, 0, 0)
    restore(desk, lease, plan, now=NOW)
    stored = next(row for row in desk._payload["entries"] if row["id"] == entry_id)
    assert stored["totp"]["secret"] == KEY["secret"] and stored["custom_fields"] == []


def test_free_plan_restore_still_keeps_a_key_as_a_field_when_there_is_room(tmp_path: Path,
                                                                           lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    _phone_login(phone, 49)
    desk.pro_features = frozenset()

    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.totp_as_field, plan.skipped) == (1, 1, 0)
    report = restore(desk, lease, plan, now=NOW)
    stored = desk._payload["entries"][0]
    assert report.totp_as_field == 1 and stored.get("totp") is None
    assert len(stored["custom_fields"]) == 50


def test_pro_plan_restores_the_full_login_with_its_key(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    _phone_login(phone, 50)

    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.skipped) == (1, 0)
    restore(desk, lease, plan, now=NOW)
    assert desk._payload["entries"][0]["totp"]["secret"] == KEY["secret"]
