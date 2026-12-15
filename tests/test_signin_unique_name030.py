"""Name-only ("unique_name") sign-in mappings: only an explicit user mapping is stored or used, and at
run time the name must match exactly one button."""
import pytest
from test_signin_mapping028 import button, snapshot

from localvault.uia import UIAutomationError, resolve_sign_in_button
from localvault.vault import VaultError, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}


@pytest.fixture
def desktop(tmp_path):
    session = create_vault(tmp_path / "vault.json", "unique name test master password", kdf_overrides=KDF)
    entry_id = session.add_desktop(
        label="Example app", username="ann", password="pw-desktop-12345", exe_path=r"C:\Apps\example.exe",
        exe_sha256="a" * 64, window_title="Sign in",
        control_fingerprint=[{"index": 0, "control_type": "Edit", "is_password": True}], username_selector=None,
        password_selector={"automation_id": "pw", "class_name": "Edit", "name": "", "control_type": "Edit",
                           "framework_id": "Win32"},
        signer=None, binding_mode="strict")
    yield session, entry_id
    session.lock()


def _name_only(name: str, *, explicit: bool) -> dict:
    return {"name": name, "identity_mode": "unique_name", "explicit_user_mapping": explicit}


def test_vault_requires_explicit_name_only_mapping(desktop):
    session, entry_id = desktop
    with pytest.raises(VaultError, match="explicitly mapped"):
        session.bind_sign_in(entry_id, _name_only("Sign in", explicit=False))
    session.bind_sign_in(entry_id, _name_only("Enter DeCave", explicit=True))
    saved = session.credential_detail(entry_id)["scope"]["sign_in_selector"]
    assert saved["identity_mode"] == "unique_name" and saved["name"] == "Enter DeCave"


def test_runtime_refuses_ambiguous_name_only_button():
    plain = button("Sign in", aid="")
    with pytest.raises(UIAutomationError, match="explicitly approved"):
        resolve_sign_in_button(snapshot([plain]), _name_only("Sign in", explicit=False))
    one = button("Enter DeCave", aid="")
    assert resolve_sign_in_button(snapshot([one]), _name_only("Enter DeCave", explicit=True)) is one
    two = button("Enter DeCave", aid="other")
    with pytest.raises(UIAutomationError, match="ambiguous or changed"):
        resolve_sign_in_button(snapshot([one, two]), _name_only("Enter DeCave", explicit=True))
