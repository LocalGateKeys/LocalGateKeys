"""A transfer that replaces a login keeps what only this vault knows about it."""
from __future__ import annotations

from localvault import transfer
from localvault.collections import CollectionService
from localvault.transfer import export_transfer, import_transfer
from localvault.vault import create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "transfer replace synthetic master"
TRANSFER_PASSWORD = "transfer replace package password"


def test_replaced_login_keeps_its_collections(tmp_path):
    source = create_vault(tmp_path / "source.json", MASTER, kdf_overrides=KDF)
    login = source.upsert_web(origin="https://example.test", username="alice", password="FIRST-SECRET")
    package = tmp_path / "one.lgt"
    export_transfer(source, package, TRANSFER_PASSWORD, ids=[login])
    destination = create_vault(tmp_path / "destination.json", MASTER, kdf_overrides=KDF)
    import_transfer(package, destination, TRANSFER_PASSWORD)
    work = CollectionService(destination).create("Work")
    entry = next(e for e in destination._payload["entries"] if e["id"] == login)
    entry["collection_ids"] = [work]
    destination.save()

    result = import_transfer(package, destination, TRANSFER_PASSWORD, conflict_policy="replace", replace=True)
    assert result["replaced_ids"] == [login]
    entry = next(e for e in destination._payload["entries"] if e["id"] == login)
    assert entry["collection_ids"] == [work]
    source.lock()
    destination.lock()


def _desktop(**scope):
    return {"kind": "desktop", "scope": {"exe_path": "C:\\Apps\\chat.exe", "window_title": "Chat", **scope}}


def test_desktop_trust_approvals_kept_only_for_the_same_app():
    original = _desktop(sign_in_selector={"name": "Sign in"}, ai_agents=True)
    same = _desktop()
    transfer._keep_local_metadata(same, original)
    assert same["scope"]["sign_in_selector"] == {"name": "Sign in"}
    assert "ai_agents" not in same["scope"]  # the agent opt-in is never carried over

    other = _desktop()
    other["scope"]["exe_path"] = "C:\\Apps\\other.exe"
    transfer._keep_local_metadata(other, original)
    assert "sign_in_selector" not in other["scope"]
