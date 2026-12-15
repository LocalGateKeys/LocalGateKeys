"""Signer lookup for local clients: embedded signature first, then the Windows catalog; the browser check
keeps to the embedded signature."""
from __future__ import annotations

import os
import sys

import pytest

from localvault import browser_ancestry as ancestry
from localvault.browser_ancestry import ProcessInfo
from localvault.local_clients import identity

windows_only = pytest.mark.skipif(os.name != "nt", reason="the signer lookup is Windows only")


@pytest.fixture()
def lookups(monkeypatch, tmp_path):
    """Replaces both Windows lookups with recorders and gives a real file to look up."""
    ancestry._SIGNER_CACHE.clear()
    calls: list[tuple[str, str]] = []
    answers: dict[str, str | None] = {"embedded": None, "catalog": None}

    def embedded(path):
        calls.append(("embedded", path))
        return answers["embedded"]

    def catalog(path):
        calls.append(("catalog", path))
        return answers["catalog"]
    monkeypatch.setattr(ancestry, "_authenticode_organisation", embedded)
    monkeypatch.setattr(ancestry, "_catalog_organisation", catalog)
    target = tmp_path / "client.exe"
    target.write_bytes(b"MZ")
    yield str(target), calls, answers
    ancestry._SIGNER_CACHE.clear()


@windows_only
def test_embedded_signer_wins_and_the_catalog_is_not_asked(lookups) -> None:
    path, calls, answers = lookups
    answers["embedded"], answers["catalog"] = "Embedded Org", "Catalog Org"
    assert ancestry.signer_organisation(path) == "Embedded Org"
    assert [kind for kind, _ in calls] == ["embedded"]


@windows_only
def test_catalog_signer_is_used_when_the_file_has_no_embedded_signature(lookups) -> None:
    path, calls, answers = lookups
    answers["catalog"] = "Catalog Org"
    assert ancestry.signer_organisation(path) == "Catalog Org"
    assert [kind for kind, _ in calls] == ["embedded", "catalog"]


@windows_only
def test_browser_check_reads_the_embedded_signature_only(lookups) -> None:
    path, calls, answers = lookups
    answers["catalog"] = "Catalog Org"
    assert ancestry.authenticode_organisation(path) is None
    assert [kind for kind, _ in calls] == ["embedded"]


@windows_only
def test_unsigned_file_has_no_signer(lookups) -> None:
    path, _calls, _answers = lookups
    assert ancestry.signer_organisation(path) is None


@windows_only
def test_lookup_is_cached_until_the_file_changes(lookups) -> None:
    path, calls, answers = lookups
    answers["catalog"] = "Catalog Org"
    assert ancestry.signer_organisation(path) == "Catalog Org"
    assert ancestry.signer_organisation(path) == "Catalog Org"
    assert len(calls) == 2  # one embedded and one catalog lookup, the second call came from the cache
    with open(path, "ab") as handle:
        handle.write(b"changed")
    answers["catalog"] = None
    assert ancestry.signer_organisation(path) is None  # a changed file is looked up again
    assert len(calls) == 4


@windows_only
def test_failing_lookup_means_no_signer(lookups, monkeypatch) -> None:
    path, _calls, _answers = lookups

    def boom(_path):
        raise OSError("no trust provider")
    monkeypatch.setattr(ancestry, "_authenticode_organisation", boom)
    monkeypatch.setattr(ancestry, "_catalog_organisation", boom)
    assert ancestry.signer_organisation(path) is None


@windows_only
def test_missing_file_has_no_signer(lookups, tmp_path) -> None:
    _path, calls, _answers = lookups
    assert ancestry.signer_organisation(str(tmp_path / "gone.exe")) is None
    assert calls == []


def test_no_signer_off_windows(monkeypatch, tmp_path) -> None:
    target = tmp_path / "client"
    target.write_bytes(b"x")
    monkeypatch.setattr(ancestry.os, "name", "posix")
    assert ancestry.signer_organisation(str(target)) is None
    assert ancestry.authenticode_organisation(str(target)) is None


def test_local_client_identity_uses_the_catalog_aware_lookup(monkeypatch) -> None:
    seen: list[str] = []

    def signer(path):
        seen.append(path)
        return "Catalog Org"
    monkeypatch.setattr(identity, "signer_organisation", signer)
    table = {10: ProcessInfo(10, 1, r"C:\Windows\System32\OpenSSH\ssh.exe", 5)}
    client = identity.identify(10, lookup=table.get)
    assert client.signer == "Catalog Org"
    assert seen == [r"C:\Windows\System32\OpenSSH\ssh.exe"]


def test_browser_check_default_is_the_embedded_lookup() -> None:
    import inspect

    source = inspect.getsource(ancestry.verify_browser_ancestry)
    assert "signer or authenticode_organisation" in source
    assert "signer_organisation" not in source


@windows_only
@pytest.mark.skipif(sys.platform != "win32", reason="needs the real Windows trust provider")
def test_windows_own_shell_reads_as_signed_by_microsoft() -> None:
    ancestry._SIGNER_CACHE.clear()
    cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    assert ancestry.signer_organisation(cmd) == "Microsoft Corporation"
