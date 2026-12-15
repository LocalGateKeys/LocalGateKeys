"""Supply-chain scan: a missing or unpinned scanner is a failure in CI, and only a warning locally."""
from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def scan(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    for name in ("CI", "GITHUB_ACTIONS", "LGK_REQUIRE_SCAN_TOOLS"):
        monkeypatch.delenv(name, raising=False)
    spec = importlib.util.spec_from_file_location("lgk_supply_chain_scan", ROOT / "scripts" / "supply_chain_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _main(module, monkeypatch, *args: str) -> int:
    monkeypatch.setattr(sys, "argv", ["supply_chain_scan.py", *args])
    return module.main()


def test_missing_tools_only_warn_locally(scan, monkeypatch, capsys):
    monkeypatch.setattr(scan, "find_tool", lambda name: None)
    assert _main(scan, monkeypatch) == 0
    assert "SKIPPED" in capsys.readouterr().out


@pytest.mark.parametrize("env", ["CI", "GITHUB_ACTIONS", "LGK_REQUIRE_SCAN_TOOLS"])
def test_missing_tools_fail_in_ci(scan, monkeypatch, capsys, env):
    monkeypatch.setenv(env, "true")
    monkeypatch.setattr(scan, "find_tool", lambda name: None)
    assert _main(scan, monkeypatch) == 1
    out = capsys.readouterr().out
    assert "FAILED: gitleaks, osv" in out and "SKIPPED" not in out


def test_require_tools_flag_fails_on_a_missing_tool(scan, monkeypatch):
    monkeypatch.setattr(scan, "find_tool", lambda name: None)
    assert _main(scan, monkeypatch, "--only", "gitleaks", "--require-tools") == 1


def test_unpinned_version_fails_in_ci_without_scanning(scan, monkeypatch):
    ran = []
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(scan, "find_tool", lambda name: f"/fake/{name}")
    monkeypatch.setattr(scan, "check_version", lambda name, exe: False)
    monkeypatch.setattr(scan, "scan_gitleaks", lambda exe: ran.append(exe) or 0)
    assert _main(scan, monkeypatch, "--only", "gitleaks") == 1
    assert ran == []


def test_unpinned_version_still_scans_locally(scan, monkeypatch):
    ran = []
    monkeypatch.setattr(scan, "find_tool", lambda name: f"/fake/{name}")
    monkeypatch.setattr(scan, "check_version", lambda name, exe: False)
    monkeypatch.setattr(scan, "scan_gitleaks", lambda exe: ran.append(exe) or 0)
    assert _main(scan, monkeypatch, "--only", "gitleaks") == 0
    assert ran == ["/fake/gitleaks"]


def test_fetch_preserves_all_community_rules(scan, monkeypatch, tmp_path):
    urls = []
    rules = [{"id": "example", "pattern": "foo(...)"}]

    def open_registry(url, timeout):
        urls.append(url)
        return io.BytesIO(json.dumps({"rules": rules, "missed": 0}).encode())

    monkeypatch.setattr(scan, "urlopen", open_registry)
    destination = tmp_path / "rules"
    scan.fetch_semgrep_rules(destination)
    assert urls == [f"https://semgrep.dev/c/p/{name}" for name in scan.SEMGREP_PACKS]
    for name in scan.SEMGREP_PACKS:
        assert json.loads((destination / f"{name}.yaml").read_bytes()) == {"rules": rules}


@pytest.mark.parametrize("body", [b"", b"rules: []", b"rules:\n", b'{"rules": []}',
                                  b'{"rules": [{}], "unexpected": true}',
                                  b'{"rules": [{}], "missed": 1}', b"<html>error</html>"])
def test_fetch_rejects_empty_or_invalid_packs(scan, monkeypatch, tmp_path, body):
    monkeypatch.setattr(scan, "urlopen", lambda *args, **kwargs: io.BytesIO(body))
    with pytest.raises(ValueError):
        scan.fetch_semgrep_rules(tmp_path / "rules")


def test_fetch_preserves_yaml_rules(scan, monkeypatch, tmp_path):
    body = b"rules:\n- id: example\n  pattern: foo(...)\n"
    monkeypatch.setattr(scan, "urlopen", lambda *args, **kwargs: io.BytesIO(body))
    destination = tmp_path / "rules"
    scan.fetch_semgrep_rules(destination)
    assert (destination / "javascript.yaml").read_bytes() == body


def test_osv_excludes_deleted_lock_but_requires_mandatory_locks(scan, monkeypatch):
    files = [*scan.EXTRA_LOCKS, ".github/ci-locks/pip-audit.lock.txt", ".github/ci-locks/semgrep.lock.txt"]
    monkeypatch.setattr(scan, "tracked_files", lambda: files)
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if args[:2] == ["git", "ls-files"]:
            return SimpleNamespace(stdout=b".github/ci-locks/semgrep.lock.txt\0")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(scan.subprocess, "run", run)
    assert scan.scan_osv("osv-scanner") == 0
    assert not any("semgrep.lock.txt" in arg for arg in calls[-1])
    files.remove(".github/ci-locks/pip-audit.lock.txt")
    assert scan.scan_osv("osv-scanner") == 1


def test_osv_rejects_other_deleted_locks(scan, monkeypatch):
    files = [*scan.EXTRA_LOCKS, ".github/ci-locks/pip-audit.lock.txt", "requirements.lock.txt"]
    monkeypatch.setattr(scan, "tracked_files", lambda: files)
    monkeypatch.setattr(scan.subprocess, "run", lambda *args, **kwargs:
                        SimpleNamespace(stdout=b"requirements.lock.txt\0"))
    assert scan.scan_osv("osv-scanner") == 1
