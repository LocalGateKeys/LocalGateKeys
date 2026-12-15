"""Store MSIX without -Build: the packaged build must be a locked release build of HEAD whose files still
match its release manifest. Runs only the check (scripts/msix_release_check.ps1) against a throw-away
checkout in tmp_path; nothing is built, packaged or signed."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "msix_release_check.ps1"
PWSH = shutil.which("pwsh") or shutil.which("powershell")
pytestmark = pytest.mark.skipif(PWSH is None or os.name != "nt" or shutil.which("git") is None,
                                reason="needs PowerShell and git on Windows")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.test",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


@pytest.fixture
def checkout(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "src" / "localvault").mkdir(parents=True)
    (repo / "scripts" / "build_personal_installer.ps1").write_text(
        'param([string]$MinimumPythonVersion = "3.14.9")\n', encoding="utf-8")
    (repo / "src" / "localvault" / "version.py").write_text('APP_VERSION = "1.6.0"\n', encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--no-verify", "-m", "fixture")
    head = _git(repo, "rev-parse", "HEAD").strip()
    dist = tmp_path / "out" / "dist-personal"
    for rel, body in (("LocalGateKeys/LocalGateKeys.exe", b"app"), ("LocalGateKeys/_internal/a.dll", b"dll"),
                      ("LocalGateKeysNativeHost/LocalGateKeysNativeHost.exe", b"host")):
        (dist / rel).parent.mkdir(parents=True, exist_ok=True)
        (dist / rel).write_bytes(body)
    return repo, dist, head


def _write_manifest(dist: Path, **overrides) -> Path:
    payload = [{"path": "dist-personal/" + p.relative_to(dist).as_posix(), "size": p.stat().st_size,
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest().upper()}
               for p in sorted(dist.rglob("*")) if p.is_file()]
    data = {"schema": 2, "git_commit": None, "dependency_source": "lock", "tools": {"python": "3.14.9"},
            "payload": payload}
    data.update(overrides)
    path = dist.parent / "dist-installer" / "LocalGateKeys-Setup-Personal.manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _check(repo: Path, dist: Path, manifest: Path) -> subprocess.CompletedProcess:
    def q(value) -> str:
        return "'" + str(value).replace("'", "''") + "'"
    command = (f". {q(CHECK)}; Assert-StoreReleaseBuild -ManifestPath {q(manifest)} -DistRoot {q(dist)} "
               f"-Root {q(repo)}; 'CHECK-OK'")
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", command],
                          capture_output=True, text=True, timeout=120)


def _text(run: subprocess.CompletedProcess) -> str:
    """Output without colour codes and the line wrapping of PowerShell error records."""
    return re.sub(r"[\s|]+", " ", re.sub(r"\x1b\[[0-9;]*m", "", run.stdout + run.stderr))


def test_matching_release_build_passes(checkout):
    repo, dist, head = checkout
    run = _check(repo, dist, _write_manifest(dist, git_commit=head[:12]))
    assert "CHECK-OK" in run.stdout, _text(run)


@pytest.mark.parametrize("change, message", [
    ({"dependency_source": "environment"}, "not the hash-pinned lock"),
    ({"tools": {"python": "3.13.2"}}, "below the release floor"),
    ({"git_commit": "0123456789ab"}, "the build is of commit"),
    ({"git_commit": None}, "the build is of commit"),
])
def test_dev_or_stale_build_is_refused(checkout, change, message):
    repo, dist, head = checkout
    manifest = _write_manifest(dist, **{"git_commit": head[:12], **change})
    run = _check(repo, dist, manifest)
    assert "CHECK-OK" not in run.stdout and message in _text(run)


def test_missing_manifest_is_refused(checkout):
    repo, dist, _ = checkout
    run = _check(repo, dist, dist.parent / "dist-installer" / "none.json")
    assert "CHECK-OK" not in run.stdout and "release manifest" in _text(run)


def test_files_changed_after_the_build_are_refused(checkout):
    repo, dist, head = checkout
    manifest = _write_manifest(dist, git_commit=head[:12])
    (dist / "LocalGateKeys" / "_internal" / "a.dll").write_bytes(b"swapped")
    (dist / "LocalGateKeysNativeHost" / "extra.dll").write_bytes(b"new")
    run = _check(repo, dist, manifest)
    text = _text(run)
    assert "CHECK-OK" not in run.stdout
    assert "changed since the build: LocalGateKeys/_internal/a.dll" in text
    assert "not in the manifest: LocalGateKeysNativeHost/extra.dll" in text


def test_uncommitted_version_is_refused(checkout):
    repo, dist, head = checkout
    manifest = _write_manifest(dist, git_commit=head[:12])
    (repo / "src" / "localvault" / "version.py").write_text('APP_VERSION = "1.7.0"\n', encoding="utf-8")
    run = _check(repo, dist, manifest)
    assert "CHECK-OK" not in run.stdout and "version.py differs" in _text(run)


def test_store_package_without_build_runs_the_check():
    text = (ROOT / "scripts" / "build_msix_package.ps1").read_text(encoding="utf-8")
    gate = text.index('if ($Channel -eq "Store" -and -not $Build) {')
    assert text.index("Assert-StoreReleaseBuild", gate) < text.index('"makeappx pack"')
    assert text.index("Assert-StoreReleaseBuild", gate) < text.index("Copy-Item -Path (Join-Path $AgentDist")
