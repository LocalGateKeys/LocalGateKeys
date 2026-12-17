"""Owner scripts: refusals that guard against lifting revocations, deleting the wrong folder,
locking test folders and packaging from folders other accounts can write."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PWSH = shutil.which("pwsh") or shutil.which("powershell")
needs_pwsh = pytest.mark.skipif(PWSH is None or os.name != "nt", reason="needs PowerShell on Windows")


def _pwsh(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", *args], capture_output=True, text=True, timeout=120)


def _text(run: subprocess.CompletedProcess) -> str:
    """Output without colour codes and line wrapping."""
    plain = re.sub(r"\x1b\[[0-9;]*m", "", run.stdout + run.stderr)
    return re.sub(r"[\s|]+", " ", plain)


@needs_pwsh
def test_publish_revocations_needs_ids_or_empty_switch(tmp_path):
    # Fails before anything is signed or uploaded (no key is read: the variable does not exist).
    script = str(SCRIPTS / "publish_revocations.ps1")
    out = str(tmp_path / "revocations.json")
    run = _pwsh("-File", script, "-KeyEnv", "LGK_TEST_NO_SUCH_KEY", "-Out", out, "-NoUpload")
    assert run.returncode != 0
    assert "-Empty" in _text(run)
    blank = tmp_path / "ids.txt"
    blank.write_text("# comment only\n\n", encoding="utf-8")
    run = _pwsh("-File", script, "-IdsFile", str(blank), "-KeyEnv", "LGK_TEST_NO_SUCH_KEY", "-Out", out, "-NoUpload")
    assert run.returncode != 0
    assert "holds no licence ids" in _text(run)
    assert not Path(out).exists()


@needs_pwsh
def test_private_build_folder_check_passes_a_private_folder_and_names_foreign_writers(tmp_path):
    # Read-only: Get-Acl only, no ACL is changed.
    helper = str(SCRIPTS / "private_build_folder.ps1").replace("'", "''")
    folder = str(tmp_path).replace("'", "''")
    run = _pwsh("-Command", f". '{helper}'; @(Get-ForeignWriters '{folder}').Count")
    assert run.returncode == 0, run.stderr
    count = int(run.stdout.strip().splitlines()[-1])
    if count == 0:
        run = _pwsh("-Command", f". '{helper}'; Assert-PrivateBuildFolder '{folder}'; 'ok'")
        assert run.stdout.strip().endswith("ok"), run.stderr
    else:
        run = _pwsh("-Command", f". '{helper}'; Assert-PrivateBuildFolder '{folder}'")
        assert run.returncode != 0 and "can be written by other accounts" in _text(run)


def test_msix_build_checks_its_folders_before_packing():
    text = (SCRIPTS / "build_msix_package.ps1").read_text(encoding="utf-8")
    dot = text.index('. (Join-Path $PSScriptRoot "private_build_folder.ps1")')
    inputs = text.index("foreach ($folder in $OutputBase, $DistRoot, $ProviderDist) { Assert-PrivateBuildFolder $folder }")
    layout = text.index("$Layout, $PriRoot, $OutDir) { Assert-PrivateBuildFolder $folder }")
    assert dot < inputs < text.index("Copy-Item -Path (Join-Path $AgentDist")
    assert layout < text.index("Copy-Item -Path (Join-Path $AgentDist")
    assert layout < text.index('"makeappx pack"')
    installer = (SCRIPTS / "build_personal_installer.ps1").read_text(encoding="utf-8-sig")
    assert '. (Join-Path $PSScriptRoot "private_build_folder.ps1")' in installer
    assert installer.index("private_build_folder.ps1") < installer.index("Assert-PrivateBuildFolder $OutputBase")


def test_uninstaller_stops_processes_and_removes_files_before_registry():
    text = (SCRIPTS / "uninstall_windows.ps1").read_text(encoding="utf-8")
    stop = text.index("Stop-Process")
    remove = text.index("Remove-Item -Recurse -Force $InstallRoot")
    registry = text.index("NativeMessagingHosts")
    assert stop < remove < registry
    assert "StartsWith($RootPrefix" in text


def test_repair_restricts_only_the_default_data_dir():
    text = (SCRIPTS / "repair_browser_bridge.ps1").read_text(encoding="utf-8")
    assert "$RestrictAcl = " in text
    guard = text.index("if ($RestrictAcl) {")
    assert guard < text.index("/grant:r") < text.index("/inheritance:r")


def _git_bash():
    """Git Bash next to git (as ci_local.ps1), not the WSL bash.exe that comes first on PATH on Windows."""
    git = shutil.which("git")
    if git and sys.platform == "win32":
        for rel in ("../../bin/bash.exe", "../bin/bash.exe"):
            candidate = (Path(git).parent / rel).resolve()
            if candidate.is_file():
                return str(candidate)
        return None
    return shutil.which("bash")


BASH = _git_bash()
SNAPSHOT_SCRIPT = SCRIPTS / "public_snapshot" / "make_snapshot.sh"


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.skipif(not SNAPSHOT_SCRIPT.is_file(),
                    reason="scripts/public_snapshot is not published; this test runs in the private repository")
@pytest.mark.parametrize("target", ["home", "repo", "repo_parent", "dot", "nonempty"])
def test_snapshot_refuses_folders_it_did_not_make(tmp_path, target):
    # Stand-ins for the home folder and the repository: a guard regression can only damage tmp_path.
    nonempty = tmp_path / "keep"
    nonempty.mkdir()
    (nonempty / "file.txt").write_text("keep", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    (home / "profile.txt").write_text("keep", encoding="utf-8")
    repo = tmp_path / "parent" / "repo"
    script = repo / "scripts" / "public_snapshot" / "make_snapshot.sh"
    script.parent.mkdir(parents=True)
    shutil.copyfile(SCRIPTS / "public_snapshot" / "make_snapshot.sh", script)
    subprocess.run(["git", "init", "-q", str(repo)], check=True, timeout=60)
    out = {"home": str(home), "repo": str(repo), "repo_parent": str(repo.parent), "dot": ".",
           "nonempty": str(nonempty)}[target]
    env = dict(os.environ, HOME=str(home).replace("\\", "/"), USERPROFILE=str(home))
    run = subprocess.run([BASH, str(script).replace("\\", "/"), "HEAD", out.replace("\\", "/")],
                         capture_output=True, text=True, timeout=60, cwd=tmp_path, env=env)
    assert run.returncode == 2, run.stdout + run.stderr
    assert "refusing to replace" in run.stderr
    assert (nonempty / "file.txt").exists()
    assert (home / "profile.txt").exists()
    assert (repo / ".git").exists() and script.exists()


def test_ios_simulator_ca_is_constrained_and_its_key_removed():
    text = (SCRIPTS / "ios_simulator_checks.sh").read_text(encoding="utf-8")
    assert "nameConstraints=critical,permitted;DNS:localhost" in text
    signed = text.index('-extfile "$OUT/site.ext"')
    assert signed < text.index('rm -f "$OUT/ca.key"') < text.index("add-root-cert")
