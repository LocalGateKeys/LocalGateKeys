"""Public snapshot script: every private path on its removal list is removed, a path on the list that
does not exist stops the run, and a secret scan that fails to run refuses the snapshot.

Each test builds a small throw-away git repository in tmp_path with a copy of the script; the script
is never run against this checkout."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT_DIR = ROOT / "scripts" / "public_snapshot"


def _git_bash():
    """Git Bash next to git, not the WSL bash.exe that comes first on PATH on Windows."""
    git = shutil.which("git")
    if git and sys.platform == "win32":
        for rel in ("../../bin/bash.exe", "../bin/bash.exe"):
            candidate = (Path(git).parent / rel).resolve()
            if candidate.is_file():
                return str(candidate)
        return None
    return shutil.which("bash")


BASH = _git_bash()
pytestmark = pytest.mark.skipif(BASH is None or shutil.which("git") is None or not SNAPSHOT_DIR.is_dir(),
                                reason="needs git, bash and the snapshot script (not in the public snapshot)")


def _removal_entries() -> list[str]:
    """Entries of every remove_paths call in the script (literal paths and globs)."""
    text = (SNAPSHOT_DIR / "make_snapshot.sh").read_text(encoding="utf-8")
    entries: list[str] = []
    for call in re.findall(r"^remove_paths ((?:.*\\\n)*.*)$", text, flags=re.M):
        entries += call.replace("\\\n", " ").split()
    return entries


def _make_repo(tmp_path: Path, skip: str = "") -> Path:
    repo = tmp_path / "repo"
    for entry in _removal_entries():
        if entry == skip or entry == "scripts/public_snapshot":
            continue
        path = repo / entry.replace("*", "x")
        if "*" not in entry and not Path(entry).suffix:
            path = path / "note.txt"  # a folder on the list
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("private\n", encoding="utf-8")
    for name, body in ((".githooks/pre-push", "#!/usr/bin/env bash\n"),
                       (".gitignore", "*.pyc\n"),
                       ("tests/extension/content.test.cjs", "// fixture\n"),
                       ("src/app.py", "print('public')\n")):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(body, encoding="utf-8", newline="\n")
    shutil.copytree(SNAPSHOT_DIR, repo / "scripts" / "public_snapshot")
    git = ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.test",
           "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A", "-f"], check=True)  # some listed folders are git-ignored but tracked
    subprocess.run([*git, "commit", "-q", "--no-verify", "-m", "fixture"], check=True)
    return repo


def _run(repo: Path, out: Path, gitleaks: str | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "")
    env.pop("GITLEAKS", None)
    if gitleaks:
        env["GITLEAKS"] = gitleaks
    script = repo / "scripts" / "public_snapshot" / "make_snapshot.sh"
    return subprocess.run([BASH, str(script).replace("\\", "/"), "HEAD", str(out).replace("\\", "/")],
                          capture_output=True, text=True, timeout=120, cwd=repo, env=env)


def test_snapshot_removes_every_private_path(tmp_path):
    entries = _removal_entries()
    assert "docs/HANDOFF.md" in entries and "docs/known-limitations-plan.md" in entries
    assert not any(e.endswith(".md") and ".md" in e[:-3] for e in entries)  # no two paths run together
    repo = _make_repo(tmp_path)
    out = tmp_path / "snap"
    run = _run(repo, out)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "snapshot clean" in run.stdout
    for private in ("docs/HANDOFF.md", "docs/known-limitations-plan.md", "docs/PENDING.md"):
        assert not (out / private).exists(), private
    assert (out / "src" / "app.py").is_file()


def test_snapshot_fails_when_a_listed_path_is_missing(tmp_path):
    repo = _make_repo(tmp_path, skip="docs/known-limitations-plan.md")
    run = _run(repo, tmp_path / "snap")
    assert run.returncode == 3, run.stdout + run.stderr
    assert "do not exist" in run.stderr and "docs/known-limitations-plan.md" in run.stderr
    assert "snapshot clean" not in run.stdout


def _fake_gitleaks(tmp_path: Path, body: str) -> str:
    fake = tmp_path / "fake-gitleaks.sh"
    fake.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
    return str(fake).replace("\\", "/")


def test_snapshot_refuses_when_gitleaks_cannot_run(tmp_path):
    repo = _make_repo(tmp_path)
    broken = _fake_gitleaks(tmp_path, 'echo "config error" >&2; exit 126\n')
    run = _run(repo, tmp_path / "snap", gitleaks=broken)
    assert run.returncode == 1, run.stdout + run.stderr
    assert "gitleaks failed to run" in run.stderr and "snapshot REFUSED" in run.stdout


def test_snapshot_refuses_when_gitleaks_writes_no_report(tmp_path):
    repo = _make_repo(tmp_path)
    silent = _fake_gitleaks(tmp_path, "exit 0\n")
    run = _run(repo, tmp_path / "snap", gitleaks=silent)
    assert run.returncode == 1, run.stdout + run.stderr
    assert "gitleaks failed to run" in run.stderr


def test_snapshot_passes_with_a_clean_gitleaks_report(tmp_path):
    repo = _make_repo(tmp_path)
    clean = _fake_gitleaks(tmp_path, 'while [ $# -gt 0 ]; do [ "$1" = --report-path ] && printf "[]" > "$2"; shift; done\n')
    run = _run(repo, tmp_path / "snap", gitleaks=clean)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "ok gitleaks outside tests" in run.stdout
