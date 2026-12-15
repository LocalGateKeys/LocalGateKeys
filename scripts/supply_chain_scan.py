#!/usr/bin/env python3
"""Secrets and dependency scans for the local CI gate (pentest 2026-11-26, SC-01).

  python scripts/supply_chain_scan.py                  # gitleaks + osv
  python scripts/supply_chain_scan.py --only gitleaks  # offline part only

Steps (run by scripts/ci_local.ps1 job "supplychain", which the pre-push hook always runs):
  gitleaks  Gitleaks over the tracked files as they are in the working tree (a copy of
            `git ls-files`, so caches, build output and other ignored files are left out),
            with .gitleaks.toml. Any finding fails.
  osv       OSV-Scanner with osv-scanner.toml over every lock file CI scans, plus
            android/gradle/verification-metadata.xml and the CI tool locks in
            .github/ci-locks/. Any finding not ignored in osv-scanner.toml fails.

Tools: the same versions .github/workflows/security.yml pins (PINNED below). They are looked
up in %LGK_TOOLS_DIR% (default %LOCALAPPDATA%\\lgk-tools), then on PATH. Install them once:
  winget install Gitleaks.Gitleaks --version 8.30.1
  winget install Google.OSVScanner --version 2.7.0
or download the release binaries named in security.yml, check the SHA-256 there and put
gitleaks.exe / osv-scanner.exe in %LOCALAPPDATA%\\lgk-tools. This script never downloads.
On a local run a missing tool is skipped with a warning (exit 0 for that step) and a different
version warns. In CI (CI or GITHUB_ACTIONS set to true), with --require-tools or with
LGK_REQUIRE_SCAN_TOOLS=1, a missing tool or a different version fails the scan.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
PINNED = {"gitleaks": "8.30.1", "osv-scanner": "2.7.0"}
# Same pattern as the CI "OSV-Scanner (every lockfile)" step.
LOCK_PATTERN = re.compile(r"(package-lock\.json|requirements.*lock\.txt|Package\.resolved|packages\.lock\.json|gradle\.lockfile)$")
EXTRA_LOCKS = ["android/gradle/verification-metadata.xml"]
CI_TOOL_LOCKS = ".github/ci-locks/"
SEMGREP_PACKS = ("default", "secrets", "cwe-top-25", "python", "javascript", "kotlin", "swift", "csharp")


def fetch_semgrep_rules(destination: Path) -> None:
    """Download the same public Community packs used by the CI code scan."""
    destination.mkdir()
    for name in SEMGREP_PACKS:
        with urlopen(f"https://semgrep.dev/c/p/{name}", timeout=60) as response:
            data = response.read()
        if data.lstrip().startswith(b"{"):
            config = json.loads(data)
            if (not isinstance(config, dict) or set(config) - {"rules", "missed"}
                    or not isinstance(config.get("rules"), list) or not config["rules"]
                    or config.get("missed", 0) not in (0, [])):
                raise ValueError(f"Invalid registry response for {name}")
            # Empty registry bookkeeping is not part of the CE config.
            data = json.dumps({"rules": config["rules"]}).encode()
        elif not re.match(rb"rules:[ \t]*\r?\n[ \t]*-[ \t]+\S", data.lstrip()):
            raise ValueError(f"Invalid registry response for {name}")
        (destination / f"{name}.yaml").write_bytes(data)


def find_tool(name: str) -> str | None:
    tools_dir = Path(os.environ.get("LGK_TOOLS_DIR") or Path(os.environ.get("LOCALAPPDATA", "")) / "lgk-tools")
    for candidate in (tools_dir / f"{name}.exe", tools_dir / name):
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name)


def tools_required(flag: bool) -> bool:
    """CI runs and explicit requests may not skip a scan; local runs only warn."""
    truthy = ("1", "true", "yes")
    return (flag or os.environ.get("CI", "").strip().lower() in truthy
            or os.environ.get("GITHUB_ACTIONS", "").strip().lower() in truthy
            or os.environ.get("LGK_REQUIRE_SCAN_TOOLS", "").strip().lower() in truthy)


def check_version(name: str, exe: str) -> bool:
    """True when the tool reports the pinned version."""
    arg = "version" if name == "gitleaks" else "--version"
    out = subprocess.run([exe, arg], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    if PINNED[name] not in out:
        print(f"  WARNING: {name} is not the pinned {PINNED[name]} ({out.strip().splitlines()[0] if out.strip() else 'unknown'})")
        return False
    return True


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def scan_gitleaks(exe: str) -> int:
    with tempfile.TemporaryDirectory(prefix="lgk-gitleaks-") as tmp:
        copied = 0
        for rel in tracked_files():
            src = ROOT / rel
            if not src.is_file() or src.is_symlink():
                continue  # deleted in the working tree, or a symlink (gitleaks skips those too)
            dst = Path(tmp) / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            copied += 1
        print(f"  {copied} tracked files copied")
        proc = subprocess.run([exe, "dir", ".", "--config", str(ROOT / ".gitleaks.toml"), "--redact",
                               "--no-banner", "--exit-code", "1"], cwd=tmp)
    return proc.returncode


def scan_osv(exe: str) -> int:
    files = tracked_files()
    # Git still lists working-tree deletions until they are staged.
    deleted = subprocess.run(["git", "ls-files", "--deleted", "-z"], cwd=ROOT,
                             capture_output=True, check=True).stdout.decode("utf-8").split("\0")
    retired_lock = f"{CI_TOOL_LOCKS}semgrep.lock.txt"
    files = [rel for rel in files if rel != retired_lock or rel not in deleted]
    for required in (*EXTRA_LOCKS, f"{CI_TOOL_LOCKS}pip-audit.lock.txt"):
        if required not in files:
            print(f"  ERROR: required lock missing: {required}")
            return 1
    for rel in deleted:
        if rel in files and (rel in EXTRA_LOCKS or LOCK_PATTERN.search(rel)
                             or (rel.startswith(CI_TOOL_LOCKS) and rel.endswith(".txt"))):
            print(f"  ERROR: tracked lock missing from working tree: {rel}")
            return 1
    args: list[str] = []
    for rel in files:
        if rel.startswith(CI_TOOL_LOCKS) and rel.endswith(".txt"):
            args += ["-L", f"requirements.txt:{rel}"]
        elif LOCK_PATTERN.search(rel):
            args += ["-L", rel]
    args += [x for rel in EXTRA_LOCKS if rel in files for x in ("-L", rel)]
    print(f"  {len(args) // 2} lock files")
    return subprocess.run([exe, "scan", "--config", "osv-scanner.toml", *args], cwd=ROOT).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", default="", help="comma-separated: gitleaks, osv (default: both)")
    parser.add_argument("--require-tools", action="store_true",
                        help="fail when a tool is missing or not the pinned version (always on in CI)")
    parser.add_argument("--fetch-semgrep-rules", type=Path, metavar="DIRECTORY",
                        help="download the public Community rule packs for the CI code scan")
    opts = parser.parse_args()
    if opts.fetch_semgrep_rules is not None:
        fetch_semgrep_rules(opts.fetch_semgrep_rules)
        return 0
    strict = tools_required(opts.require_tools)
    wanted = {s.strip() for s in opts.only.split(",") if s.strip()} or {"gitleaks", "osv"}
    if wanted - {"gitleaks", "osv"}:
        raise SystemExit(f"Unknown step(s): {', '.join(sorted(wanted - {'gitleaks', 'osv'}))}")
    failed = []
    for step, tool, fn in (("gitleaks", "gitleaks", scan_gitleaks), ("osv", "osv-scanner", scan_osv)):
        if step not in wanted:
            continue
        print(f"== {step}")
        exe = find_tool(tool)
        if not exe:
            where = f"{tool} not found in %LGK_TOOLS_DIR%, %LOCALAPPDATA%\\lgk-tools or PATH"
            if strict:
                print(f"  ERROR: {where}; {step} cannot be skipped here (install {tool} {PINNED[tool]})")
                failed.append(step)
            else:
                print(f"  WARNING: {where}; {step} SKIPPED (install {tool} {PINNED[tool]}, see this script's docstring)")
            continue
        if not check_version(tool, exe) and strict:
            print(f"  ERROR: {step} needs {tool} {PINNED[tool]} here")
            failed.append(step)
            continue
        if fn(exe) != 0:
            failed.append(step)
    print(f"\nsupply-chain scan {'FAILED: ' + ', '.join(failed) if failed else 'clean'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
