"""The C# provider reads the agent-state.json the Python app writes (DPAPI token, pid, pipe name).

Runs one xUnit test (PythonInteropTests) with the paths in its environment. Skipped off Windows, without pywin32's
DPAPI, or without a .NET 10 SDK (``%LOCALAPPDATA%\\Microsoft\\dotnet10`` or ``dotnet`` on PATH).
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "windows-passkey-provider" / "tests" / "LocalGateKeys.PasskeyProvider.Tests" / \
    "LocalGateKeys.PasskeyProvider.Tests.csproj"

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows only")


def _dotnet10() -> tuple[str, dict[str, str]] | None:
    """The first dotnet install that has the SDK the provider's global.json asks for (per-user install, then PATH)."""
    base = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    candidates: list[tuple[str, dict[str, str]]] = []
    local = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "dotnet10" / "dotnet.exe"
    if local.is_file():
        candidates.append((str(local), dict(base, DOTNET_ROOT=str(local.parent))))
    found = shutil.which("dotnet")
    if found:
        candidates.append((found, base))
    for exe, env in candidates:
        try:
            # Run next to global.json: `--version` fails when this install has no SDK that satisfies it.
            probe = subprocess.run([exe, "--version"], cwd=TESTS.parent.parent, env=env, capture_output=True,
                                   text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0 and re.match(r"10\.", probe.stdout.strip()):
            return exe, env
    return None


def test_csharp_reads_the_state_file_python_writes(tmp_path) -> None:
    from localvault.config import atomic_write_json
    from localvault.pipe_transport import (
        AGENT_STATE_VERSION,
        PIPE_PREFIX,
        _current_user_sid_string,
        protect_agent_token,
    )

    dotnet = _dotnet10()
    if dotnet is None:
        pytest.skip(".NET 10 SDK not found")
    token = secrets.token_urlsafe(32)
    protected = protect_agent_token(token)
    if protected.get("protection") != "dpapi-user":
        pytest.skip("DPAPI (pywin32) not available")
    pipe = PIPE_PREFIX + secrets.token_hex(16)
    state = tmp_path / "agent-state.json"
    # The shape NamedPipeAgentServer.start writes.
    atomic_write_json(state, {"version": AGENT_STATE_VERSION, "transport": "named_pipe", "pipe": pipe, **protected,
                              "pid": os.getpid(), "user_sid": _current_user_sid_string(),
                              "bridge_revision": "interop-test"})
    expected = tmp_path / "expected.txt"
    expected.write_text(f"{token}\n{os.getpid()}\n{pipe}\n", encoding="utf-8")

    exe, env = dotnet
    if not (TESTS.parent / "obj" / "project.assets.json").is_file():
        pytest.skip("the C# test project is not restored (run `dotnet restore` first; this test never restores)")
    env.update(LGK_INTEROP_AGENT_STATE=str(state), LGK_INTEROP_EXPECTED=str(expected))
    result = subprocess.run([exe, "test", str(TESTS), "-c", "Release", "--no-restore", "--filter",
                             "FullyQualifiedName~PythonInteropTests"],
                            capture_output=True, text=True, env=env, timeout=600, cwd=str(TESTS.parent))
    tail = result.stdout[-3000:]
    assert result.returncode == 0, tail
    assert re.search(r"Passed!\s+-\s+Failed:\s+0,\s+Passed:\s+1,", tail), tail
