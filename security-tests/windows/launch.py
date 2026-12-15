"""Start a scratch LocalGateKeys (source or frozen) with its own data folder and a CDP port.

Usage: launch.py source|frozen <data_dir> <cdp_port>
Prints the PID. Refuses data folders outside the pentest scratch area.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get("LGK_PENTEST_SCRATCH", ""))


def main() -> None:
    if len(sys.argv) != 4 or sys.argv[1] not in ("source", "frozen"):
        raise SystemExit("usage: launch.py source|frozen <data_dir> <cdp_port>")
    mode, data_dir, port = sys.argv[1], Path(sys.argv[2]).resolve(), int(sys.argv[3])
    if not SCRATCH.parts or SCRATCH.resolve() not in data_dir.parents:
        raise SystemExit("data dir must be under LGK_PENTEST_SCRATCH")
    env = dict(os.environ)
    env["LOCALGATEKEYS_DATA_DIR"] = str(data_dir)
    env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = f"--remote-debugging-port={port}"
    data_dir.mkdir(parents=True, exist_ok=True)
    if mode == "source":
        env["PYTHONPATH"] = str(REPO / "src")
        command = [str(REPO / ".venv" / "Scripts" / "pythonw.exe"),
                   str(Path(__file__).with_name("lgk_agent_entry_pentest.py"))]
    else:
        command = [str(SCRATCH / "dist-pentest" / "LocalGateKeys" / "LocalGateKeys.exe")]
    process = subprocess.Popen(command, env=env, cwd=str(data_dir), creationflags=0x00000200)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args -- Only fixed harness executables are selected; arguments are a list, without a shell.
    print(process.pid)


if __name__ == "__main__":
    main()
