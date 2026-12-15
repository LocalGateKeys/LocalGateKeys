"""Dump and search a scratch LocalGateKeys process tree for known test secrets.

Usage (product venv, PYTHONPATH=src so the data key can be unwrapped for the search):
    memscan.py <root_pid> <secrets.json> <vault.json> <dump_dir> <label> [--no-dump]

For the root process and every child (WebView2 browser/renderer/GPU processes) it writes a
full-memory minidump (MiniDumpWriteDump, MiniDumpWithFullMemory) and counts each secret as
UTF-8 and UTF-16LE, plus the raw 32-byte data key and its hex/base64 forms. Refuses any
process whose tree is not rooted in a process with LOCALGATEKEYS_DATA_DIR under
LGK_PENTEST_SCRATCH (never the owner's app). Dumps are deleted after scanning unless
LGK_KEEP_DUMPS=1.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import json
import os
import sys
import time
from pathlib import Path

import psutil

def _scratch_root() -> Path:
    """LGK_PENTEST_SCRATCH as a resolved absolute folder; an empty or relative value is refused."""
    raw = os.environ.get("LGK_PENTEST_SCRATCH", "")
    if not raw or not os.path.isabs(raw):
        raise SystemExit("refusing: LGK_PENTEST_SCRATCH must be set to an absolute scratch folder")
    return Path(raw).resolve()


SCRATCH = _scratch_root()


def _under_scratch(data_dir: str) -> bool:
    """True only for a non-empty absolute data dir inside SCRATCH (not a sibling that shares its prefix)."""
    if not data_dir or not os.path.isabs(data_dir):
        return False
    return Path(os.path.normcase(str(Path(data_dir).resolve()))).is_relative_to(
        Path(os.path.normcase(str(SCRATCH))))
PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, PROCESS_DUP_HANDLE = 0x0400, 0x0010, 0x0040
MiniDumpWithFullMemory = 0x2
GENERIC_WRITE, CREATE_ALWAYS = 0x40000000, 2

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.CreateFileW.restype = wt.HANDLE
kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
dbghelp.MiniDumpWriteDump.argtypes = [wt.HANDLE, wt.DWORD, wt.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                      ctypes.c_void_p, ctypes.c_void_p]


def ours(root: psutil.Process) -> bool:
    try:
        return _under_scratch(root.environ().get("LOCALGATEKEYS_DATA_DIR", ""))
    except psutil.Error:
        return False


def dump(pid: int, path: Path) -> bool:
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, False, pid)
    if not process:
        return False
    handle = kernel32.CreateFileW(str(path), GENERIC_WRITE, 0, None, CREATE_ALWAYS, 0x80, None)
    try:
        return bool(dbghelp.MiniDumpWriteDump(process, pid, handle, MiniDumpWithFullMemory, None, None, None))
    finally:
        kernel32.CloseHandle(handle)
        kernel32.CloseHandle(process)


def needles(secrets: dict, key: bytes | None) -> dict[str, list[bytes]]:
    out: dict[str, list[bytes]] = {}
    for name, value in secrets.items():
        out[name] = [value.encode("utf-8"), value.encode("utf-16-le")]
    if key:
        out["data_key"] = [key, key.hex().encode(), key.hex().encode("utf-16-le"), base64.b64encode(key)]
    return out


def data_key(secrets: dict, vault: Path) -> bytes | None:
    try:
        from localvault.secret_text import SecretText
        from localvault.vault import _read_vault_header, _unwrap_password_wrapper

        header, _ = _read_vault_header(vault)
        return bytes(_unwrap_password_wrapper(header, SecretText.from_str(secrets["master"])))
    except Exception as exc:  # noqa: BLE001
        print("data key not derived:", type(exc).__name__, exc)
        return None


def main() -> None:
    root_pid, secrets_path, vault, dump_dir, label = sys.argv[1:6]
    keep = os.environ.get("LGK_KEEP_DUMPS") == "1"
    root = psutil.Process(int(root_pid))
    if not ours(root):
        raise SystemExit(f"refusing pid {root_pid}: not a scratch LocalGateKeys")
    secrets = json.loads(Path(secrets_path).read_text())
    key = data_key(secrets, Path(vault))
    patterns = needles(secrets, key)
    results = {"label": label, "time": time.strftime("%H:%M:%S"), "processes": []}
    for proc in [root] + root.children(recursive=True):
        try:
            name = proc.name()
        except psutil.Error:
            continue
        path = Path(dump_dir) / f"{label}-{proc.pid}-{name}.dmp"
        if not dump(proc.pid, path):
            results["processes"].append({"pid": proc.pid, "name": name, "error": ctypes.get_last_error()})
            continue
        blob = path.read_bytes()
        counts = {n: [blob.count(p) for p in ps] for n, ps in patterns.items()}
        hits = {n: c for n, c in counts.items() if any(c)}
        try:
            cmd = " ".join(proc.cmdline())
            kind = "renderer" if "--type=renderer" in cmd else "gpu" if "--type=gpu" in cmd else \
                "utility" if "--type=utility" in cmd else "crashpad" if "crashpad" in cmd else \
                "browser" if name.lower().startswith("msedgewebview2") else "app"
        except psutil.Error:
            kind = "?"
        results["processes"].append({"pid": proc.pid, "name": name, "kind": kind, "mb": len(blob) >> 20,
                                     "hits": hits})
        del blob
        if not keep:
            path.unlink()
    print(json.dumps(results))


if __name__ == "__main__":
    main()
