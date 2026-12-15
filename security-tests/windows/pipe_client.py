"""Talk to a scratch LocalGateKeys agent pipe as a process that is NOT the browser/native host.

Same-user attacker model: we can read agent-state.json and DPAPI-unprotect the token (CryptUnprotectData
with the published entropy), then connect to the named pipe and send framed requests, exactly as the real
host would. The question is whether the server's peer pin + browser-ancestry checks refuse us anyway.

Usage: pipe_client.py <data_dir> <action-json> [--no-token] [--raw <hex>]
Prints the server's framed reply.
"""
from __future__ import annotations

import base64
import json
import struct
import sys
from pathlib import Path

import win32crypt
import win32file
import win32pipe

AGENT_TOKEN_ENTROPY = b"LocalGateKeys.agent-token.v1"


def state(data_dir: Path) -> dict:
    return json.loads((data_dir / "agent-state.json").read_text())


def token(st: dict) -> str:
    if st.get("protection") == "dpapi-user":
        blob = base64.b64decode(st["token"])
        out = win32crypt.CryptUnprotectData(blob, AGENT_TOKEN_ENTROPY, None, None, 0)
        return out[1].decode("utf-8")
    return st["token"]


def send(pipe: str, payload: dict | None, raw: bytes | None = None) -> dict | str:
    handle = win32file.CreateFile(pipe, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None,
                                  win32file.OPEN_EXISTING, 0x00100000 | 0x00010000, None)
    win32pipe.SetNamedPipeHandleState(handle, win32pipe.PIPE_READMODE_BYTE, None, None)
    body = raw if raw is not None else json.dumps(payload).encode("utf-8")
    win32file.WriteFile(handle, struct.pack(">I", len(body)) + body)
    header = win32file.ReadFile(handle, 4)[1]
    length = struct.unpack(">I", header)[0]
    data = b""
    while len(data) < length:
        data += win32file.ReadFile(handle, length - len(data))[1]
    win32file.CloseHandle(handle)
    try:
        return json.loads(data)
    except ValueError:
        return data.decode("utf-8", "replace")


def main() -> None:
    data_dir = Path(sys.argv[1])
    st = state(data_dir)
    pipe = st["pipe"]
    if "--raw" in sys.argv:
        print(json.dumps(send(pipe, None, raw=bytes.fromhex(sys.argv[sys.argv.index("--raw") + 1]))))
        return
    payload = json.loads(sys.argv[2])
    if "--no-token" not in sys.argv:
        payload["token"] = token(st)
    print(json.dumps(send(pipe, payload)))


if __name__ == "__main__":
    main()
