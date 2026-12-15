"""Shrink a crashing input while it keeps the same crash signature (ExcType@file:line of the last localvault frames).

    python minimize.py TARGET INPUT OUTPUT

JSON inputs are first shrunk structurally (drop keys / list items, shorten strings), then byte-wise (ddmin chunks).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from run import load_targets, setup_env


def main() -> None:
    name, src, dst = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    setup_env()
    import engine
    t = load_targets(name)[name]
    t.seeds()  # some harnesses keep state their seed builders create

    def sig(data: bytes) -> str | None:
        try:
            t.run(data)
        except t.expected:
            return None
        except BaseException as exc:  # noqa: BLE001
            return engine.signature(exc)
        return None

    data = src.read_bytes()
    want = sig(data)
    if want is None:
        raise SystemExit("input does not crash")
    print("signature:", want)

    def ok(d: bytes) -> bool:
        return sig(d) == want

    # structural JSON pass
    try:
        doc = json.loads(data)
    except ValueError:
        doc = None
    if doc is not None:
        changed = True
        while changed:
            changed = False
            for path in engine._paths(doc):
                if not path:
                    continue
                parent = engine._get(doc, path[:-1])
                key = path[-1]
                trial_parent = parent.copy()
                if isinstance(trial_parent, dict):
                    trial_parent.pop(key, None)
                elif isinstance(trial_parent, list) and isinstance(key, int) and key < len(trial_parent):
                    trial_parent.pop(key)
                else:
                    continue
                trial = _replace(doc, path[:-1], trial_parent)
                enc = json.dumps(trial, separators=(",", ":")).encode()
                if ok(enc):
                    doc, data, changed = trial, enc, True
                    break
        if ok(json.dumps(doc, separators=(",", ":")).encode()):
            data = json.dumps(doc, separators=(",", ":")).encode()
    # byte ddmin
    chunk = max(1, len(data) // 2)
    while chunk >= 1:
        i = 0
        progressed = False
        while i < len(data):
            trial = data[:i] + data[i + chunk:]
            if trial and ok(trial):
                data = trial
                progressed = True
            else:
                i += chunk
        if not progressed:
            chunk //= 2
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    print(f"minimised to {len(data)} bytes -> {dst}")


def _replace(doc, path, value):
    if not path:
        return value
    out = doc.copy()
    out[path[0]] = _replace(doc[path[0]], path[1:], value)
    return out


if __name__ == "__main__":
    main()
