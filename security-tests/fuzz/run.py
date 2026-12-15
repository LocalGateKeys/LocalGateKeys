"""Supervisor: python run.py TARGET [--seconds N] [--seed S] [--out DIR]

Runs the worker in a child process and restarts it after a hang or memory blow-up, saving the input that
caused it under <out>/<target>/crashes. Also: ``--repro FILE`` runs one input once and prints the outcome;
``--list`` prints the target names.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SCRATCH = Path(os.environ.get("LGK_FUZZ_SCRATCH", str(Path(tempfile.gettempdir()) / "lgk-fuzz")))


def setup_env() -> None:
    data = SCRATCH / "datadir"
    data.mkdir(parents=True, exist_ok=True)
    os.environ["LOCALGATEKEYS_DATA_DIR"] = str(data)
    sys.path.insert(0, str(REPO / "src"))
    sys.path.insert(0, str(HERE))


def load_targets(name: str | None = None) -> dict:
    import importlib
    out = {}
    files = sorted((HERE / "targets").glob("t_*.py"))
    if name is not None:  # import only the harness that defines the target
        files = [p for p in files if f'"{name}": Target(' in p.read_text("utf-8")] or files
    for p in files:
        try:
            mod = importlib.import_module(f"targets.{p.stem}")
        except Exception as exc:  # noqa: BLE001 - one broken harness must not stop the others
            print(f"harness {p.stem} failed to load: {exc!r}", file=sys.stderr)
            continue
        out.update(mod.TARGETS)
    return out


def worker(name: str, seconds: float, seed: int, outdir: Path, hang: float, rss: int) -> None:
    setup_env()
    import engine
    targets = load_targets(name)
    t = targets[name]
    w = engine.Worker(t, outdir, seed)
    w.start_watchdogs(hang, rss)
    cov = engine.Coverage()
    w.loop(seconds, cov)


def repro(name: str, path: Path) -> None:
    setup_env()
    import traceback
    targets = load_targets(name)
    t = targets[name]
    t.seeds()  # some harnesses keep state their seed builders create
    data = path.read_bytes()
    t0 = time.perf_counter()
    try:
        r = t.run(data)
    except t.expected as e:
        print("rejected cleanly:", type(e).__name__, str(e)[:200])
    except BaseException as e:  # noqa: BLE001
        traceback.print_exc()
        print("CRASH", type(e).__name__)
    else:
        print("accepted:", repr(r)[:300])
        if t.oracle:
            print("oracle:", t.oracle(data, r))
    print(f"time {time.perf_counter() - t0:.3f}s")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?")
    ap.add_argument("--seconds", type=float, default=600)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", type=Path, default=SCRATCH / "runs")
    ap.add_argument("--hang", type=float, default=20.0)
    ap.add_argument("--rss-mb", type=int, default=1500)
    ap.add_argument("--worker", action="store_true")
    ap.add_argument("--repro", type=Path)
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if a.list:
        setup_env()
        print("\n".join(sorted(load_targets())))
        return
    if a.repro:
        repro(a.target, a.repro)
        return
    outdir = a.out / a.target
    if a.worker:
        worker(a.target, a.seconds, a.seed, outdir, a.hang, a.rss_mb * 1024 * 1024)
        return
    outdir.mkdir(parents=True, exist_ok=True)
    deadline = time.time() + a.seconds
    restarts = 0
    seed = a.seed
    while time.time() < deadline - 5:
        left = deadline - time.time()
        cmd = [sys.executable, str(Path(__file__)), a.target, "--worker", "--seconds", str(left), "--seed", str(seed),
               "--out", str(a.out), "--hang", str(a.hang), "--rss-mb", str(a.rss_mb)]
        rc = subprocess.call(cmd, timeout=left + 120)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args -- Fixed Python executable and argument list, no shell.
        if rc == 0:
            break
        restarts += 1
        seed += 1000
        if not (outdir / "current.bin").exists():
            print(f"[{a.target}] worker failed before starting (rc={rc})", flush=True)
            break
        cur = (outdir / "current.bin").read_bytes()
        n = struct.unpack("<Q", cur[:8])[0]
        data = cur[8:8 + n]
        kind = {70: "hang", 71: "oom"}.get(rc, f"exit{rc & 0xFFFFFFFF:x}")
        if rc not in (70, 71) and rc != 1:
            # faulthandler exit uses code 1; treat 1 as hang when the trace file has content
            pass
        if rc == 1:
            if (outdir / "hang_trace.txt").exists() and (outdir / "hang_trace.txt").stat().st_size:
                kind = "hang"
            else:
                print(f"[{a.target}] worker failed (rc=1, no hang trace): harness error", flush=True)
                break
        h = hashlib.sha1(data).hexdigest()[:12]
        (outdir / "crashes").mkdir(exist_ok=True)
        (outdir / "crashes" / f"{kind}-{h}.bin").write_bytes(data)
        trace = (outdir / "hang_trace.txt").read_text("utf-8", "replace") if (outdir / "hang_trace.txt").exists() else ""
        (outdir / "crashes" / f"{kind}-{h}.txt").write_text(f"{kind} rc={rc}\n{trace[-4000:]}", "utf-8")
        print(f"[{a.target}] worker exited rc={rc} ({kind}); input saved; restart {restarts}", flush=True)
        if restarts > 30:
            print("too many restarts; stopping", flush=True)
            break
    with (outdir / "stats.jsonl").open("a") as f:
        f.write(json.dumps({"supervisor_restarts": restarts}) + "\n")


if __name__ == "__main__":
    main()
