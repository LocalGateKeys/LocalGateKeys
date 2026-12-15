"""Small coverage-guided mutation fuzzer for LocalGateKeys parsers (Windows, CPython 3.12+).

Coverage comes from ``sys.monitoring`` LINE and BRANCH events restricted to ``src/localvault``. Every
location reports once and is then disabled, so the cost after warm-up is close to zero and "new
coverage" means a line or branch direction this process has never reached before.

A worker runs one target in-process. The supervisor (``run.py``) restarts it after a hang (faulthandler
watchdog) or a memory blow-up (RSS watchdog) and records the input that caused it; the input under test is
mirrored into a small memory-mapped file before every execution so it survives ``os._exit``.
"""
from __future__ import annotations

import base64
import faulthandler
import hashlib
import json
import mmap
import os
import random
import struct
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent
SRC_MARK = os.sep + "localvault" + os.sep
EXIT_HANG = 70
EXIT_OOM = 71
MAX_LEN = 64 * 1024
MIRROR = 8 * 1024 * 1024


# ---------------------------------------------------------------- coverage
class Coverage:
    TOOL = 4

    def __init__(self) -> None:
        self.count = 0
        self.fresh = 0
        mon = sys.monitoring
        try:
            mon.use_tool_id(self.TOOL, "lgkfuzz")
        except ValueError:
            pass
        ev = mon.events
        events = ev.LINE
        for name in ("BRANCH_LEFT", "BRANCH_RIGHT"):
            if hasattr(ev, name):
                events |= getattr(ev, name)
        if events == ev.LINE and hasattr(ev, "BRANCH"):
            events |= ev.BRANCH
        mon.register_callback(self.TOOL, ev.LINE, self._line)
        for name in ("BRANCH_LEFT", "BRANCH_RIGHT", "BRANCH"):
            if hasattr(ev, name):
                mon.register_callback(self.TOOL, getattr(ev, name), self._branch)
        self._disable = mon.DISABLE
        mon.set_events(self.TOOL, events)

    def _line(self, code, line):
        if SRC_MARK in code.co_filename:
            self.count += 1
            self.fresh += 1
        return self._disable

    def _branch(self, code, src, dst):
        if SRC_MARK in code.co_filename:
            self.count += 1
            self.fresh += 1
        return self._disable

    def take(self) -> int:
        n, self.fresh = self.fresh, 0
        return n


# ---------------------------------------------------------------- mutation
INTERESTING_BYTES = [b"\x00", b"\xff", b"\x7f", b"\x80", b'"', b"\\", b"{", b"}", b"[", b"]", b",", b":",
                     b"\n", b"\r", b" ", b"0", b"-", b"9", b"e", b"=", b"+", b"/", b"\xc0", b"\xed\xa0\x80",
                     b"\\u0000", b"\\ud800", b"1e999", b"-0", b"18446744073709551616", b"%", b"..", b"/..\\"]
INTERESTING_INTS = [0, 1, -1, 2, 7, 8, 12, 16, 31, 32, 64, 127, 128, 255, 256, 1024, 65535, 65536,
                    2**31 - 1, 2**31, 2**32, 2**53 - 1, 2**53, 2**53 + 1, 2**63 - 1, -(2**63), 10**18]
INTERESTING_STRS = ["", "a", "A" * 300, "\x00", "‮", "퟿", "..\\..\\x", "../../x", "=cmd|' /C calc'!A0",
                    "https://", "javascript:alert(1)", "otpauth://totp/x?secret=A", "￿", "0", "-1", "1e400",
                    "AAAA", "====", "null", "true", "x" * 5000, "İ", "ß", "\r\n", "%00", "CON", "a/b", "a\\b"]


def _rand_bytes(rng: random.Random, n: int) -> bytes:
    return rng.getrandbits(8 * n).to_bytes(n, "little") if n else b""


def mutate_bytes(rng: random.Random, data: bytes, corpus: list[bytes], dictionary: list[bytes]) -> bytes:
    buf = bytearray(data)
    for _ in range(1 << rng.randrange(4)):
        n = len(buf)
        c = rng.randrange(14)
        if c == 0 and n:
            i = rng.randrange(n); buf[i] ^= 1 << rng.randrange(8)
        elif c == 1 and n:
            buf[rng.randrange(n)] = rng.randrange(256)
        elif c == 2 and n:
            i = rng.randrange(n); buf[i:i + rng.randint(0, 2)] = rng.choice(INTERESTING_BYTES)
        elif c == 3 and n > 1:
            i = rng.randrange(n); del buf[i:i + rng.choice((1, 2, 4, 8, 32, 256))]
        elif c == 4 and n:
            i = rng.randrange(n); j = min(n, i + rng.randint(1, 64)); buf[rng.randrange(n + 1):0] = buf[i:j]
        elif c == 5:
            i = rng.randrange(n + 1); buf[i:i] = _rand_bytes(rng, rng.randint(1, 16))
        elif c == 6 and n > 1:
            del buf[rng.randrange(1, n):]
        elif c == 7 and n >= 4:
            i = rng.randrange(n - 3)
            fmt = rng.choice(("<I", ">I", "<i", ">i"))
            try:
                buf[i:i + 4] = struct.pack(fmt, rng.choice(INTERESTING_INTS) & 0xFFFFFFFF if "I" in fmt else
                                           max(-2**31, min(2**31 - 1, rng.choice(INTERESTING_INTS))))
            except struct.error:
                pass
        elif c == 8 and n:
            # ASCII number tweak
            digits = [k for k in range(n) if 48 <= buf[k] <= 57]
            if digits:
                k = rng.choice(digits)
                buf[k:k + 1] = str(rng.choice(INTERESTING_INTS)).encode()
        elif c == 9 and dictionary:
            i = rng.randrange(n + 1); tok = rng.choice(dictionary)
            if rng.random() < 0.5:
                buf[i:i] = tok
            else:
                buf[i:i + len(tok)] = tok
        elif c == 10 and corpus:
            other = rng.choice(corpus)
            if other:
                i = rng.randrange(n + 1); a = rng.randrange(len(other)); b = min(len(other), a + rng.randint(1, 512))
                buf[i:] = other[a:b] + buf[i:] if rng.random() < 0.5 else other[a:b]
        elif c == 11 and n:
            i = rng.randrange(n); buf[i:i + 1] = buf[i:i + 1] * rng.choice((2, 16, 256, 4096))
        elif c == 12 and n > 2:
            i, j = rng.randrange(n), rng.randrange(n); buf[i], buf[j] = buf[j], buf[i]
        elif n:
            i = rng.randrange(n); buf[i] = (buf[i] + rng.choice((1, -1, 16, -16))) & 0xFF
    return bytes(buf[:MAX_LEN])


def _paths(v: Any, prefix: tuple = ()) -> list[tuple]:
    out = [prefix]
    if isinstance(v, dict):
        for k, x in v.items():
            out.extend(_paths(x, prefix + (k,)))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            out.extend(_paths(x, prefix + (i,)))
    return out


def _get(v: Any, path: tuple) -> Any:
    for p in path:
        v = v[p]
    return v


def random_value(rng: random.Random, depth: int = 0) -> Any:
    c = rng.randrange(12 if depth < 3 else 8)
    if c == 0:
        return None
    if c == 1:
        return rng.random() < 0.5
    if c == 2:
        return rng.choice(INTERESTING_INTS) * rng.choice((1, -1))
    if c == 3:
        return rng.choice((0.5, -0.0, 1e308, 1.0, 3.0, 1e-320))
    if c == 4:
        return rng.choice(INTERESTING_STRS)
    if c == 5:
        return base64.b64encode(_rand_bytes(rng, rng.choice((0, 1, 12, 16, 32, 33, 64)))).decode()
    if c == 6:
        return "".join(chr(rng.choice((rng.randrange(32, 127), rng.randrange(0x80, 0x800), rng.randrange(0x800, 0xD800), 0x10FFFF)))
                       for _ in range(rng.randint(0, 20)))
    if c == 7:
        return hashlib.sha256(_rand_bytes(rng, 8)).hexdigest()[: rng.choice((8, 16, 32, 64))]
    if c in (8, 9):
        return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {rng.choice(INTERESTING_STRS[:6] + ["id", "version", "format", "kind", "type"]): random_value(rng, depth + 1)
            for _ in range(rng.randint(0, 3))}


def mutate_json(rng: random.Random, doc: Any, dict_keys: list[str], corpus_docs: list[Any]) -> Any:
    doc = json.loads(json.dumps(doc))
    for _ in range(rng.randint(1, 3)):
        paths = _paths(doc)
        path = rng.choice(paths)
        if not path:
            if rng.random() < 0.1:
                doc = random_value(rng)
            continue
        parent = _get(doc, path[:-1])
        key = path[-1]
        cur = parent[key]
        c = rng.randrange(12)
        if c == 0:
            parent[key] = random_value(rng)
        elif c == 1:
            if isinstance(parent, dict):
                del parent[key]
            else:
                parent.pop(key)
        elif c == 2 and isinstance(parent, dict):
            parent[rng.choice(dict_keys or ["x"])] = random_value(rng) if rng.random() < 0.5 else json.loads(json.dumps(cur))
        elif c == 3 and isinstance(cur, str):
            b = cur.encode("utf-8", "surrogatepass")
            nb = mutate_bytes(rng, b, [], [])
            parent[key] = nb.decode("utf-8", "replace")
        elif c == 4 and isinstance(cur, int) and not isinstance(cur, bool):
            parent[key] = rng.choice((cur + 1, cur - 1, -cur, cur * 2**rng.randrange(64), rng.choice(INTERESTING_INTS), float(cur), str(cur), True))
        elif c == 5 and isinstance(cur, list):
            if cur and rng.random() < 0.5:
                cur.append(json.loads(json.dumps(rng.choice(cur))))
            elif cur:
                rng.shuffle(cur)
            else:
                cur.append(random_value(rng))
        elif c == 6 and isinstance(cur, list) and cur:
            parent[key] = cur * rng.choice((2, 50, 1000)) if len(json.dumps(cur)) < 200 else cur[:1]
        elif c == 7 and isinstance(cur, str):
            parent[key] = cur * rng.choice((2, 100)) if len(cur) < 200 else cur[: len(cur) // 2]
        elif c == 8 and corpus_docs:
            other = rng.choice(corpus_docs)
            ops = _paths(other)
            parent[key] = json.loads(json.dumps(_get(other, rng.choice(ops))))
        elif c == 9 and isinstance(cur, str):
            # base64 aware: decode, mutate, re-encode
            try:
                raw = base64.b64decode(cur, validate=True)
                parent[key] = base64.b64encode(mutate_bytes(rng, raw, [], [])).decode()
            except Exception:
                parent[key] = cur + "="
        elif c == 10:
            parent[key] = [cur] if rng.random() < 0.5 else {"x": cur}
        elif isinstance(cur, dict) and rng.random() < 0.5:
            cur[rng.choice(dict_keys or ["x"])] = random_value(rng)
    return doc


def dump_json(rng: random.Random, doc: Any) -> bytes:
    c = rng.randrange(4)
    if c == 0:
        return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass")
    if c == 1:
        return json.dumps(doc, separators=(",", ":")).encode()
    if c == 2:
        return json.dumps(doc, indent=1, sort_keys=True).encode()
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


# ---------------------------------------------------------------- target
@dataclass
class Target:
    name: str
    run: Callable[[bytes], Any]
    seeds: Callable[[], list[bytes]]
    expected: tuple[type[BaseException], ...] = ()
    kind: str = "bytes"  # "bytes" | "json" | "text"
    dictionary: list[bytes] = field(default_factory=list)
    slow_seconds: float = 2.0
    #: optional: callable(data) -> bool; True when an *accepted* input violates a security invariant
    oracle: Callable[[bytes, Any], str | None] | None = None
    #: maps fuzz bytes into the bytes the target sees (e.g. re-encrypt a mutated plaintext)
    max_len: int = MAX_LEN


def signature(exc: BaseException) -> str:
    tb = traceback.extract_tb(exc.__traceback__)
    frames = [f for f in tb if SRC_MARK in f.filename] or tb[-1:]
    where = ";".join(f"{Path(f.filename).name}:{f.lineno}" for f in frames[-2:])
    return f"{type(exc).__name__}@{where}"


class Worker:
    def __init__(self, target: Target, outdir: Path, seed: int) -> None:
        self.t = target
        self.out = outdir
        (outdir / "corpus").mkdir(parents=True, exist_ok=True)
        (outdir / "crashes").mkdir(exist_ok=True)
        (outdir / "slow").mkdir(exist_ok=True)
        self.rng = random.Random(seed)
        self.corpus: list[bytes] = []
        self.docs: list[Any] = []
        self.seen_sigs: set[str] = set()
        for p in (outdir / "crashes").glob("*.txt"):
            self.seen_sigs.add(p.read_text("utf-8").splitlines()[0])
        self.execs = 0
        self.accepted = 0
        self.rejected = 0
        self.findings = 0
        self.dict_keys: list[str] = []
        self.cur_path = outdir / "current.bin"
        self.cur_path.write_bytes(b"\0" * (MIRROR + 8))
        self._fh = open(self.cur_path, "r+b")
        self.cur = mmap.mmap(self._fh.fileno(), MIRROR + 8)
        self.slowest = 0.0

    # -- watchdogs
    def start_watchdogs(self, hang_s: float, rss_limit: int) -> None:
        self.hang_s = hang_s
        self._hangfile = open(self.out / "hang_trace.txt", "w")
        import psutil
        proc = psutil.Process()

        def rss_watch() -> None:
            while True:
                time.sleep(0.2)
                try:
                    if proc.memory_info().rss > rss_limit:
                        self.cur.flush()
                        os._exit(EXIT_OOM)
                except Exception:
                    pass
        threading.Thread(target=rss_watch, daemon=True).start()

    def _arm(self) -> None:
        faulthandler.dump_traceback_later(self.hang_s, exit=True, file=self._hangfile)

    # -- execution
    def _mirror(self, data: bytes) -> None:
        data = data[:MIRROR]
        self.cur[0:8] = struct.pack("<Q", len(data))
        self.cur[8:8 + len(data)] = data

    def execute(self, data: bytes) -> tuple[bool, BaseException | None, float]:
        self._mirror(data)
        self._arm()
        t0 = time.perf_counter()
        exc = None
        result = None
        try:
            result = self.t.run(data)
        except self.t.expected as e:  # clean rejection
            self.rejected += 1
            result = e
        except RecursionError as e:
            exc = e
        except Exception as e:  # noqa: BLE001
            exc = e
        else:
            self.accepted += 1
        dt = time.perf_counter() - t0
        faulthandler.cancel_dump_traceback_later()
        self.execs += 1
        if exc is not None:
            self._crash(data, exc)
        elif self.t.oracle is not None and not isinstance(result, BaseException):
            msg = None
            try:
                msg = self.t.oracle(data, result)
            except Exception as e:  # noqa: BLE001
                msg = f"oracle error {e!r}"
            if msg:
                self._record("oracle", msg, data, msg)
        if dt > self.t.slow_seconds:
            t1 = time.perf_counter()  # re-run once: a pause from another process is not a finding
            self._arm()
            try:
                self.t.run(data)
            except BaseException:  # noqa: BLE001
                pass
            faulthandler.cancel_dump_traceback_later()
            dt2 = time.perf_counter() - t1
            if dt2 > self.t.slow_seconds:
                self._slow(data, min(dt, dt2))
        return exc is None, exc, dt

    def _record(self, kind: str, sig: str, data: bytes, detail: str) -> None:
        if sig in self.seen_sigs:
            return
        self.seen_sigs.add(sig)
        self.findings += 1
        h = hashlib.sha1(data).hexdigest()[:12]
        (self.out / "crashes" / f"{kind}-{h}.bin").write_bytes(data)
        (self.out / "crashes" / f"{kind}-{h}.txt").write_text(sig + "\n" + detail, "utf-8")
        print(f"[{self.t.name}] NEW {kind}: {sig}", flush=True)

    def _crash(self, data: bytes, exc: BaseException) -> None:
        sig = signature(exc)
        self._record("crash", sig, data, "".join(traceback.format_exception(exc))[-6000:])

    def _slow(self, data: bytes, dt: float) -> None:
        if dt > self.slowest * 1.5:
            self.slowest = dt
            h = hashlib.sha1(data).hexdigest()[:12]
            (self.out / "slow" / f"slow-{dt:.2f}s-{h}.bin").write_bytes(data)
            print(f"[{self.t.name}] slow input {dt:.2f}s len={len(data)}", flush=True)

    def _add(self, data: bytes) -> None:
        self.corpus.append(data)
        if self.t.kind == "json":
            try:
                d = json.loads(data)
                self.docs.append(d)
                for p in _paths(d):
                    if p and isinstance(p[-1], str) and p[-1] not in self.dict_keys:
                        self.dict_keys.append(p[-1])
            except Exception:
                pass

    def mutate(self) -> bytes:
        # prefer recent, smaller entries
        n = len(self.corpus)
        idx = n - 1 - min(n - 1, int(self.rng.expovariate(1 / max(1, n / 3))))
        base = self.corpus[idx]
        if self.t.kind == "json" and self.docs and self.rng.random() < 0.6:
            doc = self.rng.choice(self.docs[-200:] if self.rng.random() < 0.7 else self.docs)
            try:
                return dump_json(self.rng, mutate_json(self.rng, doc, self.dict_keys, self.docs))[: self.t.max_len]
            except (ValueError, RecursionError, TypeError, OverflowError):
                pass
        return mutate_bytes(self.rng, base, self.corpus, self.t.dictionary)[: self.t.max_len]

    def loop(self, seconds: float, cov: Coverage, stats_every: float = 30.0) -> None:
        seeds = self.t.seeds()
        disk = sorted((self.out / "corpus").glob("*"))
        for d in seeds + [p.read_bytes() for p in disk]:
            self.execute(d)
            cov.take()
            self._add(d)
        start = last = time.time()
        stats = self.out / "stats.jsonl"
        while time.time() - start < seconds:
            data = self.mutate()
            self.execute(data)
            if cov.take():
                self._add(data)
                (self.out / "corpus" / hashlib.sha1(data).hexdigest()[:16]).write_bytes(data)
            now = time.time()
            if now - last > stats_every:
                last = now
                rec = {"t": round(now - start), "execs": self.execs, "cov": cov.count, "corpus": len(self.corpus),
                       "accepted": self.accepted, "rejected": self.rejected, "findings": self.findings,
                       "eps": round(self.execs / (now - start), 1)}
                with stats.open("a") as f:
                    f.write(json.dumps(rec) + "\n")
        rec = {"t": round(time.time() - start), "execs": self.execs, "cov": cov.count, "corpus": len(self.corpus),
               "accepted": self.accepted, "rejected": self.rejected, "findings": self.findings, "final": True}
        with stats.open("a") as f:
            f.write(json.dumps(rec) + "\n")
        print(json.dumps(rec), flush=True)
