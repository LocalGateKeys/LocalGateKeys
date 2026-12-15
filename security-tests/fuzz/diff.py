"""Python vs Kotlin (android/lgk-core) differential fuzzing.

    python diff.py TARGET [--seconds N] [--batch 2000] [--seed S]

Mutates the app's own seeds, runs the desktop parser in-process and the Kotlin parser (kotlin/Diff.java, one JVM per
batch) on the same bytes, and records: accept/reject disagreements, different parse results, Kotlin exceptions
outside each target's domain exception, and slow inputs. Output: scratch fuzz/diff/<target>/.
Build the Java side first:  javac -cp <lgk-core.jar;kotlin-stdlib;bcprov> -d <scratch>/fuzz/kclasses kotlin/Diff.java
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCRATCH = Path(os.environ.get("LGK_FUZZ_SCRATCH", str(Path(tempfile.gettempdir()) / "lgk-fuzz")))
# Always the scratch data dir (as run.py's setup_env does): an inherited value could be a real profile.
os.environ["LOCALGATEKEYS_DATA_DIR"] = str(SCRATCH / "datadir")
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "targets"))
sys.path.insert(0, str(REPO / "src"))

from engine import dump_json, mutate_bytes, mutate_json  # noqa: E402

GRADLE = Path.home() / ".gradle" / "caches" / "modules-2" / "files-2.1"


def classpath() -> str:
    jars = [REPO / "android" / "lgk-core" / "build" / "libs" / "lgk-core.jar",
            next((GRADLE / "org.jetbrains.kotlin" / "kotlin-stdlib" / "2.4.21").glob("*/kotlin-stdlib-2.4.21.jar")),
            next((GRADLE / "org.bouncycastle" / "bcprov-jdk18on" / "1.86").glob("*/bcprov-jdk18on-1.86.jar")),
            SCRATCH / "kclasses"]
    return os.pathsep.join(str(j) for j in jars)


# Kotlin exceptions that are each parser's documented "bad input" answer.
DOMAIN = {
    "json": {"app.localgatekeys.core.json.JsonException"},
    "otpauth": {"app.localgatekeys.core.totp.TotpException"},
    "lanmsg": {"app.localgatekeys.core.lan.LanSyncException"},
    "share": {"app.localgatekeys.core.share.ShareException"},
    "removal": {"app.localgatekeys.core.sync.RemovalException"},
    "keyring": {"app.localgatekeys.core.keyring.KeyringException"},
    "view": {"app.localgatekeys.core.group.SyncFormatException", "app.localgatekeys.core.sync.SyncFormatException"},
    "hello": {"app.localgatekeys.core.lan.TransportException", "app.localgatekeys.core.lan.HelloVersionException",
              "app.localgatekeys.core.lan.LanTransportException"},
    "pairqr": {"app.localgatekeys.core.lan.PairingException"},
    "phone": {"app.localgatekeys.core.backup.PhoneBackupException"},
}


def _py_target(name: str):
    """Returns (python parser -> summary string, seeds, json kind?, wrap(bytes)->bytes for the Kotlin side)."""
    if name == "json":
        from localvault import strict_json
        from localvault.updates import canonical_json

        def run(d):
            return canonical_json(strict_json.strict_loads(d)).hex()
        seeds = [b'{"a":1,"b":[true,false,null],"c":"\\u00e9\\ud83d\\ude00","d":-0.5e-3,"e":123456789012345678}',
                 b'[1.0,1e22,1E400,-0,0.1,5e-324,9007199254740993,-9223372036854775808,18446744073709551616]',
                 b'{"k":"\\u0000\\u001f\\u007f\\u2028","\\ud800":1}', b' [ [ [ ] ] , { } ] ', b'"x"',
                 b'1.7976931348623157e308']
        return run, seeds, True, None
    if name == "otpauth":
        from localvault import totp

        def run(d):
            r = totp.parse_otpauth_uri(d.decode("utf-8", "replace"))
            return f"{r['secret']}|{r['algorithm']}|{r['digits']}|{r['period']}"
        seeds = [b"otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                 b"otpauth://totp/ACME%20Co:john?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&algorithm=SHA256&digits=8"  # nosemgrep: generic.secrets.security.detected-generic-secret.detected-generic-secret -- Public synthetic OTP test vector.
                 b"&period=60",
                 b"otpauth://hotp/x?secret=jbsw y3dp ehpk 3pxp&counter=3",
                 b"otpauth://totp/a?secret=JBSWY3DPEHPK3PXP====&digits=7"]
        return run, seeds, False, None
    if name == "lanmsg":
        import t_net
        from localvault.sync import lan_sync_protocol as lsp

        def run(d):
            m = lsp.parse_message(d)
            return "ok" if m is not None else "none"
        return run, t_net._msg_seeds(), True, None
    if name == "share":
        import t_misc
        from localvault import share

        def run(d):
            h = share.read_header(d)
            return f"{h['id']}|{h['sender']}"
        return run, t_misc._share_seeds(), True, None
    if name == "removal":
        import t_sync
        from localvault.sync import removal

        def run(d):
            n = removal.parse_notice(d)[0]
            return f"{n.group_id}|{n.device_id}|{n.epoch}|{n.signer}|{n.issued_at}"
        return run, t_sync._notice_seeds(), True, None
    if name == "keyring":
        from localvault.sync import keyring as kr
        from localvault.sync.pairing import DeviceIdentity
        from localvault.updates import canonical_json
        ring, _gk = kr.create_group("correct horse battery staple 42", DeviceIdentity.generate("dev-a"), "Laptop")

        def run(d):
            kr.verify_keyring_structure(kr.parse_keyring(d))
            return "ok"
        return run, [canonical_json(ring)], True, None
    if name == "view":
        import t_sync
        from localvault.sync import group as grp

        def run(d):
            h = grp._read_header(d)[0]
            vg = h.get("vault_generation")
            return f"{h['group_id']}|{h['device_id']}|{h['epoch']}|{h['counter']}|{h['written_at']}|" + \
                ("null" if vg is None else str(vg))
        return run, list(t_sync.SEED_VIEWS), False, None
    if name == "hello":
        import t_net
        from localvault.sync import transport_hello as th

        def run(d):
            h = th.SessionHello.from_bytes(d)
            return f"{h.group_id}|{h.device_id}|{h.counter}|{h.version}"
        return run, t_net._hello_seeds(), True, None
    if name == "pairqr":
        import t_net
        from localvault.sync import pairing

        def wrap(d):
            return (pairing.QR_PREFIX + base64.urlsafe_b64encode(d).rstrip(b"=").decode("ascii")).encode()

        def run(d):
            o = pairing.PairingOffer.from_bundle_dict(pairing.parse_qr_payload(wrap(d).decode()))
            return f"{o.offer_id}|{o.group_id}|{o.inviter_device_id}|{getattr(o, 'version', '?')}"
        return run, t_net._qr_seeds(), True, wrap
    if name == "phone":
        import t_store
        from localvault import phone_backup

        def run(d):
            h = phone_backup.inspect_phone_backup(d)
            return f"{h.platform}|{h.created_at}|{h.version}"
        return run, t_store._phone_seeds(), True, None
    raise SystemExit(f"unknown target {name}")


def kotlin_batch(target: str, inputs: list[bytes], work: Path, timeout: float) -> list[tuple] | None:
    bf, of = work / "batch.bin", work / "batch.out"
    with open(bf, "wb") as f:
        for d in inputs:
            f.write(struct.pack(">I", len(d)) + d)
    try:
        subprocess.run(["java", "-Xss8m", "-Xmx1g", "-cp", classpath(), "Diff", target, str(bf), str(of)],
                       check=True, timeout=timeout, capture_output=True)
    except subprocess.TimeoutExpired:
        return None
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"JVM failed: {exc.stderr.decode(errors='replace')[-2000:]}") from None
    return [tuple(line.split("\t")) for line in of.read_text(encoding="utf-8").split("\n") if line]


def _classify(target: str, py: tuple, kr: tuple, py_us: float) -> str | None:
    k_ok = kr[0] == "OK"
    k_us = int(kr[-1])
    sig = None
    if kr[0] == "ERR" and kr[1] not in DOMAIN[target]:
        sig = f"kotlin-exception {kr[1]} @ {kr[2]}"
    elif py[0] == "ERR" and py[1] == "RecursionError":
        sig = "python-recursion"
    elif (py[0] == "OK") != k_ok:
        sig = f"accept-mismatch python={py[0]}:{py[1][:40] if py[0] == 'ERR' else ''} kotlin={kr[0]}:" + \
              (kr[1].rsplit('.', 1)[-1] if not k_ok else "")
    elif k_ok and py[1].encode("utf-8", "replace").hex() != kr[1]:
        sig = "result-mismatch"
    if k_us > 1_000_000 or py_us > 1_000_000:
        sig = sig or f"slow py={py_us / 1e6:.1f}s kotlin={k_us / 1e6:.1f}s"
    return sig


def _python(run, d: bytes) -> tuple[tuple, float]:
    t0 = time.perf_counter()
    try:
        py = ("OK", run(d))
    except RecursionError:
        py = ("ERR", "RecursionError")
    except Exception as exc:  # noqa: BLE001
        py = ("ERR", type(exc).__name__)
    return py, (time.perf_counter() - t0) * 1e6


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--batch", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--repro", help="run one input file through both sides and print the results")
    a = ap.parse_args()
    out = SCRATCH / "diff" / a.target
    (out / "findings").mkdir(parents=True, exist_ok=True)
    run, seeds, is_json, wrap = _py_target(a.target)
    wrap = wrap or (lambda d: d)
    if a.repro:
        d = Path(a.repro).read_bytes()
        py, py_us = _python(run, d)
        kr = kotlin_batch(a.target, [wrap(d)], out, timeout=120)
        print("python:", py, f"{py_us:.0f}us")
        print("kotlin:", kr[0] if kr else "TIMEOUT")
        print("verdict:", _classify(a.target, py, kr[0], py_us) if kr else "kotlin timeout")
        return
    rng = random.Random(a.seed)
    corpus: list[bytes] = list(seeds)
    docs = []
    for s in seeds:
        try:
            docs.append(json.loads(s))
        except ValueError:
            pass
    keys = sorted({k for d in docs if isinstance(d, dict) for k in d})
    stats: collections.Counter = collections.Counter()
    kinds: collections.Counter = collections.Counter()
    t_start = time.time()
    t_end = t_start + a.seconds
    first = True
    while time.time() < t_end:
        batch = list(seeds) if first else []
        first = False
        while len(batch) < a.batch:
            base = rng.choice(corpus[-300:] if rng.random() < 0.7 else corpus)
            if is_json and docs and rng.random() < 0.6:
                try:
                    batch.append(dump_json(rng, mutate_json(rng, rng.choice(docs), keys, docs))[:65536])
                    continue
                except (ValueError, RecursionError, TypeError, OverflowError):
                    pass
            batch.append(mutate_bytes(rng, base, corpus, [])[:65536])
        krows = kotlin_batch(a.target, [wrap(d) for d in batch], out, timeout=300)
        if krows is None:
            p = out / "findings" / f"timeout-{int(time.time())}.batch"
            p.write_bytes(b"".join(struct.pack(">I", len(d)) + d for d in batch))
            stats["kotlin_timeout_batches"] += 1
            continue
        for d, kr in zip(batch, krows):
            stats["execs"] += 1
            py, py_us = _python(run, d)
            if kr[0] == "OK" or py[0] == "OK":
                stats["accepted_any"] += 1
                if len(corpus) < 2000 and rng.random() < 0.2:
                    corpus.append(d)
            sig = _classify(a.target, py, kr, py_us)
            if sig:
                kinds[sig] += 1
                if kinds[sig] <= 3:
                    h = hashlib.sha1(d).hexdigest()[:12]
                    (out / "findings" / f"{h}.bin").write_bytes(d)
                    (out / "findings" / f"{h}.txt").write_text(f"{sig}\npython: {py}\nkotlin: {kr}\n",
                                                               encoding="utf-8")
        with open(out / "stats.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": int(time.time() - t_start), **stats, "corpus": len(corpus),
                                "sigs": dict(kinds)}) + "\n")
    print(json.dumps({"target": a.target, **stats, "sigs": dict(kinds)}, indent=1))


if __name__ == "__main__":
    main()
