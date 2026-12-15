"""Pentest harness: a headless LocalGateKeys agent for the browser-extension tests.

Runs the real WebController + WebAgentHost (the browser broker) and the real
NamedPipeAgentServer, with a throwaway vault in LOCALGATEKEYS_DATA_DIR. It does
NOT start the WebView UI, hotkeys, tray or desktop overlay, so it can run next
to an installed LocalGateKeys without touching it (no instance mutex).

Two production checks are replaced, both outside the extension's own scope:
  * the pipe client pin (registry-registered native host + signed browser
    ancestry): accepted only for a peer whose command line runs
    security-tests/extension/host_wrapper.py, and given the "browser" scope;
  * nothing else. Desktop prompts are answered by an automatic port that logs
    every question (title + message) to prompts.jsonl and answers per
    HARNESS_CONFIRM (default "yes").

Usage (PYTHONPATH=src, LOCALGATEKEYS_DATA_DIR=<scratch dir>):
    python security-tests/extension/harness_agent.py
Writes <data dir>/harness-ready.json once the pipe server is up. Stop with Ctrl+C
or by deleting <data dir>/harness-run.flag.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

DATA = os.environ.get("LOCALGATEKEYS_DATA_DIR")
if not DATA:
    raise SystemExit("Set LOCALGATEKEYS_DATA_DIR to a scratch folder")
if "LocalGateKeys" in DATA and "Temp" not in DATA:
    raise SystemExit("Refusing a data dir that looks like the real one")

from localvault import pipe_transport  # noqa: E402
from localvault.app.controller import WebController  # noqa: E402
from localvault.config import data_dir  # noqa: E402
from localvault.profiles import ProfileManager  # noqa: E402
from localvault.secret_text import SecretText  # noqa: E402
from localvault.settings import AppSettings  # noqa: E402
from localvault.web.host import WebAgentHost  # noqa: E402

ROOT = data_dir()
PROMPTS = ROOT / "prompts.jsonl"
REQUESTS = ROOT / "requests.jsonl"
WRAPPER = str(Path(__file__).resolve().with_name("host_wrapper.py")).lower()
MASTER = "pentest-only-master-5d1f"
KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}


def log(path: Path, record: dict) -> None:
    record["at"] = round(time.time(), 3)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record) + "\n")


# ---- pin replacement (harness only) -------------------------------------
def harness_pin(handle):
    pid = pipe_transport._named_pipe_client_pid(handle)
    try:
        import psutil

        cmd = " ".join(psutil.Process(pid).cmdline()).lower()
    except Exception:
        cmd = ""
    if pid and WRAPPER in cmd:
        return pipe_transport.PinDecision(True, "ok", "harness", "browser", int(pid))
    log(REQUESTS, {"pin": "refused", "pid": pid})
    return pipe_transport.PinDecision(False, "client_not_allowed")


pipe_transport._verify_native_host_client = harness_pin


class Bus:
    def emit(self, name, detail):
        pass


class Sched:
    def call_later(self, delay, fn):
        timer = threading.Timer(delay, fn)
        timer.daemon = True
        timer.start()
        return timer

    def cancel(self, handle):
        try:
            handle.cancel()
        except Exception:
            pass


class AutoPort:
    """Answers desktop prompts like a user who clicks the default 'yes'."""

    def answer(self) -> bool:
        flag = ROOT / "harness-confirm.txt"
        try:
            return flag.read_text(encoding="utf-8").strip() != "no"
        except OSError:
            return True

    def confirm(self, title, message):
        yes = self.answer()
        log(PROMPTS, {"kind": "confirm", "title": str(title), "message": str(message), "answer": yes})
        return yes

    def notify(self, kind, title, message):
        log(PROMPTS, {"kind": "notify:" + str(kind), "title": str(title), "message": str(message)})

    def ask_password(self, title, message):
        log(PROMPTS, {"kind": "ask_password", "title": str(title), "message": str(message)})
        return SecretText.from_str(MASTER)

    def ask_passkey(self, mode, **kw):
        log(PROMPTS, {"kind": "ask_passkey", "mode": str(mode), "kw": {k: str(v)[:200] for k, v in kw.items()}})
        return ("cancel", None)

    def show_upgrade(self, **kw):
        log(PROMPTS, {"kind": "upgrade"})


class Window:
    def raise_window(self):
        pass

    def show(self):
        pass

    def hide(self):
        pass


def seed(controller) -> None:
    session = controller.session
    # Behave like a Pro licence for the test vault (TOTP rows, no 7-item cap).
    session.pro_features = None
    if hasattr(session, "item_limit"):
        session.item_limit = None
    rows = [
        ([{"url": "https://bank.test", "match": "exact_origin"}], "alice@bank.test", "Bank-Secret-1!", "Bank (exact)", None),
        ([{"url": "https://shop.test", "match": "exact_origin"}, {"url": "https://shop.test", "match": "host"}],
         "bob@shop.test", "Shop-Host-2!", "Shop (host rows)", None),
        ([{"url": "https://mail.test", "match": "exact_origin"}], "carol@mail.test", "Mail-Secret-3!", "Mail (TOTP)",
         {"secret": "JBSWY3DPEHPK3PXP"}),
        ([{"url": "https://portal.corp.test", "match": "exact_origin"}, {"url": "https://portal.corp.test", "match": "base_domain"}],
         "dave@corp.test", "Corp-Base-4!", "Corp (base domain)", None),
        ([{"url": "http://intranet.localhost:8080", "match": "exact_origin"}], "erin", "Local-Http-5!", "Local http", None),
    ]
    for urls, user, password, label, totp in rows:
        session.create_web_login(urls=urls, username=user, password=password, label=label, totp=totp)


def main() -> None:
    profiles = ProfileManager(ROOT)
    profiles.ensure_profile()
    settings = AppSettings(idle_source="vault", browser_enabled=True, auto_lock_seconds=3600)
    controller = WebController(profiles=profiles, settings=settings, bus=Bus(), scheduler=Sched(),
                               create_kwargs={"kdf_overrides": KDF})
    controller.create(MASTER, MASTER)
    seed(controller)
    host = WebAgentHost(controller, AutoPort(), Bus(), window=Window(), unlock_timeout=5)

    def dispatch(request):
        safe = {k: v for k, v in request.items() if k not in ("password", "token", "options")}
        response = host.dispatch_remote(request)
        out = {k: (v if k not in ("credential", "code", "next_code", "values") else "<redacted-present>")
               for k, v in (response or {}).items()}
        if isinstance(response, dict) and isinstance(response.get("credential"), dict):
            out["credential_user"] = response["credential"].get("username")
        log(REQUESTS, {"req": safe, "resp": out})
        return response

    server = pipe_transport.NamedPipeAgentServer(dispatch)
    server.start()
    run_flag = ROOT / "harness-run.flag"
    run_flag.write_text("delete me to stop\n", encoding="utf-8")
    (ROOT / "harness-ready.json").write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
    print("harness ready", flush=True)

    def unlocked() -> bool:
        session = controller.session
        return session is not None and bool(getattr(session, "is_unlocked", False))

    try:
        while run_flag.exists():
            time.sleep(0.5)
            # The test user keeps the vault unlocked (an idle lock would turn
            # every later test into "unlock in the desktop window").
            if not unlocked() and not (ROOT / "harness-stay-locked.txt").exists():
                try:
                    controller.unlock(MASTER)
                    controller.session.pro_features = None
                    log(PROMPTS, {"kind": "harness", "title": "auto-unlocked"})
                except Exception as exc:  # noqa: BLE001
                    log(PROMPTS, {"kind": "harness", "title": "unlock failed", "message": repr(exc)[:200]})
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        controller.lock("harness stop")
        print("harness stopped", flush=True)


if __name__ == "__main__":
    sys.exit(main())
