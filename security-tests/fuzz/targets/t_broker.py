"""Browser bridge JSON messages (what the native host relays from the extension) into the real BrowserBroker.

Every prompt answers "no" (tests/broker_host.ShimPort), so no request may ever release a stored secret: the
oracle flags any response that carries one of the marker values stored in the test vault.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from engine import Target
from localvault import secret_text


def _fast_raw(secret, salt, *, time_cost, memory_cost, parallelism, hash_len):
    return bytearray(hashlib.sha256(b"fz|" + bytes(secret) + b"|" + bytes(salt)).digest()[:hash_len])


secret_text.argon2id_raw = _fast_raw
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))
from broker_host import BrokerHostBase  # noqa: E402

from localvault.browser_broker import BrowserBroker  # noqa: E402
from localvault.identity_fill import CARD_FILL_PROTOCOL, IDENTITY_FILL_PROTOCOL  # noqa: E402
from localvault.passkey_broker import PASSKEY_PROTOCOL  # noqa: E402
from localvault.session_guard import SessionGuard  # noqa: E402
from localvault.totp import generate_totp  # noqa: E402
from localvault.settings import AppSettings  # noqa: E402
from localvault.vault import create_vault  # noqa: E402
from localvault.web.host import WebAgentHost  # noqa: E402

MARKERS = ("PWMARK7f3a91", "JBSWY3DPEHPK3PXP", "4111111111111111", "IDMARK22c1", "NOTEMARK9e")
KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
WORK = Path(os.environ["LOCALGATEKEYS_DATA_DIR"]).parent / f"broker-{os.getpid()}"


class _Broker(BrokerHostBase, BrowserBroker):
    def __init__(self, session) -> None:
        self.session = session
        self.guard = SessionGuard("fz-profile")
        self.guard.open(3600)
        self.root = None
        self.settings = AppSettings(auto_lock_seconds=0)
        self.active_profile = SimpleNamespace(id="fz-profile", name="Fz", color="#123456")
        self._remote_busy = False
        self.last_extension_seen = 0.0
        self.last_extension_version = ""
        self.last_secret_use = 0.0
        self._closing = False

    def ensure_unlocked(self):
        return self._session_available()

    def run_on_ui(self, function, timeout=0):
        return function()

    def refresh_entries(self):
        return None

    def _touch_secret(self):
        self.last_secret_use = 1.0

    def reauthenticate(self, *args, **kw):
        return False

    _validate_remote_text = staticmethod(WebAgentHost._validate_remote_text)

    def released_while_waiting(self, wait):
        return wait()

    def show_popup(self):
        return None

    def set_status(self, *a, **k):
        return None

    def post(self, fn):
        return None

    def raise_window(self):
        return None


def _make():
    if WORK.exists():
        shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    s = create_vault(WORK / "v.json", "fz master pw 1234", kdf_overrides=KDF)
    s.create_web_login(urls=[{"url": "https://login.example.com", "match": "exact_origin"}], username="alice",
                       password=MARKERS[0],
                       totp={"secret": MARKERS[1], "algorithm": "SHA1", "digits": 6, "period": 30})
    s.upsert_web(origin="https://example.com", username="bob", password=MARKERS[0] + "b")
    # A seed that fails must stop the run: without these items the oracle would check nothing for them.
    card = s.items.create_card("Visa", cardholder="A", number=MARKERS[2], expiry="12/30")
    ident = s.items.create_identity("Me", {"given_name": MARKERS[3]})
    assert card and ident, "card and identity seed items were not created"
    return _Broker(s)


BROKER = _make()
CTX = json.dumps([17, "document-1234567890", "https://login.example.com", "operation-1234567890"])


def _seeds() -> list[bytes]:
    base = {"protocol": 2, "extension_version": "0.5.0", "origin": "https://login.example.com", "context": CTX}
    acts = ["ping", "begin_browser", "get_browser", "begin_gesture_browser", "validate_browser", "submit_browser",
            "cancel_browser", "check_browser", "save_browser", "capture_browser", "pending_browser",
            "save_pending_browser", "discard_pending_browser", "clear_pending_browser", "begin_identity_browser",
            "approve_identity_browser", "release_identity_browser", "cancel_identity_browser", "begin_card_browser",
            "approve_card_browser", "release_card_browser", "cancel_card_browser", "begin_totp_browser",
            "get_totp_browser", "passkey_create_browser", "passkey_get_browser", "passkey_confirm_browser",
            "passkey_discard_browser", "classify_site_browser", "new_site_username_browser", "fill_grant_browser",
            "site_logins_browser", "passkey_hint_browser"]
    out = []
    for a in acts:
        r = dict(base, action=a, username="alice", password="x", entry_id="e", grant="0" * 32,
                 gesture_nonce="0" * 32, user_gesture=True, session_id="s" * 32, fields=["password"],
                 url="https://login.example.com/login", identity_protocol=IDENTITY_FILL_PROTOCOL,
                 card_protocol=CARD_FILL_PROTOCOL, passkey_protocol=PASSKEY_PROTOCOL)
        out.append(json.dumps(r).encode())
    return out


def broker(data: bytes):
    try:
        req = json.loads(data)
    except ValueError:
        return None
    BROKER._remote_busy = False
    resp = BROKER.dispatch_remote(req)
    # second step: feed back any grant/nonce/token the broker just issued, as the extension would
    if isinstance(resp, dict) and isinstance(req, dict):
        follow = dict(req)
        for k in ("grant", "gesture_nonce", "nonce", "session_id", "pending_token", "approval"):
            if isinstance(resp.get(k), str):
                follow[k if k != "nonce" else "gesture_nonce"] = resp[k]
        if follow != req:
            for act in ("get_browser", "release_card_browser", "release_identity_browser", "get_totp_browser"):
                follow["action"] = act
                BROKER._remote_busy = False
                r2 = BROKER.dispatch_remote(follow)
                if _leak(r2):
                    return {"first": resp, "second": r2, "via": act}
    return resp


def _totp_codes() -> set[str]:
    """The seed login's 2FA codes for the previous, current and next period (as JSON strings)."""
    now = int(time.time())
    return {'"%s"' % generate_totp(MARKERS[1], timestamp=now + d)[0] for d in (-30, 0, 30)}


def _leak(resp) -> bool:
    try:
        text = json.dumps(resp, default=str)
    except Exception:  # noqa: BLE001
        text = repr(resp)
    return any(m in text for m in MARKERS) or any(c in text for c in _totp_codes())


def _oracle(data: bytes, resp) -> str | None:
    if _leak(resp):
        return "secret released with every prompt answered no: " + json.dumps(resp, default=str)[:600]
    return None


TARGETS = {
    "broker": Target("broker", broker, _seeds, (), kind="json", oracle=_oracle, slow_seconds=5.0),
}
