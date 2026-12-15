"""website/src/static/buy.js refuses Paddle payment links (audit 2026-10-24 M-2).

Runs buy.js in a Node ``vm`` sandbox with a fake DOM and a fake Paddle.js:
``_ptxn`` must be gone from the URL before ``Paddle.Initialize`` runs, no
checkout opens by itself, and ``checkout.completed`` for a transaction whose
``lgk_claim`` is not this page's token never shows a licence link.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUY_JS = ROOT / "website" / "src" / "static" / "buy.js"

HARNESS = r"""
const vm = require("node:vm");
const fs = require("node:fs");
const [src, href, eventClaim, mode = ""] = process.argv.slice(2);
const el = (extra = {}) => ({ textContent: "", hidden: true, disabled: true, href: "#", dataset: {}, listeners: {},
  addEventListener(n, f) { this.listeners[n] = f; }, ...extra });
const nodes = {
  buy: el({ dataset: { paddleToken: "test_tok", priceId: "pri_1", licenceBase: "https://licenses.example/license/" } }),
  "open-checkout": el(), "checkout-status": el(), "after-purchase": el(), "licence-link": el(),
};
// A sale: the page carries the Paddle discount, the sale's last day and a visible sale line.
if (process.env.LGK_SALE_ID) {
  Object.assign(nodes.buy.dataset, { discountId: process.env.LGK_SALE_ID, saleEnds: process.env.LGK_SALE_ENDS });
  nodes["sale-note"] = el({ hidden: false });
}
const out = { initUrl: null, opens: [], discounts: [], replaced: null };
const location = { href, search: new URL(href).search, replace(u) { out.replaced = u; } };
const store = new Map();
let callback = null;
const window = {
  location,
  history: { state: null, replaceState(_s, _t, u) { out.replaced = u; const n = new URL(u, href); location.href = n.href; location.search = n.search; } },
  Paddle: {
    Initialize(opts) { out.initUrl = location.href; callback = opts.eventCallback; },
    Checkout: { open(opts) { out.opens.push(opts.customData.lgk_claim); out.discounts.push(opts.discountId ?? null); } },
  },
};
const ctx = vm.createContext({
  window, document: { getElementById: (id) => nodes[id] }, crypto: globalThis.crypto, btoa, URL, URLSearchParams,
  sessionStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) },
});
vm.runInContext(fs.readFileSync(src, "utf8"), ctx);
const token = store.get("lgk_claim");
const claim = eventClaim === "own" ? token : eventClaim;
if (eventClaim !== "none") callback({ name: "checkout.completed", data: { custom_data: { lgk_claim: claim } } });
out.token = token;
if (mode === "again") {
  // Buy again from the same tab: a repeated event for the first purchase changes
  // nothing, the button opens a checkout with a fresh claim, and its completion
  // links to that claim's licence page.
  out.firstLink = nodes["licence-link"].href;
  callback({ name: "checkout.completed", data: { custom_data: { lgk_claim: token } } });
  out.statusAfterRepeat = nodes["checkout-status"].textContent;
  nodes["open-checkout"].listeners.click();
  out.secondToken = out.opens[out.opens.length - 1];
  out.secondStored = store.get("lgk_claim") ?? null;
  callback({ name: "checkout.completed", data: { custom_data: { lgk_claim: out.secondToken } } });
}
out.linkShown = !nodes["after-purchase"].hidden;
out.link = nodes["licence-link"].href;
out.status = nodes["checkout-status"].textContent;
out.claimKept = store.has("lgk_claim");
out.saleNoteHidden = nodes["sale-note"] ? nodes["sale-note"].hidden : null;
console.log(JSON.stringify(out));
"""

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def run(tmp_path: Path, href: str, event_claim: str, mode: str = "", sale: "tuple[str, str] | None" = None) -> dict:
    harness = tmp_path / "harness.cjs"
    harness.write_text(HARNESS, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("LGK_SALE_")}
    if sale:
        env["LGK_SALE_ID"], env["LGK_SALE_ENDS"] = sale
    result = subprocess.run(
        ["node", str(harness), str(BUY_JS), href, event_claim, mode],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(result.stdout)


def test_payment_link_is_stripped_before_paddle_initialises(tmp_path: Path) -> None:
    out = run(tmp_path, "https://localgatekeys.app/buy?_ptxn=txn_attacker&ref=x#top", "none")
    assert "_ptxn" not in out["initUrl"]
    assert out["replaced"] == "/buy?ref=x#top"
    assert out["opens"] == []  # nothing opens by itself from a sent link
    assert "Payment links are not used" in out["status"]
    assert out["linkShown"] is False


def test_plain_visit_opens_checkout_with_this_browsers_claim(tmp_path: Path) -> None:
    out = run(tmp_path, "https://localgatekeys.app/buy", "own")
    assert out["replaced"] is None
    assert len(out["token"]) == 43
    assert out["opens"] == [out["token"]]
    assert out["claimKept"] is False  # forgotten once the purchase completed
    assert out["linkShown"] is True
    assert out["link"].startswith("https://licenses.example/license/")


def test_completed_checkout_with_another_claim_shows_no_licence_link(tmp_path: Path) -> None:
    out = run(tmp_path, "https://localgatekeys.app/buy", "A" * 43)
    assert out["linkShown"] is False
    assert out["link"] == "#"
    assert out["claimKept"] is True
    assert "not for the checkout opened on this page" in out["status"]


def test_second_purchase_from_the_same_tab_gets_its_own_claim(tmp_path: Path) -> None:
    """Scan 2026-11-15 F1: buying again must not reuse the first purchase's claim."""
    out = run(tmp_path, "https://localgatekeys.app/buy", "own", "again")
    first = out["token"]
    assert out["firstLink"] == "https://licenses.example/license/" + first
    assert out["statusAfterRepeat"].startswith("Payment received. Taking you")
    assert len(out["opens"]) == 2
    second = out["secondToken"]
    assert len(second) == 43 and second != first
    assert out["secondStored"] == second  # kept for this tab until it is paid
    assert out["link"] == "https://licenses.example/license/" + second
    assert out["linkShown"] is True
    assert out["claimKept"] is False


def test_checkout_has_no_discount_without_a_sale(tmp_path: Path) -> None:
    out = run(tmp_path, "https://localgatekeys.app/buy", "own")
    assert out["discounts"] == [None]
    assert out["saleNoteHidden"] is None


def test_sale_discount_is_passed_until_the_sale_ends(tmp_path: Path) -> None:
    """During a sale the checkout opens with the page's Paddle discount; after its last day it does not."""
    out = run(tmp_path, "https://localgatekeys.app/buy", "own", sale=("dsc_test1", "2999-01-12"))
    assert out["discounts"] == ["dsc_test1"]
    assert out["saleNoteHidden"] is False
    ended = run(tmp_path, "https://localgatekeys.app/buy", "own", sale=("dsc_test1", "2020-01-12"))
    assert ended["discounts"] == [None]
    assert ended["saleNoteHidden"] is True
    bad_date = run(tmp_path, "https://localgatekeys.app/buy", "own", sale=("dsc_test1", "soon"))
    assert bad_date["discounts"] == [None]
