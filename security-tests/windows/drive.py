"""Drive a scratch LocalGateKeys window over CDP: drive.py <port> <secrets.json> <step> [args]."""
import json
import sys
import time

from cdp import Page

port, secrets_path, step = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = json.load(open(secrets_path))
p = Page(port)


def call_answering(name, *args, timeout=60):
    """Start a page call, answer the app's own master-password prompt / Hello offer, return the result."""
    import ui

    payload = json.dumps(list(args))
    p.eval(f"(window.__lgk = undefined, window.pywebview.api.{name}(...{payload}).then(v => window.__lgk = v), 1)")
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = p.eval("window.__lgk === undefined ? null : window.__lgk")
        if value is not None:
            return value
        for text in ui.dialogs(p) or []:
            if "master password" in text:
                ui.answer_password(p, s["master"])
            elif "Unlock faster" in text:
                ui.click(p, "Not now")
        time.sleep(0.3)
    raise TimeoutError(name)


def first_ref():
    return p.api("items_list")["items"][0]["ref"]


if step == "unlock_view":
    t = time.time()
    r = call_answering("vault_unlock", s["master"])
    print("unlock", r.get("ok"), r.get("error"), f"{time.time() - t:.2f}s")
    ref = first_ref()
    d = p.api("item_detail", ref)
    print("detail keys", sorted(d)[:12])
    rv = call_answering("item_reveal", ref)
    print("reveal ok", rv.get("ok"), s["item_pw"] in json.dumps(rv))
    c = call_answering("item_copy", ref, "password")
    print("copy", c.get("ok"), c.get("error"), {k: v for k, v in c.items() if k not in ("ok",)})
    tt = call_answering("item_totp", ref)
    print("totp", tt.get("ok"), tt.get("error"), "code" in json.dumps(tt))
elif step == "lock":
    print("lock", p.api("vault_lock").get("state"))
elif step == "state":
    st = p.api("vault_state")
    print(st.get("state"), st.get("backoff"), st.get("backoff_message"), st.get("autolock_seconds"))
elif step == "call":
    print(json.dumps(p.api(sys.argv[4], *[json.loads(a) for a in sys.argv[5:]]))[:3000])
elif step == "eval":
    print(json.dumps(p.eval(sys.argv[4]))[:3000])
elif step == "ui_unlock":
    # The way a user unlocks: focus the lock screen's password box, type, press Enter.
    import ui

    t = time.time()
    while not p.eval("!!document.querySelector('input[type=password]')"):
        time.sleep(0.3)
    p.eval("document.querySelector('input[type=password]').focus()")
    p.send("Input.insertText", {"text": s["master"]})
    for kind in ("keyDown", "keyUp"):
        p.send("Input.dispatchKeyEvent", {"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13,
                                          **({"text": "\r"} if kind == "keyDown" else {})})
    while p.api("vault_state").get("state") != "unlocked":
        if time.time() - t > 30:
            raise TimeoutError("ui unlock")
        time.sleep(0.3)
    print("ui unlock", f"{time.time() - t:.2f}s")
elif step == "view":
    ref = first_ref()
    print("reveal", s["item_pw"] in json.dumps(call_answering("item_reveal", ref)))
    print("copy", call_answering("item_copy", ref, "password").get("message"))
    print("totp", "code" in json.dumps(call_answering("item_totp", ref)))
