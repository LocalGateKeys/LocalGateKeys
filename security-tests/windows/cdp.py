"""Minimal Chrome DevTools Protocol client for driving a scratch LocalGateKeys window.

The scratch app is started with WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<port>;
page calls then go through window.pywebview.api exactly as the UI makes them.
Needs websocket-client (installed in a scratch tools venv, never the product venv).
"""
from __future__ import annotations

import itertools
import json
import time
import urllib.request

import websocket  # type: ignore[import-not-found]


class Page:
    def __init__(self, port: int, timeout: float = 60.0) -> None:
        deadline = time.time() + timeout
        last: Exception | None = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=2) as response:
                    targets = json.load(response)
                pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
                if pages:
                    self.target = pages[0]
                    self.ws = websocket.create_connection(pages[0]["webSocketDebuggerUrl"], timeout=600,
                                                          suppress_origin=True)
                    self._ids = itertools.count(1)
                    return
            except Exception as exc:  # noqa: BLE001 - retry until the window is up
                last = exc
            time.sleep(0.5)
        raise RuntimeError(f"no CDP page on port {port}: {last}")

    def send(self, method: str, params: dict | None = None) -> dict:
        ident = next(self._ids)
        self.ws.send(json.dumps({"id": ident, "method": method, "params": params or {}}))
        while True:
            message = json.loads(self.ws.recv())
            if message.get("id") == ident:
                if "error" in message:
                    raise RuntimeError(message["error"])
                return message["result"]

    def eval(self, expression: str):
        result = self.send("Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                                "returnByValue": True})
        if result.get("exceptionDetails"):
            raise RuntimeError(result["exceptionDetails"])
        return result["result"].get("value")

    def api(self, name: str, *args):
        payload = json.dumps(list(args))
        deadline = time.time() + 60
        while not self.eval("!!(window.pywebview && window.pywebview.api && window.pywebview.api.vault_state)"):
            if time.time() > deadline:
                raise RuntimeError("pywebview api not ready")
            time.sleep(0.3)
        return self.eval(f"window.pywebview.api.{name}(...{payload})")

    def close(self) -> None:
        self.ws.close()
