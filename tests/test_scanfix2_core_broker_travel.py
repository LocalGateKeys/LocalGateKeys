"""A login grant made before travel mode was turned on releases nothing while travel mode hides the login."""
from __future__ import annotations

import json

from test_broker_multi_url import _Broker, _vault


def test_grant_from_before_travel_mode_releases_nothing(tmp_path) -> None:
    session, exact, _wide, _unrelated = _vault(tmp_path)
    try:
        broker = _Broker(session)
        start = broker.request("begin_browser", origin="https://login.example.com", user_gesture=True)
        assert start["ok"] and exact in [row["entry_id"] for row in start["choices"]]
        broker._travel_hidden = lambda: frozenset({exact})  # travel mode turned on after the grant
        released = broker.request("get_browser", origin="https://login.example.com", grant=start["grant"],
                                  entry_id=exact, gesture_nonce=start["gesture_nonce"])
        assert not released.get("ok") and "exact-pw" not in json.dumps(released)
    finally:
        session.lock()
