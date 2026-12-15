"""At most one Wi-Fi exchange at a time per pair of devices (``lan_sync.PeerExchanges``, 2026-11-21).

Two exchanges in opposite directions at once let a view built before a save arrive after a newer generation of
the same device was seen, which read as "now using an older copy of its vault". Rollback detection stays as strict.
"""
from __future__ import annotations

import threading
from pathlib import Path

import pytest
from test_sync_lan import _group_ab, _restore, _web, devs, kinds  # noqa: F401 (fixture)

from localvault.sync import lan_sync as lan


@pytest.fixture(autouse=True)
def _clean_exchanges():
    """The exchange record is process-wide: start and leave every test with it empty."""
    lan.EXCHANGES._flight.clear()
    lan.EXCHANGES._served.clear()
    yield
    lan.EXCHANGES._flight.clear()
    lan.EXCHANGES._served.clear()


@pytest.fixture
def quiet_window(monkeypatch):
    monkeypatch.setattr(lan, "SERVE_QUIET_SECONDS", 10.0)


def test_peer_exchanges_rules(quiet_window):
    clock = [100.0]
    ex = lan.PeerExchanges(monotonic=lambda: clock[0])
    assert ex.begin("me", "x")
    assert not ex.serve("me", "x")          # own exchange in flight: busy
    assert ex.serve("me", "y")              # another peer is served
    assert not ex.begin("me", "x")          # one at a time
    ex.end("me", "x")
    assert ex.serve("me", "x")
    assert not ex.begin("me", "x")          # serving x: no own exchange with it now
    clock[0] += lan.SERVE_QUIET_SECONDS + 0.1
    assert ex.begin("me", "x")
    assert ex.begin("other-vault", "x")     # keys include the own device id


def test_two_way_simultaneous_syncs_raise_no_false_rollback(devs, quiet_window):
    a, b = _group_ab(devs)
    seen: list[str] = []
    for i in range(15):
        _web(a, f"a{i}")
        _web(b, f"b{i}")
        out = {}
        t1 = threading.Thread(target=lambda: out.__setitem__("ab", a.sync_with(b)))
        t2 = threading.Thread(target=lambda: out.__setitem__("ba", b.sync_with(a)))
        t1.start(); t2.start(); t1.join(); t2.join()
        found = [x.kind for r in out.values() for x in r.issues]
        for d in (a, b):
            if d.responder.last_report is not None:
                found += [x.kind for x in d.responder.last_report.issues]
        assert "busy" not in found and "peer-refused" not in found, found
        seen += [k for k in found if "rollback" in k]
        lan.EXCHANGES._served.clear()  # the next round may start both ways again
    assert seen == []
    lan.EXCHANGES._served.clear()
    assert kinds(b.sync_with(a)) == []                     # refused rounds are made up by the next run
    want = {f"a{i}" for i in range(15)} | {f"b{i}" for i in range(15)}
    assert want <= set(a.labels()) and want <= set(b.labels())


def test_a_busy_answer_ends_the_run_quietly_and_serving_skips_the_own_run(devs, quiet_window):
    a, b = _group_ab(devs)
    assert lan.EXCHANGES.begin(a.device_id, b.device_id)  # a's own exchange with b is in flight
    try:
        report = b.sync_with(a)
    finally:
        lan.EXCHANGES.end(a.device_id, b.device_id)
    assert kinds(report) == [] and not report.wrote
    assert kinds(b.sync_with(a)) == []                     # a served b just now ...
    skipped = a.sync_with(b)
    assert kinds(skipped) == [] and not skipped.wrote      # ... so a skips its own run to b


def test_a_real_rollback_is_still_detected(devs):
    a, b = _group_ab(devs)
    b.sync_with(a)
    b.sync_with(a)
    old = Path(a.session.path).read_bytes()
    for i in range(40):
        _web(a, f"after{i}")
    b.sync_with(a)
    _restore(a, old)
    report = b.sync_with(a)
    assert ("peer-vault-rollback", a.device_id) in [(i.kind, i.detail) for i in report.issues]
