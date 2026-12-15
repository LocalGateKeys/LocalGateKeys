"""Code scan 2026-11-19 (py-sync-3): a device clock far off is reported instead of dropping its deletes silently.

The age rule itself (a tombstone older than ``TOMBSTONE_MAX_AGE_DAYS`` is ignored) is shared by every platform
and stays; the run now says which device's dates look wrong (``SyncIssue("clock-skew", <device id>)``).
"""
from __future__ import annotations

from pathlib import Path

import test_sync_folder_transport as ftt
from test_sync_folder_transport import DAY, NOW, _group, _web, kinds

from localvault.sync import runner
from localvault.sync.group import decode_view, encode_view
from localvault.sync.vault_bridge import local_view

root = ftt.root  # the fixture
OLD = NOW - 400 * DAY  # a clock more than a year behind (dead CMOS battery, a wrong manual date)


def _view_of(dev, now: int):
    states = local_view(dev.session, dev.lease, device_id=dev.device_id, now=now)
    states = tuple(states[k] for k in sorted(states))
    return decode_view(dev.gk(), encode_view(dev.gk(), dev.device_id, dev.state.own_counter + 1, states, now))


def _ids(dev) -> set[str]:
    return {e["id"] for e in dev.session._payload["entries"]}


def test_a_delete_from_a_clock_a_year_behind_is_reported_not_silently_dropped(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    x = _web(a, "x")
    a.sync(NOW + 1)
    b.sync(NOW + 2)
    b.session.delete(x)
    view = _view_of(b, OLD)  # B's run stamps the delete with its own (wrong) date
    report = runner.run_merge(a.session, a.lease, device_id=a.device_id, views=[view], now=NOW + 3)
    assert x in _ids(a)  # the shared age rule still ignores the delete
    assert ("clock-skew", b.device_id) in [(i.kind, i.detail) for i in report.issues], report.issues


def test_the_device_whose_clock_is_behind_is_told_too(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    _web(a, "x")
    report = b.sync(OLD)  # A's file was written a year "in the future" by B's clock
    assert "clock-skew" in kinds(report), report.issues
    assert next(i.detail for i in report.issues if i.kind == "clock-skew") == a.device_id


def test_ordinary_clock_differences_and_fresh_deletes_say_nothing(tmp_path: Path, root: Path) -> None:
    a, b = _group(tmp_path, root, 2)
    x = _web(a, "x")
    a.sync(NOW + 1)
    b.sync(NOW + 2)
    b.session.delete(x)
    view = _view_of(b, NOW + 3600)  # B's clock an hour ahead
    report = runner.run_merge(a.session, a.lease, device_id=a.device_id, views=[view], now=NOW + 3)
    assert x not in _ids(a)
    assert "clock-skew" not in kinds(report), report.issues
    assert "clock-skew" not in kinds(b.sync(NOW - 3600)), "an hour behind is not a wrong date"
