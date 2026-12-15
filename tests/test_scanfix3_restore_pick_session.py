"""The restore-test file picked in the dialog is bound to the unlocked session it was picked in."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from localvault.api.bridge_backup import _BackupCalls


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))


class _Power:
    def __init__(self) -> None:
        self.runs: list[str] = []

    def restore_pick(self):
        return {"path": "C:/backups/a.lgkfull", "name": "a.lgkfull"}

    def restore_run(self, path, backup_password, vault_password=None):
        self.runs.append(path)
        return {"passed": True}


def _bridge():
    bridge = SimpleNamespace(_power=_Power(), _controller=SimpleNamespace(session=object()))
    return bridge


def _run(bridge):
    return _BackupCalls.restore_test_run(bridge, "C:/backups/a.lgkfull", "backup-pass")


def test_pick_then_run_in_the_same_session() -> None:
    bridge = _bridge()
    assert _BackupCalls.restore_test_pick(bridge)["ok"]
    assert _run(bridge)["ok"]
    assert bridge._power.runs == ["C:/backups/a.lgkfull"]


def test_pick_is_dropped_after_lock() -> None:
    bridge = _bridge()
    _BackupCalls.restore_test_pick(bridge)
    bridge._controller.session = None  # locked
    assert not _run(bridge)["ok"]
    bridge._controller.session = object()  # unlocked again (or another profile)
    assert not _run(bridge)["ok"]
    assert bridge._power.runs == []


def test_run_without_pick_is_refused() -> None:
    bridge = _bridge()
    assert not _run(bridge)["ok"]
