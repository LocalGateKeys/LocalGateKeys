"""A second-vault unlock takes back only its own failed-attempt count, never the guesses made before it."""
from __future__ import annotations

import pytest

from localvault import duress
from localvault import vault as vault_module
from localvault.vault import InvalidMasterPassword, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
REAL = "correct horse battery"
SECOND = "orange tractor sunset"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "lgk-data"))
    monkeypatch.setattr(duress, "_boot_clock", lambda: ("boot-1", 1000))
    clock = [10_000_000.0]
    monkeypatch.setattr(vault_module, "_monotonic", lambda: clock[0])
    vault_module._reset_unlock_throttle_state_for_tests()
    yield clock
    vault_module._reset_unlock_throttle_state_for_tests()


@pytest.fixture
def path(tmp_path):
    vault_path = tmp_path / "profile" / "vault.json"
    vault_path.parent.mkdir()
    session = create_vault(vault_path, REAL, kdf_overrides=KDF)
    duress.setup(session, SECOND, lock_hours=6, master_password=REAL)
    session.lock()
    return vault_path


def _wrong(path, count, clock):
    for _ in range(count):
        clock[0] += 100_000  # past any back-off
        with pytest.raises(InvalidMasterPassword):
            duress.open_vault(path, "wrong password here", now=1000)


def test_second_vault_unlock_keeps_earlier_wrong_guesses(path, isolated):
    _wrong(path, 3, isolated)
    assert vault_module.UnlockThrottle(path).failures == 3
    isolated[0] += 100_000
    duress.open_vault(path, SECOND, now=1000).lock()
    assert vault_module.UnlockThrottle(path).failures == 3
    vault_module._reset_unlock_throttle_state_for_tests()  # as after a restart: read back from disk
    assert vault_module.UnlockThrottle(path).failures == 3


def test_second_vault_unlock_alone_counts_nothing(path):
    duress.open_vault(path, SECOND, now=1000).lock()
    duress.open_vault(path, SECOND, now=1000).lock()
    assert vault_module.UnlockThrottle(path).failures == 0


def test_real_unlock_still_clears_the_count(path, isolated):
    _wrong(path, 2, isolated)
    isolated[0] += 100_000
    duress.open_vault(path, REAL, now=1000).lock()
    assert vault_module.UnlockThrottle(path).failures == 0
