"""Unlock attempts count before Argon2 runs, so attempts at the same time cannot all pass the back-off."""
from __future__ import annotations

import threading
import time

import pytest

from localvault import vault as vault_module
from localvault.vault import InvalidMasterPassword, UnlockThrottled, create_vault, unlock_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "throttle reserve synthetic master"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "lgk-data"))
    vault_module._reset_unlock_throttle_state_for_tests()
    yield
    vault_module._reset_unlock_throttle_state_for_tests()


@pytest.fixture
def path(tmp_path):
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    session.lock()
    return tmp_path / "vault.json"


def test_attempts_running_together_each_count(path, monkeypatch):
    free = vault_module.THROTTLE_FREE_ATTEMPTS
    start = threading.Barrier(free + 1)
    original = vault_module._open_with_password

    def slow_open(*args, **kwargs):
        time.sleep(0.5)  # every attempt has started before any of them gets its answer
        return original(*args, **kwargs)

    monkeypatch.setattr(vault_module, "_open_with_password", slow_open)
    outcomes: list[str] = []

    def attempt():
        start.wait(timeout=10)
        try:
            unlock_vault(path, "wrong password here")
        except InvalidMasterPassword:
            outcomes.append("wrong")
        except UnlockThrottled:
            outcomes.append("throttled")

    threads = [threading.Thread(target=attempt) for _ in range(free + 1)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert sorted(outcomes) == ["throttled"] + ["wrong"] * free
    assert vault_module.UnlockThrottle(path).failures == free


def test_reserved_attempt_beyond_the_free_ones_is_refused_before_argon2(path, monkeypatch):
    throttle = vault_module.UnlockThrottle(path)
    for _ in range(vault_module.THROTTLE_FREE_ATTEMPTS):
        throttle.reserve()
    with pytest.raises(UnlockThrottled):
        throttle.reserve()


def test_a_success_writes_nothing_beside_the_vault(path):
    before = sorted(p.name for p in path.parent.iterdir())
    unlock_vault(path, MASTER).lock()
    assert sorted(p.name for p in path.parent.iterdir()) == before


def test_an_error_that_is_not_about_the_password_is_not_counted(path, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("read failed")

    monkeypatch.setattr(vault_module, "_open_with_password", broken)
    with pytest.raises(OSError):
        unlock_vault(path, "wrong password here")
    assert vault_module.UnlockThrottle(path).failures == 0



def test_an_undone_attempt_keeps_the_back_off_of_one_reserved_meanwhile(path, monkeypatch):
    clock = [5_000_000.0]
    monkeypatch.setattr(vault_module, "_monotonic", lambda: clock[0])
    throttle = vault_module.UnlockThrottle(path)
    for _ in range(vault_module.THROTTLE_FREE_ATTEMPTS):
        clock[0] += 1_000
        throttle.reserve()
        throttle.confirm_failure()
    clock[0] += 1_000
    throttle.reserve()  # attempt A
    clock[0] += throttle.remaining_backoff_seconds() + 1
    throttle.reserve()  # attempt B, while A's slow key derivation still runs
    throttle.undo_failure()  # A had no answer about the password: only its own count goes
    assert throttle.failures == vault_module.THROTTLE_FREE_ATTEMPTS + 1
    with pytest.raises(UnlockThrottled):
        throttle.reserve()  # the wait for the count that is left still holds
