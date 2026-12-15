"""rename_with_retry rides out a brief Windows sharing refusal but never replaces an existing target."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

import localvault.config as config


def _flaky_rename(monkeypatch: pytest.MonkeyPatch, refusals: int) -> list[int]:
    real = os.rename
    calls: list[int] = []

    def rename(source, target):
        calls.append(1)
        if len(calls) <= refusals:
            raise PermissionError("in use")
        real(source, target)

    monkeypatch.setattr(config.os, "rename", rename)
    monkeypatch.setattr(config.os, "name", "nt")
    monkeypatch.setattr(config.time, "sleep", lambda _s: None)
    return calls


def test_a_brief_refusal_is_retried_and_the_folder_moves(monkeypatch, tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "vault.json").write_text("{}", encoding="utf-8")
    calls = _flaky_rename(monkeypatch, refusals=2)
    config.rename_with_retry(stage, tmp_path / "restored")
    assert len(calls) == 3
    assert (tmp_path / "restored" / "vault.json").exists() and not stage.exists()


def test_an_existing_target_is_never_retried_into(monkeypatch, tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    target = tmp_path / "restored"
    target.mkdir()
    calls = _flaky_rename(monkeypatch, refusals=99)
    with pytest.raises(PermissionError):
        config.rename_with_retry(stage, target)
    assert len(calls) == 1 and stage.exists()


def test_a_lasting_refusal_gives_up_at_the_deadline(monkeypatch, tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    monkeypatch.setattr(config, "REPLACE_RETRY_SECONDS", 0.0)
    calls = _flaky_rename(monkeypatch, refusals=99)
    with pytest.raises(PermissionError):
        config.rename_with_retry(stage, tmp_path / "restored")
    assert len(calls) == 1 and stage.exists()
