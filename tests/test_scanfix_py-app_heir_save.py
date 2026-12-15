"""Heir shard save: a shard whose every file name is taken is not counted as saved."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from localvault.api.result import ApiError
from localvault.app import heir_service


def _service(tmp_path, monkeypatch, holders):
    monkeypatch.setattr(heir_service.heir, "read_package",
                        lambda data: SimpleNamespace(holder=data.decode(), index=1))
    service = heir_service.HeirService.__new__(heir_service.HeirService)
    service._issued = {"h1": {"plan": None, "packages": [h.encode() for h in holders]}}
    service._dialogs = SimpleNamespace(choose_folder=lambda title: str(tmp_path))
    return service


def test_all_names_taken_is_an_error_not_a_saved_shard(tmp_path, monkeypatch):
    service = _service(tmp_path, monkeypatch, ["Ann"])
    (tmp_path / "Ann-shard-1.lgkheir").write_bytes(b"old")
    for attempt in range(1, 100):
        (tmp_path / f"Ann-shard-1 ({attempt}).lgkheir").write_bytes(b"old")
    with pytest.raises(ApiError) as failed:
        service.save_files("h1")
    assert failed.value.message == heir_service.t("heir.saveFailed")
    assert (tmp_path / "Ann-shard-1.lgkheir").read_bytes() == b"old"


def test_a_taken_name_moves_to_the_next_free_one(tmp_path, monkeypatch):
    service = _service(tmp_path, monkeypatch, ["Ann"])
    (tmp_path / "Ann-shard-1.lgkheir").write_bytes(b"old")
    result = service.save_files("h1")
    assert (tmp_path / "Ann-shard-1 (1).lgkheir").read_bytes() == b"Ann"
    assert result["message"] == heir_service.t("heir.shardsSaved", count=1, folder=str(tmp_path))
