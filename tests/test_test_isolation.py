"""Tests must never read or write the owner's real LocalGateKeys data folder."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from localvault import config, error_log, licensing
from localvault.settings import settings_path


def _real() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LocalGateKeys"


def test_settings_path_is_not_the_real_data_folder():
    assert _real() not in settings_path().resolve().parents


@pytest.mark.parametrize("where", [config.data_dir, config.profiles_dir, licensing.license_path, error_log.log_path],
                         ids=["data_dir", "profiles_dir", "license_path", "log_path"])
def test_data_paths_stay_under_the_isolated_test_folder(where):
    isolated = Path(os.environ["LOCALGATEKEYS_DATA_DIR"]).resolve()
    path = where().resolve()
    assert path == isolated or isolated in path.parents
    assert _real() != path and _real() not in path.parents
