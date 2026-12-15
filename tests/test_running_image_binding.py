"""Desktop fill binds the checked program file to the image the target process runs from (py-core-30)."""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from localvault import signature, uia

windows = pytest.mark.skipif(
    sys.platform != "win32", reason="the process image check is Windows only"
)


@windows
def test_own_image_matches_and_other_file_does_not() -> None:
    import psutil

    with signature.held_executable(psutil.Process().exe()) as (handle, _final):
        assert signature.is_running_image(handle, os.getpid())
    with signature.held_executable(
        str(Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe")
    ) as (handle, _):
        assert not signature.is_running_image(handle, os.getpid())


@windows
def test_unknown_process_fails_closed() -> None:
    import psutil

    assert signature.running_image_device_path(0) is None
    with signature.held_executable(psutil.Process().exe()) as (handle, _final):
        assert not signature.is_running_image(handle, 2**31 - 1)


@windows
def test_renamed_image_with_another_file_in_its_place(tmp_path) -> None:
    """The recorded start path still names the old place; only the moved file is the running image."""
    import psutil

    base = Path(sys.base_prefix)
    for dll in base.glob("*.dll"):
        shutil.copy(dll, tmp_path / dll.name)
    running = tmp_path / "target.exe"
    shutil.copy(base / "python.exe", running)
    child = subprocess.Popen(
        [str(running), "-c", "import time; time.sleep(60)"],
        env={**os.environ, "PYTHONHOME": str(base)},
    )
    try:
        deadline = time.monotonic() + 20
        while (
            signature.running_image_device_path(child.pid) is None and time.monotonic() < deadline
        ):
            time.sleep(0.1)
        if child.poll() is not None:
            pytest.skip("a copied interpreter could not start here")
        moved = tmp_path / "moved.exe"
        running.rename(moved)
        shutil.copy(base / "python.exe", running)  # the same bytes, a different file
        assert Path(psutil.Process(child.pid).exe()) == running
        with signature.held_executable(str(running)) as (handle, _final):
            assert not signature.is_running_image(handle, child.pid)
        with signature.held_executable(str(moved)) as (handle, _final):
            assert signature.is_running_image(handle, child.pid)
        with pytest.raises(uia.UIAutomationError, match="Restart the app"):
            uia._executable_identity(str(running), allow_cache=False, pid=child.pid)
        digest, _signer = uia._executable_identity(str(moved), allow_cache=False, pid=child.pid)
        assert len(digest) == 64
    finally:
        child.kill()
        child.wait()
        uia._cached_authenticode_for_digest.cache_clear()


def test_fill_refuses_when_held_file_is_not_the_image(monkeypatch) -> None:
    hashed: list[str] = []
    monkeypatch.setattr(uia, "held_executable", lambda path: contextlib.nullcontext((path, path)))
    monkeypatch.setattr(uia, "sha256_of_file", lambda handle: hashed.append(handle) or "C" * 64)
    monkeypatch.setattr(
        uia, "authenticode_info", lambda path: {"status": "Valid", "thumbprint": "D" * 40}
    )
    monkeypatch.setattr(uia, "is_running_image", lambda handle, pid: False)
    with pytest.raises(uia.UIAutomationError):
        uia._executable_identity("/apps/swapped.exe", allow_cache=False, pid=1234)
    assert hashed == []  # refused before anything is hashed or a signer cached
    monkeypatch.setattr(uia, "is_running_image", lambda handle, pid: pid == 1234)
    assert uia._executable_identity("/apps/swapped.exe", allow_cache=False, pid=1234)[0] == "C" * 64
    uia._cached_authenticode_for_digest.cache_clear()


def test_overlay_identity_without_pid_skips_image_check(monkeypatch) -> None:
    monkeypatch.setattr(uia, "held_executable", lambda path: contextlib.nullcontext((path, path)))
    monkeypatch.setattr(uia, "sha256_of_file", lambda handle: "E" * 64)
    monkeypatch.setattr(uia, "authenticode_info", lambda path: None)
    monkeypatch.setattr(
        uia, "is_running_image", lambda handle, pid: pytest.fail("not for the overlay")
    )
    assert uia._executable_identity("/apps/overlay.exe", allow_cache=False)[0] == "E" * 64
    uia._cached_authenticode_for_digest.cache_clear()
