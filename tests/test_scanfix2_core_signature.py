"""Desktop fill identity: the executable is hashed and its signer checked while nobody can change it."""
from __future__ import annotations

import hashlib
import os
import sys

import pytest

from localvault import signature, uia


def test_held_file_hash_matches_and_final_path_is_the_file(tmp_path) -> None:
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ synthetic executable")
    with signature.held_executable(str(exe)) as (handle, final):
        assert signature.sha256_of_file(handle) == hashlib.sha256(b"MZ synthetic executable").hexdigest().upper()
        assert os.path.samefile(final, exe)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows share modes")
def test_held_file_cannot_be_changed_replaced_or_renamed(tmp_path) -> None:
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ genuine")
    other = tmp_path / "evil.exe"
    other.write_bytes(b"MZ evil")
    with signature.held_executable(str(exe)) as (handle, _final):
        with pytest.raises(OSError):
            exe.write_bytes(b"MZ evil")
        with pytest.raises(OSError):
            os.replace(other, exe)
        with pytest.raises(OSError):
            os.rename(exe, tmp_path / "moved.exe")
        assert exe.read_bytes() == b"MZ genuine"  # other readers still work
        assert signature.sha256_of_file(handle) == hashlib.sha256(b"MZ genuine").hexdigest().upper()
    exe.write_bytes(b"MZ changed")  # released afterwards


@pytest.mark.skipif(sys.platform != "win32", reason="Windows share modes")
def test_running_executable_can_be_held() -> None:
    with signature.held_executable(sys.executable) as (handle, final):
        assert len(signature.sha256_of_file(handle)) == 64 and os.path.samefile(final, sys.executable)


def test_signer_is_checked_while_the_file_is_held(tmp_path, monkeypatch) -> None:
    uia._cached_authenticode_for_digest.cache_clear()
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ genuine")
    seen: list[bytes] = []

    def signer(path: str):
        if sys.platform == "win32":
            with pytest.raises(OSError):
                exe.write_bytes(b"MZ swapped")  # the swap the cache could otherwise be poisoned with
        with open(path, "rb") as handle:
            seen.append(handle.read())
        return {"status": "Valid", "thumbprint": "D" * 40}

    monkeypatch.setattr(uia, "authenticode_info", signer)
    digest, info = uia._executable_identity(str(exe), allow_cache=False)
    assert digest == hashlib.sha256(b"MZ genuine").hexdigest().upper()
    assert seen == [b"MZ genuine"] and info["status"] == "Valid"
    uia._cached_authenticode_for_digest.cache_clear()


def test_missing_executable_is_a_fill_error(tmp_path) -> None:
    with pytest.raises(uia.UIAutomationError):
        uia._executable_identity(str(tmp_path / "gone.exe"), allow_cache=False)
