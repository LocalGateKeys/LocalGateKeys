"""Erasing a profile folder removes a directory junction inside it, never the files the junction points to."""
from __future__ import annotations

import subprocess
import sys

import pytest

from localvault.device_erase import erase_tree


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions")
def test_junction_in_the_profile_folder_is_not_followed(tmp_path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"not the profile's")
    profile = tmp_path / "profile"
    (profile / "sub").mkdir(parents=True)
    (profile / "vault.json").write_bytes(b"vault")
    (profile / "sub" / "note.bin").write_bytes(b"data")
    made = subprocess.run(["cmd", "/c", "mklink", "/J", str(profile / "sub" / "link"), str(outside)],
                          capture_output=True, check=False)
    if made.returncode != 0:
        pytest.skip("could not create a junction here")
    assert erase_tree(profile) == []
    assert not profile.exists()
    assert (outside / "keep.txt").read_bytes() == b"not the profile's"


def test_nested_folders_are_erased(tmp_path) -> None:
    profile = tmp_path / "profile"
    (profile / "a" / "b").mkdir(parents=True)
    (profile / "a" / "b" / "x.bin").write_bytes(b"x")
    (profile / "last.json").write_bytes(b"{}")
    assert erase_tree(profile, last=profile / "last.json") == []
    assert not profile.exists()
