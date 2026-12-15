"""Pentest W26-1: WebView2 environment overrides are removed before the window starts."""
from __future__ import annotations

from localvault.web.main import scrub_webview2_environment


def test_every_webview2_override_is_removed_and_others_are_kept() -> None:
    env = {
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS": "--remote-debugging-port=9222",
        "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER": r"C:\evil",
        "webview2_user_data_folder": r"C:\elsewhere",
        "PATH": r"C:\Windows",
        "LOCALGATEKEYS_DATA_DIR": r"C:\data",
    }
    removed = scrub_webview2_environment(env)
    assert sorted(removed) == ["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
                               "webview2_user_data_folder"]
    assert env == {"PATH": r"C:\Windows", "LOCALGATEKEYS_DATA_DIR": r"C:\data"}


def test_nothing_to_remove() -> None:
    env = {"PATH": "x"}
    assert scrub_webview2_environment(env) == []
    assert env == {"PATH": "x"}
