"""Buttons that take the user to the setting a message talks about.

A result or toast that mentions a setting carries ``action`` (see :func:`open_settings`) so the page can show
"Open … settings" next to the text instead of telling the user where to click.
"""
from __future__ import annotations

from typing import Any

from ..i18n import t

# The Settings page's own section names, so the button says the name the user sees there.
SECTION_LABELS = {"privacy": "settings.section.privacy", "autofill": "settings.section.autofill",
                  "backups": "settings.section.backups", "unlocking": "settings.section.unlocking"}
CLIPBOARD_OFF = "settingLinks.clipboardAutoClearIsOff"


def open_settings(section: str, label: str | None = None) -> dict[str, Any]:
    """A ``{label, route, params}`` action that opens one Settings section."""
    name = t(SECTION_LABELS[section]) if section in SECTION_LABELS else "the"
    return {"label": label or t("settingLinks.openSettings", v1=name), "route": "settings",
            "params": {"section": section}}


def clipboard_result(copied: str, clipboard: Any) -> dict[str, Any]:
    """``{"message"}`` for a copy, plus a link to the clipboard setting when auto-clear is off."""
    timeout = int(getattr(clipboard, "timeout_seconds", 0) or 0)
    if timeout:
        return {"message": t("settingLinks.clipboardClearsInSeconds", copied=copied, timeout=timeout)}
    return {"message": f"{copied} {t(CLIPBOARD_OFF)}", "action": open_settings("privacy", t("settingLinks.turnOnAutoClear"))}
