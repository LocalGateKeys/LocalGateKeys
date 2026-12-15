"""Print the clipboard owner, sequence number and formats (names), and whether a given secret is on it."""
import json
import sys

import psutil
import win32clipboard as wc
import win32gui
import win32process

secret = json.load(open(sys.argv[1]))[sys.argv[2]] if len(sys.argv) > 2 else None
import ctypes

seq = ctypes.windll.user32.GetClipboardSequenceNumber()
owner = ctypes.windll.user32.GetClipboardOwner()
owner_pid = win32process.GetWindowThreadProcessId(owner)[1] if owner else 0
wc.OpenClipboard()
try:
    formats, fmt = [], 0
    while True:
        fmt = wc.EnumClipboardFormats(fmt)
        if not fmt:
            break
        try:
            name = wc.GetClipboardFormatName(fmt)
        except Exception:  # noqa: BLE001
            name = {1: "CF_TEXT", 13: "CF_UNICODETEXT", 7: "CF_OEMTEXT", 16: "CF_LOCALE"}.get(fmt, str(fmt))
        value = None
        if name in ("ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory",
                    "CanUploadToCloudClipboard"):
            try:
                value = wc.GetClipboardData(fmt)
            except Exception as exc:  # noqa: BLE001
                value = repr(exc)
        formats.append((name, value if not isinstance(value, bytes) else value.hex()))
    text = None
    try:
        text = wc.GetClipboardData(13)
    except Exception:  # noqa: BLE001
        pass
finally:
    wc.CloseClipboard()
name = psutil.Process(owner_pid).name() if owner_pid else None
print(json.dumps({"seq": seq, "owner_pid": owner_pid, "owner": name, "formats": formats,
                  "secret_on_clipboard": (secret is not None and text == secret), "text_len": len(text or "")}))
