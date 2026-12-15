"""The seam between application logic and whichever UI asks the user things.

Brokers, the item-limit gate and (later) the controller never import a UI
toolkit. They call a :class:`UiPort`; the Tk app plugs in ``TkUiPort`` and the
WebView app plugs in its own port. A port method may block the calling thread
until the user answers.
"""
from __future__ import annotations

import inspect
import threading
from collections.abc import Callable
from typing import Any, Literal, Protocol

from ..secret_text import SecretText


class UiPort(Protocol):
    def confirm(self, title: str, message: str) -> bool:
        """A port may also take ``confirm_label``, ``cancel_label`` and ``danger`` (see :func:`confirm_action`)."""
        ...

    def notify(self, kind: Literal["info", "error"], title: str, message: str) -> None: ...

    def ask_passkey(self, mode: str, *, origin: str, rp_id: str, profile_name: str,
                    accounts: list[dict[str, Any]], excluded: bool, surface: str = "browser",
                    caller: dict[str, Any] | None = None, cancel: threading.Event | None = None,
                    timeout: float | None = None, top_origin: str | None = None) -> tuple[str, str | None]:
        """A set ``cancel`` or an elapsed ``timeout`` answers ("cancel", None) and takes this prompt off the page.

        ``top_origin``: a sign-in from a frame of another site; the dialog names that site too."""
        ...

    def show_upgrade(self, *, limit: int, message: str, on_enter: Callable[[], None]) -> None: ...

    def ask_password(self, title: str, message: str) -> SecretText | None: ...


class UiPortHost:
    """Mixin giving ``self.ui``; the WebView host sets it before any prompt."""

    @property
    def ui(self) -> UiPort:
        port = self.__dict__.get("_ui")
        if port is None:
            raise RuntimeError("No UI port is attached to this host")
        return port

    @ui.setter
    def ui(self, port: UiPort) -> None:
        self.__dict__["_ui"] = port


def ui_port_of(host: Any) -> UiPort:
    """``host.ui``; every host the app builds has one."""
    port = getattr(host, "ui", None)
    if port is None:
        raise RuntimeError("No UI port is attached to this host")
    return port


def _takes_labels(port: Any) -> bool:
    try:
        params = inspect.signature(port.confirm).parameters
    except (TypeError, ValueError, AttributeError):
        return False
    return "danger" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def confirm_action(port: UiPort, title: str, message: str, *, confirm_label: str, cancel_label: str,
                   danger: bool = True) -> bool:
    """Ask with verb buttons ("Delete forever" / "Keep") instead of Allow / Deny; ``danger`` shows it in red.

    A port that only takes (title, message) still gets the question, with its own buttons.
    """
    if _takes_labels(port):
        labelled: Any = port  # _takes_labels: its confirm takes the label keywords
        return bool(labelled.confirm(title, message, confirm_label=confirm_label, cancel_label=cancel_label,
                                     danger=danger))
    return bool(port.confirm(title, message))


def safe_confirm(port: UiPort, title: str, message: str) -> bool:
    """Ask for approval; any failure to get an answer (timeout, closed UI) is a denial."""
    try:
        return bool(port.confirm(title, message))
    except Exception as exc:  # noqa: BLE001 - an unanswered approval must never approve
        try:
            from .. import error_log

            error_log.log_exception("approval", exc)
        except Exception:  # noqa: BLE001, S110 - logging must not turn a denial into a crash
            pass
        return False
