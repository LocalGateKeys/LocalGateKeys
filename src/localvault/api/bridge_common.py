"""Page call argument checks, page secrets and window operations (re-exported by bridge)."""
from __future__ import annotations

from typing import Any, Protocol

from ..i18n import t
from ..secret_text import SecretText
from .result import ApiError

MAX_PASSWORD_LENGTH = 1024


class WindowOps(Protocol):
    def minimize(self) -> None: ...

    def toggle_maximize(self) -> None: ...

    def close(self) -> None: ...


# A backup password is 12-4096 characters (design section 3.2); the service checks the bounds.
_BACKUP_PASSWORD_LIMIT = 4096


def _text(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise ApiError("invalid", t("bridge.invalid", name=name))
    return value


class PageSecret:
    """A password argument from the page, handed over once.

    pywebview keeps a call's argument list (and every frame down to the bridge method keeps its
    arguments) until the call returns, which for an unlock is after the slow key derivation. The call
    guard (``web.window``) swaps each password ``str`` in that list for one of these, so ``_secret``
    takes the only reference and the ``str`` is released before the derivation starts. Released, not
    erased: Python cannot wipe a ``str``.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value: str | None = value

    def take(self) -> str | None:
        value, self._value = self._value, None
        return value

    def __repr__(self) -> str:
        return "PageSecret(...)"


def _secret(value: Any, name: str, limit: int = MAX_PASSWORD_LENGTH) -> SecretText:
    """The master password as a wipeable ``SecretText``; the calling bridge method wipes it when it returns."""
    if isinstance(value, PageSecret):
        value = value.take()
    text = _text(value, name, limit)
    try:
        return SecretText.from_str(text)
    except ValueError:
        # Unencodable text (a lone surrogate): a fixed message that never echoes the value.
        raise ApiError("invalid", t("bridge.invalid", name=name)) from None


def _optional_text(value: Any, name: str, limit: int) -> str | None:
    return None if value is None else _text(value, name, limit)


def _ref(value: Any) -> dict[str, str]:
    """An item reference from the page: exactly {source, id, kind} as short strings."""
    if (not isinstance(value, dict) or set(value) != {"source", "id", "kind"}
            or value.get("source") not in ("credential", "typed")
            or not all(isinstance(value[k], str) and 0 < len(value[k]) <= 128 for k in ("id", "kind"))):
        raise ApiError("invalid", t("bridge.invalidItem"))
    return {"source": value["source"], "id": value["id"], "kind": value["kind"]}


def _nothing() -> None:
    pass


def _ids(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > 5000 or not all(isinstance(v, str) and 0 < len(v) <= 128 for v in value):
        raise ApiError("invalid", t("bridge.invalidSelection"))
    return list(value)


def _int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError("invalid", t("bridge.invalid", name=name))
    return value


def _dict(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or len(value) > 64:
        raise ApiError("invalid", t("bridge.invalid", name=name))
    return value


class _NoDialogs:
    """Used when no window exists (tests, headless): every file dialog is unavailable."""

    def open_file(self, title: str, file_types: tuple[str, ...] | None = None) -> Any:
        raise ApiError("unavailable", t("error.dialogsUnavailable"))

    def save_file(self, title: str, name: str) -> Any:
        raise ApiError("unavailable", t("error.dialogsUnavailable"))

    def choose_folder(self, title: str) -> Any:
        raise ApiError("unavailable", t("error.dialogsUnavailable"))
