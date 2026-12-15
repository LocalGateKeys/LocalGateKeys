"""The per-item custom icon picker: a picture, a bundled brand logo or a built-in glyph (synced, see
``item_icon_choice``)."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..api.result import ApiError
from ..i18n import t
from ..item_icon_choice import (
    ItemIconError,
    PictureLimit,
    UnknownChoice,
    live_map,
    to_stored,
    to_view,
    write_choice,
)
from ..vault import VaultError
from .secrets import refuse_travel_hidden


class ItemIconService:
    def __init__(self, controller: Any, changed: Callable[[], None]) -> None:
        self._controller = controller
        self._changed = changed

    def _session(self) -> Any:
        controller = self._controller
        if not controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        controller.require_lease(controller.guard.lease())
        return controller.session

    @staticmethod
    def _require_item(session: Any, ref: dict[str, str]) -> dict[str, Any]:
        refuse_travel_hidden(session, ref["id"])
        payload = session._require_payload()
        rows = payload.get("entries" if ref["source"] == "credential" else "items") or []
        if not any(isinstance(row, dict) and str(row.get("id")) == ref["id"] for row in rows):
            raise ApiError("not_found", t("typed.err.itemGone"))
        return payload  # type: ignore[no-any-return]

    def get(self, ref: dict[str, str]) -> dict[str, Any]:
        payload = self._require_item(self._session(), ref)
        return {"choice": to_view(live_map(payload).get(ref["id"]))}

    def set(self, ref: dict[str, str], choice: dict[str, Any] | None) -> dict[str, Any]:
        session = self._session()
        self._require_item(session, ref)
        try:
            stored = to_stored(choice)
        except ItemIconError:
            raise ApiError("invalid", t("itemIcon.err.image")) from None
        except UnknownChoice:
            raise ApiError("invalid", t("itemIcon.err.unknown")) from None
        try:
            write_choice(session, ref["id"], stored)
        except PictureLimit:
            raise ApiError("limit", t("itemIcon.err.limit")) from None
        except (VaultError, ValueError, OSError):
            raise ApiError("failed", t("itemIcon.err.failed")) from None
        self._controller.touch()
        self._changed()
        return self.get(ref)
