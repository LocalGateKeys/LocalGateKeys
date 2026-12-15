"""Page calls for desktop fill, the palette, auto-type and the window. Mixed into ``bridge.Api``."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from localvault.module_lookup import ModuleLookup

from ..i18n import t
from .bridge_common import (
    _BACKUP_PASSWORD_LIMIT as _BACKUP_PASSWORD_LIMIT,
)
from .bridge_common import (  # noqa: F401 (re-exported: callers and tests use bridge.<name>)
    MAX_PASSWORD_LENGTH as MAX_PASSWORD_LENGTH,
)
from .bridge_common import (
    PageSecret as PageSecret,
)
from .bridge_common import (
    WindowOps as WindowOps,
)
from .bridge_common import (
    _dict as _dict,
)
from .bridge_common import (
    _ids as _ids,
)
from .bridge_common import (
    _int as _int,
)
from .bridge_common import (
    _NoDialogs as _NoDialogs,
)
from .bridge_common import (
    _nothing as _nothing,
)
from .bridge_common import (
    _optional_text as _optional_text,
)
from .bridge_common import (
    _ref as _ref,
)
from .bridge_common import (
    _secret as _secret,
)
from .bridge_common import (
    _text as _text,
)
from .bridge_core import _ApiCore
from .result import ApiError, fail, guarded, ok

if TYPE_CHECKING:
    from . import bridge as _bridge
else:  # looked up on bridge when used, so a monkeypatched bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.api.bridge")


class _DesktopCalls(_ApiCore):

    # ---------------------------------------------------------------- modals
    @guarded
    def modal_answer(self, request_id: Any, value: Any = None) -> dict[str, Any]:
        return ok(accepted=bool(self._port.answer(_text(request_id, "request", 64), value)))

    # ---------------------------------------------------------------- window
    @guarded
    def window_theme_sync(self) -> dict[str, Any]:
        set_theme = getattr(self._window_ops, "set_theme", None)
        if callable(set_theme):
            set_theme(self._controller.settings.appearance)
        return ok()

    @guarded
    def window_minimize(self) -> dict[str, Any]:
        self._window_ops.minimize()
        return ok()

    @guarded
    def window_toggle_maximize(self) -> dict[str, Any]:
        self._window_ops.toggle_maximize()
        return ok()

    @guarded
    def window_close(self) -> dict[str, Any]:
        self._window_ops.close()
        return ok()

    @guarded
    def system_open_url(self, url: Any) -> dict[str, Any]:
        text = _text(url, "link", 2048)
        parts = urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return fail("invalid", t("bridge.onlyWebLinksCanBe"))
        _bridge.webbrowser.open(text)
        return ok()

    # ------------------------------------------------------------------ home
    @guarded
    def nav_get(self) -> dict[str, Any]:
        return ok(**self._home.nav())

    @guarded
    def palette_query(self, query: Any = "", scope: Any = "everything") -> dict[str, Any]:
        return ok(**self._palette.query(_text(query or "", "search", 512), _text(scope, "scope", 16)))

    @guarded
    def palette_run(self, command_id: Any) -> dict[str, Any]:
        return ok(**self._palette.run(_text(command_id, "command", 64)))

    @guarded
    def autotype_settings_get(self) -> dict[str, Any]:
        return ok(**self._autotype.settings_get())

    @guarded
    def autotype_settings_set(self, enabled: Any, confirm: Any) -> dict[str, Any]:
        if type(enabled) is not bool or type(confirm) is not bool:
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._autotype.settings_set(enabled, confirm))

    @guarded
    def autotype_run(self, ref: Any) -> dict[str, Any]:
        return ok(**self._autotype.run(_ref(ref)))

    @guarded
    def shortcuts_list(self) -> dict[str, Any]:
        from ..app.workspace import shortcuts

        return ok(**shortcuts(self._controller.settings))

    @guarded
    def desktop_bind_scan(self, entry_id: Any = None) -> dict[str, Any]:
        return ok(**self._desktop_service().scan_for_binding(_optional_text(entry_id, "item", 128)))

    @guarded
    def desktop_bind_form(self, token: Any) -> dict[str, Any]:
        return ok(**self._desktop_service().binding_form(_text(token, "binding", 64)))

    @guarded
    def desktop_bind_save(self, token: Any, user_index: Any, password_index: Any, label: Any = "", username: Any = "",
                          password: Any = "") -> dict[str, Any]:
        if user_index is not None:
            user_index = _int(user_index, "field")
        return ok(**self._desktop_service().save_binding(
            _text(token, "binding", 64), user_index, _int(password_index, "field"), _text(label or "", "label", 512),
            _text(username or "", "username", 512), _text(password or "", "password", MAX_PASSWORD_LENGTH)))

    @guarded
    def desktop_signin_scan(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._desktop_service().sign_in_buttons(_text(entry_id, "item", 128)))

    @guarded
    def desktop_signin_save(self, token: Any, index: Any) -> dict[str, Any]:
        return ok(**self._desktop_service().map_sign_in(_text(token, "binding", 64), _int(index, "button")))

    @guarded
    def desktop_web_warning_reset(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._desktop_service().require_web_warning(_text(entry_id, "item", 128)))

    @guarded
    def desktop_fill(self, entry_id: Any) -> dict[str, Any]:
        return ok(**self._desktop_service().fill_entry_now(_text(entry_id, "item", 128)))

    # ------------------------------------------------- quick-search palette
    @guarded
    def palette_copy(self, ref: Any, field: Any) -> dict[str, Any]:
        """Copy a field of a search result; the same checks, prompts and clipboard timeout as item_copy."""
        return ok(**self._palette_secrets.copy(_ref(ref), _text(field, "field", 16)))

    @guarded
    def palette_fill(self, ref: Any) -> dict[str, Any]:
        """Fill the chosen row, and only it, into the window the palette was opened over."""
        item = _ref(ref)
        if not self._controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        if item["source"] != "credential" or item["kind"] != "desktop":
            raise ApiError("cannot_fill", t("quickPalette.cannotFill"))
        target = self._palette_target() if self._palette_target is not None else 0
        return ok(**self._desktop_service().fill_entry_into(
            item["id"], int(target or 0), hide=self._palette_hide_window or _nothing,
            show_again=self._palette_show_again or _nothing))

    @guarded
    def palette_hide(self) -> dict[str, Any]:
        hook = self._palette_hide
        if hook is not None:
            hook()
        return ok()
