"""Page calls for settings, onboarding, licences, updates and diagnostics. Mixed into ``bridge.Api``."""
from __future__ import annotations

from typing import Any

from .. import i18n
from ..i18n import t
from ..version import APP_VERSION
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
from .result import ApiError, guarded, ok


class _AppCalls(_ApiCore):

    # ------------------------------------------------------------------ app
    @guarded
    def app_info(self) -> dict[str, Any]:
        return ok(version=APP_VERSION, glass=self._glass)

    # ---------------------------------------------------------------- language
    @guarded
    def i18n_bundle(self) -> dict[str, Any]:
        return ok(lang=i18n.current(), messages=i18n.catalog())

    @guarded
    def status_get(self) -> dict[str, Any]:
        return ok(**self._home.status())

    @guarded
    def agent_exposure_get(self, item_id: Any) -> dict[str, Any]:
        return ok(**self._health.agent_exposure(_text(item_id, "item", 128)))

    @guarded
    def agent_exposure_dismiss(self, item_id: Any) -> dict[str, Any]:
        return ok(**self._health.dismiss_agent_exposure(_text(item_id, "item", 128)))

    # ---------------------------------------------------------------- settings
    @guarded
    def settings_page(self) -> dict[str, Any]:
        return ok(**self._settings.page())

    @guarded
    def settings_set(self, key: Any, value: Any) -> dict[str, Any]:
        if not isinstance(value, (bool, int, str)) or (isinstance(value, str) and len(value) > 1024):
            raise ApiError("invalid", t("settings.error.invalidValue"))
        key = _text(key, "setting", 64)
        result = self._settings.apply(key, value)
        if key == "appearance":
            set_theme = getattr(self._window_ops, "set_theme", None)
            if callable(set_theme):
                try:
                    set_theme(self._controller.settings.appearance)
                except Exception:  # noqa: BLE001, S110 - the title bar colour is cosmetic
                    pass
        return ok(**result)

    @guarded
    def settings_choose_folder(self, key: Any) -> dict[str, Any]:
        return ok(**self._settings.choose_folder(_text(key, "setting", 64)))

    # ----------------------------------------------------------------- licence
    @guarded
    def licence_view(self) -> dict[str, Any]:
        return ok(**self._licence.view())

    @guarded
    def licence_install(self, text: Any) -> dict[str, Any]:
        return ok(**self._licence.install(_text(text, "licence", 65536)))

    @guarded
    def licence_install_file(self) -> dict[str, Any]:
        return ok(**self._licence.install_file())

    @guarded
    def licence_remove(self) -> dict[str, Any]:
        return ok(**self._licence.remove())

    # ----------------------------------------------------------------- updates
    @guarded
    def updates_check(self) -> dict[str, Any]:
        # Strict offline consent is always asked by Python, never waived by the page.
        return ok(**self._updates.check())

    @guarded
    def updates_open_release(self) -> dict[str, Any]:
        return ok(**self._updates.open_release_page())

    @guarded
    def updates_reminder(self) -> dict[str, Any]:
        return ok(**self._updates.reminder())

    @guarded
    def updates_snooze(self) -> dict[str, Any]:
        return ok(**self._updates.snooze())

    # ------------------------------------------------------------------ rating
    @guarded
    def rating_prompt(self) -> dict[str, Any]:
        return ok(**self._rating.prompt())

    @guarded
    def rating_answer(self, rate: Any) -> dict[str, Any]:
        return ok(**self._rating.answer(rate is True))

    @guarded
    def rating_open(self) -> dict[str, Any]:
        return ok(**self._rating.open())

    # -------------------------------------------------------------- store move
    @guarded
    def store_move_notice(self) -> dict[str, Any]:
        return ok(**self._store_move.notice())

    @guarded
    def store_move_answer(self, open_store: Any) -> dict[str, Any]:
        return ok(**self._store_move.answer(open_store is True))

    @guarded
    def store_move_open(self) -> dict[str, Any]:
        return ok(**self._store_move.open())

    # --------------------------------------------------------------- developer
    @guarded
    def developer_status(self) -> dict[str, Any]:
        return ok(**self._developer.status())

    @guarded
    def developer_set(self, key: Any, value: Any) -> dict[str, Any]:
        if key != "ssh_agent" or not isinstance(value, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._developer.set_agent(value))

    @guarded
    def developer_key_toggle(self, item_id: Any, on: Any) -> dict[str, Any]:
        if not isinstance(on, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._developer.toggle_key(_text(item_id, "item", 128), on))

    @guarded
    def developer_generate_key(self, title: Any = "") -> dict[str, Any]:
        return ok(**self._developer.generate_key(_text(title or "", "title", 128)))

    @guarded
    def developer_copy_public_key(self, item_id: Any) -> dict[str, Any]:
        return ok(**self._developer.copy_public_key(_text(item_id, "item", 128)))

    @guarded
    def developer_cli_get(self) -> dict[str, Any]:
        return ok(**self._developer.cli_enabled())

    @guarded
    def developer_cli_set(self, enabled: Any) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._developer.set_cli(enabled))

    @guarded
    def developer_agents_set(self, key: Any, enabled: Any) -> dict[str, Any]:
        if key not in ("enabled", "hello", "passkeys_only", "commands") or not isinstance(enabled, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._developer.set_agents(key, enabled))

    @guarded
    def developer_agent_item_get(self, item_id: Any) -> dict[str, Any]:
        return ok(**self._developer.agent_item(_text(item_id, "item", 128)))

    @guarded
    def developer_agent_item_set(self, item_id: Any, on: Any) -> dict[str, Any]:
        if not isinstance(on, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._developer.set_agent_item(_text(item_id, "item", 128), on))

    @guarded
    def developer_cli_item_toggle(self, item_id: Any, on: Any) -> dict[str, Any]:
        if not isinstance(on, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._developer.toggle_cli_item(_text(item_id, "item", 128), on))

    @guarded
    def developer_copy_reference(self, item_id: Any, field: Any = "") -> dict[str, Any]:
        return ok(**self._developer.copy_reference(_text(item_id, "item", 128), _text(field or "", "field", 128)))

    @guarded
    def developer_env_apply(self) -> dict[str, Any]:
        return ok(**self._developer.env_apply())

    @guarded
    def developer_env_undo(self) -> dict[str, Any]:
        return ok(**self._developer.env_undo())

    @guarded
    def developer_git_plan(self, item_id: Any) -> dict[str, Any]:
        return ok(**self._developer.git_preview(_text(item_id, "item", 128)))

    @guarded
    def developer_git_apply(self, item_id: Any) -> dict[str, Any]:
        return ok(**self._developer.git_apply(_text(item_id, "item", 128)))

    @guarded
    def developer_git_undo(self) -> dict[str, Any]:
        return ok(**self._developer.git_undo())

    @guarded
    def errorlog_open(self) -> dict[str, Any]:
        import os

        from ..error_log import log_path

        folder = log_path().parent
        folder.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(folder)  # noqa: S606 - opens the app's own log folder in Explorer
        return ok()

    @guarded
    def onboarding_state(self) -> dict[str, Any]:
        return ok(**self._onboarding.view())

    @guarded
    def onboarding_card(self) -> dict[str, Any]:
        return ok(**self._onboarding.card())

    @guarded
    def onboarding_perform(self, step: Any = None) -> dict[str, Any]:
        return ok(**self._onboarding.perform(_text(step, "step", 32)))

    @guarded
    def onboarding_skip(self, step: Any = None) -> dict[str, Any]:
        return ok(**self._onboarding.skip(_optional_text(step, "step", 32)))

    @guarded
    def onboarding_skip_all(self) -> dict[str, Any]:
        return ok(**self._onboarding.skip_all())

    @guarded
    def onboarding_hide(self) -> dict[str, Any]:
        return ok(**self._onboarding.hide())

    @guarded
    def onboarding_show(self) -> dict[str, Any]:
        return ok(**self._onboarding.show_again())

    @guarded
    def onboarding_test_connection(self) -> dict[str, Any]:
        return ok(**self._onboarding.test_connection())
