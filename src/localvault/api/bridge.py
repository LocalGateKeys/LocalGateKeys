"""The object pywebview exposes to the page as ``window.pywebview.api``.

Only public methods are callable from JavaScript, so collaborators live in
underscore attributes. Every method validates its arguments, returns the
``api.result`` shape and never raises to the page.
"""
from __future__ import annotations

import webbrowser  # noqa: F401 (re-exported: tests use bridge.webbrowser)
from typing import Any

from .bridge_app import _AppCalls
from .bridge_backup import _BackupCalls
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
from .bridge_desktop import _DesktopCalls
from .bridge_items import _ItemCalls
from .bridge_sync import _SyncCalls
from .bridge_vault import _VaultCalls
from .result import (
    ApiError as ApiError,  # noqa: F401 (re-exported: moved code or tests use bridge.ApiError)
)


class Api(_VaultCalls, _BackupCalls, _SyncCalls, _ItemCalls, _DesktopCalls, _AppCalls):
    """The page's calls. Each mixin (bridge_vault, bridge_backup, ...) holds one area; the public
    methods are copied onto Api below, so ``vars(Api)`` lists every page call as before."""


def _copy_page_calls(cls: type) -> None:
    """Copy each mixin's public methods onto ``cls`` itself, refusing a name defined twice.

    The vault lock wrapping and PAGE_CALLS below read ``vars(Api)``: with the copies, a page call
    defined in any mixin is wrapped and listed exactly as when Api held every method directly.
    """
    for base in cls.__mro__[1:]:
        if base is object:
            continue
        for name, member in vars(base).items():
            if callable(member) and not name.startswith("_"):
                if name in vars(cls):
                    raise RuntimeError(f"page call {name!r} is defined twice")
                setattr(cls, name, member)


_copy_page_calls(Api)

# Calls that never wait for the vault lock: they do not touch the vault, must answer
# while another call is waiting for the user (modal answers, cancel, lock), or run
# sync jobs that take the lock themselves through the sync gate.
_NO_VAULT_LOCK = frozenset({
    "app_info", "vault_state", "modal_answer", "window_minimize", "window_toggle_maximize", "window_close",
    "window_theme_sync", "system_open_url", "vault_lock", "vault_dismiss_erased", "lock_emergency", "lock_switch", "vault_unlock",
    "vault_create", "vault_recover", "master_password_strength", "vault_unlock_hello", "vault_unlock_security_key", "vault_unlock_face", "face_cancel",
    "face_switch_camera", "health_cancel", "secret_scan_cancel", "secret_scan_choose_folder", "collection_share_choose_folder", "profiles_list", "profiles_select", "status_get",
    "import_cancel", "transfer_cancel", "legacy_import", "legacy_fresh", "shortcuts_list",
    "onboarding_test_connection",
    # Desktop jobs wait for the user to switch apps and for UI Automation; they take the lock per vault touch.
    "desktop_bind_scan", "desktop_bind_form", "desktop_bind_save", "desktop_fill",
    "desktop_signin_scan", "desktop_signin_save", "desktop_web_warning_reset",
    # The palette fill waits for the app behind it like desktop_fill; hiding touches no vault data.
    "palette_fill", "palette_hide",
    # QR scans wait for the camera; they take the lock only to read and fill the editor.
    "qr_scan_image", "qr_scan_camera", "qr_cancel", "qr_switch_camera",
    "qr_sheet_scan_image", "qr_sheet_scan_camera",
})


def _with_vault_lock(fn: Any) -> Any:
    import functools

    @functools.wraps(fn)
    def wrapper(self: Api, *args: Any, **kwargs: Any) -> Any:
        with self._controller.vault_lock:
            return fn(self, *args, **kwargs)

    return wrapper


for _name, _member in list(vars(Api).items()):
    if (callable(_member) and not _name.startswith("_") and _name not in _NO_VAULT_LOCK
            and not _name.startswith("sync_")):
        setattr(Api, _name, _with_vault_lock(_member))
del _name, _member

# The names the page may call: Api's public methods, the same set pywebview lists for window.pywebview.api.
PAGE_CALLS = frozenset(name for name, member in vars(Api).items() if callable(member) and not name.startswith("_"))

# The page calls whose arguments are passwords, by parameter name. Each one reaches only ``_secret``, which
# accepts a ``PageSecret``; the positions are looked up from the signatures, so a renamed parameter fails here.
_SECRET_PARAMS: dict[str, tuple[str, ...]] = {
    "vault_unlock": ("password",),
    "vault_create": ("password", "confirm"),
    "master_password_strength": ("password",),
    "vault_recover": ("new", "confirm"),
    "master_change": ("current", "new", "confirm"),
    "duress_setup": ("current", "password", "confirm"),
    "phrase_create": ("vault_password",),
    "heir_restore": ("new_password", "confirm"),
    "backup_create": ("backup_password", "confirm", "vault_password"),
    "backup_verify": ("backup_password", "vault_password"),
    "backup_restore": ("backup_password", "vault_password"),
    "backup_restore_phrase": ("backup_password", "new_password", "confirm"),
    "backup_test": ("backup_password", "vault_password"),
    "backup_verify_trial": ("vault_password",),
    "restore_test_run": ("backup_password", "vault_password"),
    "backup_password_set": ("first", "second"),
    "backup_password_change": ("old", "first", "second"),
    "backup_password_reset": ("first", "second"),
    "backup_key_rebind": ("password",),
    "backup_key_confirm": ("password",),
    "backup_key_remove": ("password",),
    "export_run": ("password", "confirm"),
    "totp_lock_enable": ("password",),
    "totp_lock_disable": ("password",),
    "totp_lock_change": ("old", "new"),
    "totp_lock_unlock": ("password",),
    "totp_lock_recover": ("code", "new_password"),
    "totp_lock_copy_recovery": ("code",),
    "totp_share_lock_enable": ("password",),
    "totp_share_lock_disable": ("password",),
    "totp_share_lock_change": ("old", "new"),
    "totp_share_lock_recover": ("code", "new_password"),
    "totp_share_lock_unlock": ("password",),
    # Sync passwords (cloud folder create / join / add or use a folder / change / lost device).
    "sync_password_check": ("password", "confirm"),
    "sync_create": ("password", "confirm"),
    "sync_join": ("password",),
    "sync_folder_setup": ("password", "confirm"),
    "sync_change_password": ("password", "confirm"),
    "sync_remove_device": ("password", "confirm"),
    "sync_lost_device": ("password", "confirm"),
    # Shared-collection (share) passwords.
    "collection_share_create": ("password", "confirm"),
    "collection_share_join": ("password",),
    "collection_share_rejoin": ("password",),
    "collection_share_remove_member": ("password", "confirm"),
    "collection_share_upgrade": ("password", "confirm"),
}


def _secret_positions() -> dict[str, frozenset[int]]:
    import inspect

    positions: dict[str, frozenset[int]] = {}
    for call_name, params in _SECRET_PARAMS.items():
        names = list(inspect.signature(getattr(Api, call_name)).parameters)[1:]  # without self
        positions[call_name] = frozenset(names.index(param) for param in params)
    return positions


PAGE_SECRET_ARGS = _secret_positions()


def hold_page_secrets(func_name: Any, param: Any) -> Any:
    """Swap each password in a page call's argument list for a ``PageSecret``, in place.

    Called by the call guard before pywebview starts the worker thread, so neither pywebview's
    copy of the list nor the frames that pass the arguments along keep the ``str``.
    """
    positions = PAGE_SECRET_ARGS.get(func_name) if isinstance(func_name, str) else None
    if positions and isinstance(param, list):
        for index in positions:
            if index < len(param) and isinstance(param[index], str) and param[index]:
                param[index] = PageSecret(param[index])
    return param


def _page_call(api: Api, name: str) -> Any:
    import inspect

    def call(self: Any, *args: Any, **kwargs: Any) -> Any:
        return getattr(api, name)(*args, **kwargs)

    call.__name__ = call.__qualname__ = name
    call.__signature__ = inspect.signature(getattr(Api, name))  # type: ignore[attr-defined]  # same JS params
    return call


def page_api(api: Api) -> Any:
    """The object handed to pywebview as js_api: one method per page call and nothing else.

    pywebview resolves a page call with getattr on every dotted segment, so the Api
    itself would let page script reach ``_controller`` and its collaborators. This
    object has no public attribute but the calls; the underscore paths that remain
    (``__class__``, a method's ``__closure__``) are refused by the call guard in
    ``web.window.install_call_guard``.
    """
    namespace: dict[str, Any] = {"__slots__": (), "__module__": __name__}
    for name in sorted(PAGE_CALLS):
        namespace[name] = _page_call(api, name)
    return type("PageApi", (), namespace)()
