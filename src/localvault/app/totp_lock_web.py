"""2FA lock page calls (docs/superpowers/specs/2026-12-02-totp-lock.md sections 5, 7 and 8).

The vault session does the work (``vault_totp_lock._TotpLockMixin``); this service checks the session
lease, keeps the per-device unlock timer in ``AppSettings.totp_unlock_seconds`` and tells the page that
items changed after a switch. Passwords arrive as ``SecretText`` and are wiped by the bridge.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

from ..api.result import ApiError
from ..i18n import t
from ..session_guard import StaleSession
from ..totp_lock import (
    UNLOCK_SECONDS_CHOICES,
    TotpLocked,
    TotpNoRecovery,
    TotpPasswordError,
    TotpRecoveryFormatError,
    TotpShareMulti,
    TotpShareOwner,
    TotpThrottled,
    format_recovery_code,
    normalize_recovery_code,
)
from ..vault_errors import VaultError
from .secrets import SESSION_CHANGED
from .setting_links import clipboard_result


class TotpLockService:
    def __init__(self, controller: Any) -> None:
        self._controller = controller

    def _session(self) -> Any:
        controller = self._controller
        if not controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        try:
            lease = controller.guard.lease()
            controller.require_lease(lease)
        except StaleSession:
            raise ApiError("session_changed", t(SESSION_CHANGED)) from None
        return controller.session

    @staticmethod
    def _run(call: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Run a session call; its typed 2FA errors go to ``guarded`` (totp_locked / totp_password / totp_wait /
        totp_recovery_format / totp_no_recovery / totp_share_owner / totp_share_multi), any other refusal (too
        short, same as the
        master password, not on) is an ``invalid`` answer."""
        try:
            return dict(call(*args, **kwargs))
        except (TotpLocked, TotpPasswordError, TotpThrottled, TotpRecoveryFormatError, TotpNoRecovery,
                TotpShareOwner, TotpShareMulti):
            raise
        except VaultError as exc:
            raise ApiError("invalid", str(exc)) from None

    def _changed(self) -> None:
        bus = getattr(self._controller, "_bus", None)
        if bus is not None:
            bus.emit("items.changed", {})

    @staticmethod
    def _seconds(value: Any) -> int:
        if type(value) is not int or value not in UNLOCK_SECONDS_CHOICES:
            raise ApiError("invalid", t("totpLock.err.unlockFor"))
        return value

    def _keep_seconds(self, seconds: int) -> None:
        """Store the timer in this device's settings (not synced) and apply it to the open session."""
        controller = self._controller
        settings = controller.settings
        if getattr(settings, "totp_unlock_seconds", None) != seconds:
            candidate = replace(settings, totp_unlock_seconds=seconds)
            try:
                candidate.save()
            except OSError:
                raise ApiError("invalid", t("settings.error.notSaved")) from None
            controller.settings = candidate

    # ------------------------------------------------------------ calls
    def status(self) -> dict[str, Any]:
        return dict(self._session().totp_lock_status())

    def enable(self, password: Any, unlock_seconds: Any = None) -> dict[str, Any]:
        session = self._session()
        seconds = None if unlock_seconds is None else self._seconds(unlock_seconds)
        result = self._run(session.totp_lock_enable, password, unlock_seconds=seconds)
        if seconds is not None:
            self._keep_seconds(seconds)
        self._changed()
        return result

    def disable(self, password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_lock_disable, password)
        self._changed()
        return result

    def change(self, old: Any, new: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_lock_change, old, new)
        self._changed()
        return result

    def unlock(self, password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_lock_unlock, password)
        self._changed()
        return result

    def lock(self) -> dict[str, Any]:
        result = self._run(self._session().totp_lock_lock)
        self._changed()
        return result

    def set_unlock_seconds(self, seconds: Any) -> dict[str, Any]:
        session = self._session()
        value = self._seconds(seconds)
        self._keep_seconds(value)
        session.totp_set_unlock_seconds(value)
        return dict(session.totp_lock_status())

    def forget(self) -> dict[str, Any]:
        result = self._run(self._session().totp_lock_forget)
        self._changed()
        return result

    def recover(self, code: Any, new_password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_lock_recover, code, new_password)
        self._changed()
        return result

    def copy_recovery(self, code: Any) -> dict[str, Any]:
        """Copy a recovery code just shown (well formed, as normalized by spec section 7) through the app's
        clipboard with its auto-clear timer.  Not logged, not kept, no password history."""
        self._session()
        normalized = normalize_recovery_code(code)  # TotpRecoveryFormatError before anything is copied
        try:
            text = format_recovery_code(normalized.decode("ascii"))
        finally:
            normalized[:] = b"\0" * len(normalized)
        clipboard = self._controller.clipboard
        clipboard.copy(text)
        del text
        clear_seconds = int(getattr(clipboard, "timeout_seconds", 0) or 0)
        result = clipboard_result(t("totpLock.recoveryCopied"), clipboard)
        return {"message": result["message"], "clear_seconds": clear_seconds}

    def new_recovery_code(self) -> dict[str, Any]:
        return self._run(self._session().totp_lock_new_recovery_code)

    # ------------------------------------------------------------ share locks (section 8)
    def share_status(self, collection_id: Any) -> dict[str, Any]:
        return self._run(self._session().totp_share_lock_status, collection_id)

    def share_enable(self, collection_id: Any, password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_share_lock_enable, collection_id, password)
        self._changed()
        return result

    def share_disable(self, collection_id: Any, password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_share_lock_disable, collection_id, password)
        self._changed()
        return result

    def share_change(self, collection_id: Any, old: Any, new: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_share_lock_change, collection_id, old, new)
        self._changed()
        return result

    def share_recover(self, collection_id: Any, code: Any, new_password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_share_lock_recover, collection_id, code, new_password)
        self._changed()
        return result

    def share_new_recovery_code(self, collection_id: Any) -> dict[str, Any]:
        return self._run(self._session().totp_share_lock_new_recovery_code, collection_id)

    def share_unlock(self, collection_id: Any, password: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_share_lock_unlock, collection_id, password)
        self._changed()
        return result

    def share_lock(self, collection_id: Any) -> dict[str, Any]:
        result = self._run(self._session().totp_share_lock_lock, collection_id)
        self._changed()
        return result
