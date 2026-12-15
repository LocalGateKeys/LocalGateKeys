"""Profiles for the WebView UI: list, add, edit, photo, remove (``profile_ui`` / ``agent.profiles_clicked`` without Tk)."""
from __future__ import annotations

from typing import Any

from .. import licensing
from ..api.result import ApiError
from ..i18n import t
from ..profiles import CAMERA_UNLOCK_BLOCKS_DELETE, ProfileError, VaultLimitReached
from .ui_port import confirm_action

REMOVE_TEXT = ("profiles.removeFromLocalgatekeysItsEncrypted")
HANDOVER_NOTE = ("profiles.lockingLocalgatekeysDoesNotSign")
INTRO = ("profiles.selectALocalgatekeysProfileEach")


def initials(name: str) -> str:
    words = [w for w in str(name).split() if w[:1].isalnum()]
    if not words:
        return "?"
    return (words[0][0] + (words[1][0] if len(words) > 1 else "")).upper()


class ProfilesService:
    def __init__(self, controller: Any, port: Any, dialogs: Any) -> None:
        self._controller = controller
        self._port = port
        self._dialogs = dialogs

    def _unlocked(self) -> None:
        """Changes to existing profiles are made from an unlocked vault (the lock screen only chooses or adds one)."""
        if not self._controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        self._controller.require_lease(self._controller.guard.lease())

    def _refresh(self) -> None:
        self._controller._extras_cache = None
        self._controller._publish()

    @property
    def _profiles(self) -> Any:
        return self._controller.profiles

    def _row(self, record: Any, active_id: str | None) -> dict[str, Any]:
        return {"id": record.id, "name": record.name, "color": record.color, "initials": initials(record.name),
                "active": record.id == active_id, "last_used_at": int(record.last_used_at or 0),
                "photo": f"data:image/png;base64,{record.photo_data}" if record.photo_data else ""}

    def list(self) -> dict[str, Any]:
        active = self._profiles.active_profile()
        active_id = active.id if active else None
        return {"profiles": [self._row(p, active_id) for p in self._profiles.list_profiles()],
                "intro": t(INTRO), "note": t(HANDOVER_NOTE)}

    def _find(self, profile_id: str) -> Any:
        record = next((p for p in self._profiles.list_profiles() if p.id == profile_id), None)
        if record is None:
            raise ApiError("not_found", t("controller.thatProfileNoLongerExists"))
        return record

    def create(self, name: str) -> dict[str, Any]:
        # Adding works from the lock screen too: a new profile is an empty vault and
        # opens no other profile's data. From an unlocked vault the lease still applies.
        if self._controller.is_unlocked():
            self._unlocked()
        try:
            record = self._profiles.create_profile(str(name), vault_limit=licensing.vault_limit())
        except VaultLimitReached as exc:
            # The upgrade sheet, as for the item limit; the page also shows the message.
            try:
                self._port.show_upgrade(limit=exc.limit, message=t("vaults.limitReached"), on_enter=lambda: None)
            except Exception:  # noqa: BLE001 - no window (tests): the error below still says why
                pass
            raise ApiError("vault_limit", t("vaults.limitReached")) from None
        except (ProfileError, ValueError) as exc:
            raise ApiError("invalid", str(exc)) from None
        self._controller._extras_cache = None
        active = self._profiles.active_profile()
        return {"profile": self._row(record, active.id if active else None)}

    def update(self, profile_id: str, *, name: str | None = None, color: str | None = None) -> dict[str, Any]:
        self._unlocked()
        self._find(profile_id)
        try:
            record = self._profiles.update_profile(profile_id, name=name, color=color)
        except (ProfileError, ValueError) as exc:
            raise ApiError("invalid", str(exc)) from None
        self._controller._extras_cache = None
        self._controller._publish()
        return {"profile": self._row(record, getattr(self._profiles.active_profile(), "id", None)),
                "message": t("profiles.profileUpdated")}

    def photo(self, profile_id: str) -> dict[str, Any]:
        self._unlocked()
        self._find(profile_id)
        source = self._dialogs.open_file(t("profiles.chooseAProfilePhoto"))
        if not source:
            raise ApiError("cancelled", t("recovery.noFileWasChosen"))
        try:
            record = self._profiles.set_profile_photo(profile_id, source)
        except (ProfileError, ValueError, OSError) as exc:
            raise ApiError("invalid", str(exc) or t("profiles.thatImageCouldNotBe")) from None
        return {"profile": self._row(record, getattr(self._profiles.active_profile(), "id", None))}

    def remove_photo(self, profile_id: str) -> dict[str, Any]:
        self._unlocked()
        self._find(profile_id)
        record = self._profiles.set_profile_photo(profile_id, None)
        return {"profile": self._row(record, getattr(self._profiles.active_profile(), "id", None))}

    def _refuse_camera_unlock(self, profile_id: str) -> None:
        if self._profiles.camera_unlock_blocks_delete(profile_id):
            raise ApiError("invalid", CAMERA_UNLOCK_BLOCKS_DELETE)

    def _not_authorized(self) -> ApiError:
        self._port.notify("error", t("unlockMethods.notAuthorized"), t("unlockMethods.masterPasswordDidNotMatch"))
        return ApiError("not_authorized", t("unlockMethods.masterPasswordDidNotMatch"))

    def _check_owner(self, record: Any, lease: Any) -> None:
        """The removed profile's own master password (with its key file / YubiKey) before anything is erased.

        The open profile is checked against its session; another profile's vault file is opened read-only and
        locked again at once. A profile without a vault file asks for the open profile's master password. A
        duress session, and a profile whose real vault is held after a duress unlock, get the same prompt and
        the same "did not match" answer, and nothing is removed.
        """
        from .. import duress
        from ..vault import (
            FactorMismatch,
            FactorRequired,
            InvalidMasterPassword,
            UnlockThrottled,
            VaultError,
            unlock_vault,
        )
        from .factors import YubiKeyFailure, make_responder, unlock_factors, verify_password_with_factors

        controller = self._controller
        session = controller.session
        active = self._profiles.active_profile()
        is_active = active is not None and active.id == record.id
        path = self._profiles.vault_path(record.id)
        own_vault = is_active or path.exists()
        name = record.name if own_vault else getattr(active, "name", "")
        # The port hands over a SecretText this method owns: it is wiped however the check ends.
        password = self._port.ask_password(t("profiles.removeProfile"), t("profiles.enterPasswordToRemove", name=name))
        try:
            controller.require_lease(lease)
            if password is None:
                raise ApiError("cancelled", t("error.cancelled"))
            try:
                if is_active or not own_vault:
                    verify_password_with_factors(controller, session, password)
                else:
                    factors, _chosen = unlock_factors(controller.settings, path, None,
                                                      controller.yubikey_responder or make_responder)
                    unlock_vault(path, password, factors=factors, upgrade_envelope=False).lock()
            except ApiError:
                raise
            except YubiKeyFailure as exc:
                raise exc.api_error() from None
            except UnlockThrottled as exc:
                raise ApiError("throttled", str(exc)) from None
            except (FactorRequired, FactorMismatch) as exc:
                self._port.notify("error", t("unlockMethods.notAuthorized"), str(exc))
                code = "factor_required" if isinstance(exc, FactorRequired) else "factor_mismatch"
                raise ApiError(code, str(exc)) from None
            except (InvalidMasterPassword, VaultError, OSError, ValueError):
                raise self._not_authorized() from None
        finally:
            if password is not None:
                password.wipe()
        controller.require_lease(lease)
        if session is None or duress.is_decoy(session) or (not is_active and controller._held(record)):
            raise self._not_authorized()

    def delete(self, profile_id: str) -> dict[str, Any]:
        self._unlocked()
        record = self._find(profile_id)
        if len(self._profiles.list_profiles()) <= 1:
            raise ApiError("invalid", t("profiles.createAnotherProfileBeforeDeleting"))
        # delete_profile refuses a profile with camera unlock; say so before
        # asking, and above all before locking the vault for nothing.
        self._refuse_camera_unlock(profile_id)
        lease = self._controller.guard.lease()
        if not confirm_action(self._port, t("profiles.removeProfile"), t(REMOVE_TEXT).format(name=record.name), confirm_label=t("confirm.removeProfile"), cancel_label=t("confirm.keep")):
            raise ApiError("cancelled", t("error.cancelled"))
        self._controller.require_lease(lease)  # locked or switched while the confirm was open
        self._refuse_camera_unlock(profile_id)
        self._check_owner(record, lease)
        self._refuse_camera_unlock(profile_id)
        active = self._profiles.active_profile()
        was_active = active is not None and active.id == profile_id
        if was_active:
            self._controller.lock(t("profiles.profileRemovedVaultLocked"))
        try:
            try:
                self._profiles.delete_profile(profile_id)
            except (ProfileError, ValueError, OSError) as exc:
                raise ApiError("invalid", str(exc) or t("profiles.theProfileCouldNotBe")) from None
            if was_active:
                remaining = self._profiles.list_profiles()
                if remaining:
                    self._controller.select_profile(remaining[0].id)
        finally:
            # Whatever happened, the page must see the profiles and lock state as they now are.
            self._refresh()
        return {"message": t("profiles.removed", name=record.name)}
