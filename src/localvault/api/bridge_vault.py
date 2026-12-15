"""Page calls for unlocking, the master password, sign-in factors, profiles and heirs. Mixed into ``bridge.Api``."""
from __future__ import annotations

from contextlib import ExitStack
from typing import TYPE_CHECKING, Any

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
from .result import ApiError, guarded, ok

if TYPE_CHECKING:
    from . import bridge as _bridge
else:  # looked up on bridge when used, so a monkeypatched bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.api.bridge")


_TOTP_PASSWORD_LIMIT = 1024  # totp_lock.MAX_PASSWORD_CHARS


class _VaultCalls(_ApiCore):

    # -------------------------------------------------------------- profiles
    @guarded
    def profiles_list(self) -> dict[str, Any]:
        return ok(profiles=self._controller.list_profiles())

    @guarded
    def profiles_select(self, profile_id: Any) -> dict[str, Any]:
        return ok(**self._controller.select_profile(_text(profile_id, "profile", 128)))

    # ----------------------------------------------------------------- vault
    @guarded
    def vault_state(self) -> dict[str, Any]:
        return ok(**self._controller.state())

    @guarded
    def vault_unlock(self, password: Any, use_picked_keyfile: Any = False) -> dict[str, Any]:
        # use_picked_keyfile: the key file chosen with factors_pick_keyfile (its path never leaves Python);
        # otherwise the remembered one. The page never names a path.
        path = self._factors.picked_keyfile() if use_picked_keyfile is True else None
        with _bridge._secret(password, "password") as secret:
            if path is None:
                return ok(**self._controller.unlock(secret))
            return ok(**self._controller.unlock(secret, keyfile_path=path))

    @guarded
    def vault_create(self, password: Any, confirm: Any) -> dict[str, Any]:
        with ExitStack() as owned:  # each SecretText is wiped on exit, even when a later one is refused
            secret = owned.enter_context(_bridge._secret(password, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            return ok(**self._controller.create(secret, confirmation))

    @guarded
    def master_password_strength(self, password: Any) -> dict[str, Any]:
        """The strength line under a new master password; works while locked, keeps nothing."""
        from ..app.master_strength import master_strength_secret

        with _bridge._secret(password, "password") as secret:
            # The estimator's own str copies are overwritten before the result, which holds none of them, returns.
            return ok(**master_strength_secret(secret))

    @guarded
    def vault_lock(self) -> dict[str, Any]:
        return ok(**self._controller.lock())

    # ------------------------------------------------------------- 2FA lock
    # docs/superpowers/specs/2026-12-02-totp-lock.md section 5. Passwords are SecretText, wiped on return.
    def _totp_lock(self) -> Any:
        service = getattr(self, "_totp_lock_service", None)
        if service is None:
            from ..app.totp_lock_web import TotpLockService

            service = self._totp_lock_service = TotpLockService(self._controller)
        return service

    @guarded
    def totp_lock_status(self) -> dict[str, Any]:
        return ok(**self._totp_lock().status())

    @guarded
    def totp_lock_enable(self, password: Any, unlock_seconds: Any = None) -> dict[str, Any]:
        with _bridge._secret(password, "password", _TOTP_PASSWORD_LIMIT) as secret:
            return ok(**self._totp_lock().enable(secret, unlock_seconds))

    @guarded
    def totp_lock_disable(self, password: Any) -> dict[str, Any]:
        with _bridge._secret(password, "password", _TOTP_PASSWORD_LIMIT) as secret:
            return ok(**self._totp_lock().disable(secret))

    @guarded
    def totp_lock_change(self, old: Any, new: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            old_secret = owned.enter_context(_bridge._secret(old, "password", _TOTP_PASSWORD_LIMIT))
            new_secret = owned.enter_context(_bridge._secret(new, "password", _TOTP_PASSWORD_LIMIT))
            return ok(**self._totp_lock().change(old_secret, new_secret))

    @guarded
    def totp_lock_unlock(self, password: Any) -> dict[str, Any]:
        with _bridge._secret(password, "password", _TOTP_PASSWORD_LIMIT) as secret:
            return ok(**self._totp_lock().unlock(secret))

    @guarded
    def totp_lock_lock(self) -> dict[str, Any]:
        return ok(**self._totp_lock().lock())

    @guarded
    def totp_lock_set_unlock_seconds(self, seconds: Any) -> dict[str, Any]:
        return ok(**self._totp_lock().set_unlock_seconds(seconds))

    @guarded
    def totp_lock_forget(self) -> dict[str, Any]:
        return ok(**self._totp_lock().forget())

    @guarded
    def totp_lock_recover(self, code: Any, new_password: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            code_secret = owned.enter_context(_bridge._secret(code, "code", _TOTP_PASSWORD_LIMIT))
            new_secret = owned.enter_context(_bridge._secret(new_password, "password", _TOTP_PASSWORD_LIMIT))
            return ok(**self._totp_lock().recover(code_secret, new_secret))

    @guarded
    def totp_lock_copy_recovery(self, code: Any) -> dict[str, Any]:
        with _bridge._secret(code, "code", _TOTP_PASSWORD_LIMIT) as code_secret:
            return ok(**self._totp_lock().copy_recovery(code_secret))

    @guarded
    def totp_lock_new_recovery_code(self) -> dict[str, Any]:
        return ok(**self._totp_lock().new_recovery_code())

    # Share locks (section 8): the 2FA lock of one shared collection.
    @guarded
    def totp_share_lock_status(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._totp_lock().share_status(collection_id))

    @guarded
    def totp_share_lock_enable(self, collection_id: Any, password: Any = None) -> dict[str, Any]:
        if password is None:  # already on and unlocked: seal the codes that are still plain
            return ok(**self._totp_lock().share_enable(collection_id, None))
        with _bridge._secret(password, "password", _TOTP_PASSWORD_LIMIT) as secret:
            return ok(**self._totp_lock().share_enable(collection_id, secret))

    @guarded
    def totp_share_lock_disable(self, collection_id: Any, password: Any) -> dict[str, Any]:
        with _bridge._secret(password, "password", _TOTP_PASSWORD_LIMIT) as secret:
            return ok(**self._totp_lock().share_disable(collection_id, secret))

    @guarded
    def totp_share_lock_change(self, collection_id: Any, old: Any, new: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            old_secret = owned.enter_context(_bridge._secret(old, "password", _TOTP_PASSWORD_LIMIT))
            new_secret = owned.enter_context(_bridge._secret(new, "password", _TOTP_PASSWORD_LIMIT))
            return ok(**self._totp_lock().share_change(collection_id, old_secret, new_secret))

    @guarded
    def totp_share_lock_recover(self, collection_id: Any, code: Any, new_password: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            code_secret = owned.enter_context(_bridge._secret(code, "code", _TOTP_PASSWORD_LIMIT))
            new_secret = owned.enter_context(_bridge._secret(new_password, "password", _TOTP_PASSWORD_LIMIT))
            return ok(**self._totp_lock().share_recover(collection_id, code_secret, new_secret))

    @guarded
    def totp_share_lock_new_recovery_code(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._totp_lock().share_new_recovery_code(collection_id))

    @guarded
    def totp_share_lock_unlock(self, collection_id: Any, password: Any) -> dict[str, Any]:
        with _bridge._secret(password, "password", _TOTP_PASSWORD_LIMIT) as secret:
            return ok(**self._totp_lock().share_unlock(collection_id, secret))

    @guarded
    def totp_share_lock_lock(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._totp_lock().share_lock(collection_id))

    @guarded
    def vault_dismiss_erased(self) -> dict[str, Any]:
        return ok(**self._controller.dismiss_erased_notice())

    @guarded
    def recovery_count(self, ref: Any) -> dict[str, Any]:
        return ok(**self._extras.recovery_count(_ref(ref)))

    @guarded
    def recovery_get(self, ref: Any) -> dict[str, Any]:
        return ok(**self._extras.recovery_codes(_ref(ref)))

    @guarded
    def recovery_save(self, ref: Any, codes: Any) -> dict[str, Any]:
        if not isinstance(codes, list) or len(codes) > 100 or not all(isinstance(c, str) and len(c) <= 512 for c in codes):
            raise ApiError("invalid", t("bridge.atMost100RecoveryCodes"))
        return ok(**self._extras.recovery_codes_save(_ref(ref), codes))

    @guarded
    def recovery_use_next(self, ref: Any) -> dict[str, Any]:
        return ok(**self._extras.recovery_use_next(_ref(ref)))

    @guarded
    def policy_get(self, ref: Any) -> dict[str, Any]:
        return ok(**self._extras.policy(_ref(ref)))

    @guarded
    def policy_save(self, ref: Any, changes: Any) -> dict[str, Any]:
        return ok(**self._extras.policy_save(_ref(ref), _dict(changes, "policy")))

    @guarded
    def security_center(self) -> dict[str, Any]:
        return ok(**self._security.center())

    @guarded
    def security_set(self, key: Any, value: Any) -> dict[str, Any]:
        if not isinstance(value, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._security.set_setting(_text(key, "setting", 64), value))

    @guarded
    def master_info(self) -> dict[str, Any]:
        return ok(**self._master.info())

    @guarded
    def master_change(self, current: Any, new: Any, confirm: Any, phrase: Any = None) -> dict[str, Any]:
        with ExitStack() as owned:
            current_secret = owned.enter_context(_bridge._secret(current, "password"))
            new_secret = owned.enter_context(_bridge._secret(new, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            return ok(**self._master.change(current_secret, new_secret, confirmation,
                                            _optional_text(phrase, t("bridge.recoveryPhrase"), 1024)))

    @guarded
    def recovery_kit_facts(self) -> dict[str, Any]:
        return ok(**self._recovery.kit_facts())

    # ------------------------------------------------- duress password (sub-plan 08, Task 4)
    @guarded
    def duress_status(self) -> dict[str, Any]:
        return ok(**self._duress.view())

    @guarded
    def duress_setup(self, current: Any, password: Any, confirm: Any, lock_hours: Any,
                     items: Any = None) -> dict[str, Any]:
        ids = _ids([] if items is None else items)
        hours = _int(lock_hours, t("duress.lockHours"))
        with ExitStack() as owned:  # every SecretText is wiped on exit, even when a later one is refused
            current_secret = owned.enter_context(_bridge._secret(current, "password"))
            secret = owned.enter_context(_bridge._secret(password, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            return ok(**self._duress.setup(current_secret, secret, confirmation, hours, ids))

    @guarded
    def duress_remove(self) -> dict[str, Any]:
        return ok(**self._duress.remove())

    # ------------------------------------------------- emergency access (sub-plan 08)
    @guarded
    def heir_plan_list(self) -> dict[str, Any]:
        return ok(**self._heir.view())

    @guarded
    def heir_plan_choose_folder(self) -> dict[str, Any]:
        return ok(**self._heir.choose_folder())

    @guarded
    def heir_plan_create(self, k: Any, holders: Any, wait_days: Any, folder: Any, owner: Any,
                         phrase: Any) -> dict[str, Any]:
        if not isinstance(holders, list) or not 2 <= len(holders) <= 5:
            raise ApiError("invalid", t("heir.err.invalid"))
        names = [_text(name, t("heir.holder"), 64) for name in holders]
        return ok(**self._heir.create(k=_int(k, "k"), holders=names, wait_days=_int(wait_days, "days"),
                                      folder=_text(folder, "folder", 1024), owner=_text(owner, "owner", 128),
                                      phrase=_text(phrase, t("bridge.recoveryPhrase"), 1024)))

    @guarded
    def heir_plan_set_folder(self) -> dict[str, Any]:
        return ok(**self._heir.set_folder())

    @guarded
    def heir_plan_sheet(self, handle: Any) -> dict[str, Any]:
        return ok(**self._heir.sheet(_text(handle, "plan", 64)))

    @guarded
    def heir_plan_save(self, handle: Any) -> dict[str, Any]:
        return ok(**self._heir.save_files(_text(handle, "plan", 64)))

    @guarded
    def heir_plan_done(self, handle: Any) -> dict[str, Any]:
        return ok(**self._heir.done(_text(handle, "plan", 64)))

    @guarded
    def heir_plan_deny(self, request_id: Any) -> dict[str, Any]:
        return ok(**self._heir.deny(_text(request_id, "request", 64)))

    @guarded
    def heir_plan_grant(self, request_id: Any, phrase: Any) -> dict[str, Any]:
        return ok(**self._heir.grant(_text(request_id, "request", 64),
                                     _text(phrase, t("bridge.recoveryPhrase"), 1024)))

    @guarded
    def heir_backup_now(self) -> dict[str, Any]:
        return ok(**self._heir.backup_now())

    @guarded
    def heir_receive_view(self) -> dict[str, Any]:
        return ok(**self._heir.receive_view())

    @guarded
    def heir_shard_add_file(self) -> dict[str, Any]:
        return ok(**self._heir.shard_add_file())

    @guarded
    def heir_shard_add_text(self, text: Any) -> dict[str, Any]:
        return ok(**self._heir.shard_add_text(_text(text, "shard", 8192)))

    @guarded
    def heir_shards_clear(self) -> dict[str, Any]:
        return ok(**self._heir.shards_clear())

    @guarded
    def heir_receive_folder(self) -> dict[str, Any]:
        return ok(**self._heir.choose_receive_folder())

    @guarded
    def heir_request_create(self) -> dict[str, Any]:
        return ok(**self._heir.request())

    @guarded
    def heir_restore(self, name: Any, new_password: Any, confirm: Any) -> dict[str, Any]:
        name_text = _text(name, t("bridge.profileName"), 128)
        with ExitStack() as owned:
            new_secret = owned.enter_context(_bridge._secret(new_password, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            return ok(**self._heir.restore(name_text, new_secret, confirmation))

    @guarded
    def phrase_create(self, vault_password: Any) -> dict[str, Any]:
        with _bridge._secret(vault_password, "password") as vault_secret:
            return ok(**self._recovery.phrase_create(vault_secret))

    @guarded
    def phrase_confirm(self, token: Any, answers: Any) -> dict[str, Any]:
        if not isinstance(answers, list) or len(answers) > 24 or not all(isinstance(a, str) and len(a) <= 64 for a in answers):
            raise ApiError("invalid", t("bridge.invalidWords"))
        return ok(**self._recovery.phrase_confirm(_text(token, "card", 64), answers))

    @guarded
    def phrase_close(self, token: Any) -> dict[str, Any]:
        return ok(**self._recovery.phrase_close(_text(token, "card", 64)))

    @guarded
    def vault_recover(self, phrase: Any, new: Any, confirm: Any) -> dict[str, Any]:
        phrase_text = _text(phrase, t("bridge.recoveryPhrase"), 1024)
        with ExitStack() as owned:
            new_secret = owned.enter_context(_bridge._secret(new, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            return ok(**self._controller.recover(phrase_text, new_secret, confirmation))

    @guarded
    def lock_emergency(self) -> dict[str, Any]:
        return ok(**self._lockmodes.emergency_lock())

    @guarded
    def lock_switch(self) -> dict[str, Any]:
        return ok(**self._lockmodes.lock_and_switch())

    # ---------------------------------------------------- Hello and camera
    @guarded
    def hello_status(self) -> dict[str, Any]:
        return ok(**self._hello.status())

    @guarded
    def hello_enable(self) -> dict[str, Any]:
        return ok(**self._hello.enable())

    @guarded
    def hello_disable(self) -> dict[str, Any]:
        return ok(**self._hello.disable())

    @guarded
    def hello_auto_start(self, value: Any) -> dict[str, Any]:
        if not isinstance(value, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._hello.set_auto_start(value))

    @guarded
    def hello_offer(self) -> dict[str, Any]:
        return ok(**self._hello.offer())

    @guarded
    def hello_offer_answer(self, accepted: Any) -> dict[str, Any]:
        return ok(**self._hello.answer_offer(accepted is True))

    @guarded
    def vault_unlock_hello(self) -> dict[str, Any]:
        return ok(**self._hello.unlock())

    @guarded
    def security_key_status(self) -> dict[str, Any]:
        return ok(**self._security_key.status())

    @guarded
    def security_key_enable(self) -> dict[str, Any]:
        return ok(**self._security_key.enable())

    @guarded
    def security_key_disable(self) -> dict[str, Any]:
        return ok(**self._security_key.disable())

    @guarded
    def vault_unlock_security_key(self) -> dict[str, Any]:
        return ok(**self._security_key.unlock())

    @guarded
    def face_status(self) -> dict[str, Any]:
        return ok(**self._face.status())

    @guarded
    def face_enable(self) -> dict[str, Any]:
        return ok(**self._face.enable())

    @guarded
    def face_disable(self) -> dict[str, Any]:
        result = self._face.disable()
        phrase = result.pop("new_recovery_phrase", None)
        notes = result.pop("phrase_notes", None)
        if phrase:
            # Removing camera verification replaced the recovery phrase (L-4): the page shows it once.
            result["phrase_card"] = self._recovery.phrase_card(phrase, notes)
        return ok(**result)

    @guarded
    def face_cancel(self) -> dict[str, Any]:
        return ok(**self._face.cancel())

    @guarded
    def face_switch_camera(self) -> dict[str, Any]:
        return ok(**self._face.switch_camera())

    @guarded
    def vault_unlock_face(self) -> dict[str, Any]:
        return ok(**self._face.unlock())

    @guarded
    def factors_status(self) -> dict[str, Any]:
        return ok(**self._factors.status())

    @guarded
    def factors_pick_keyfile(self) -> dict[str, Any]:
        return ok(**self._factors.pick_keyfile())

    @guarded
    def factors_add_keyfile(self) -> dict[str, Any]:
        # The file is picked in Python's own open dialog: the page never names a path.
        return ok(**self._phrase_card(self._factors.add_keyfile()))

    @guarded
    def factors_create_keyfile(self) -> dict[str, Any]:
        # The location is picked in Python's own save dialog.
        return ok(**self._phrase_card(self._factors.create_keyfile()))

    @guarded
    def factors_add_yubikey(self, slot: Any = 2) -> dict[str, Any]:
        if isinstance(slot, bool) or slot not in (1, 2):
            raise ApiError("invalid", t("bridge.invalid", name="slot"))
        return ok(**self._phrase_card(self._factors.add_yubikey(int(slot))))

    @guarded
    def factors_check_backup_yubikey(self) -> dict[str, Any]:
        return ok(**self._factors.check_backup_yubikey())

    @guarded
    def factors_remove(self, kind: Any) -> dict[str, Any]:
        return ok(**self._factors.remove(_text(kind, "kind", 32)))

    @guarded
    def factors_set_always_ask(self, value: Any) -> dict[str, Any]:
        if not isinstance(value, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._phrase_card(self._factors.set_always_ask(value)))

    @guarded
    def factors_set_remember(self, value: Any) -> dict[str, Any]:
        if not isinstance(value, bool):
            raise ApiError("invalid", t("bridge.invalidSwitchValue"))
        return ok(**self._factors.set_remember(value))

    @guarded
    def factors_cancel(self) -> dict[str, Any]:
        return ok(**self._factors.cancel())

    # ---------------------------------------------------------------- profiles
    @guarded
    def profiles_manage(self) -> dict[str, Any]:
        return ok(**self._profiles.list())

    @guarded
    def profiles_create(self, name: Any) -> dict[str, Any]:
        return ok(**self._profiles.create(_text(name, t("bridge.profileName"), 128)))

    @guarded
    def profiles_update(self, profile_id: Any, name: Any = None, color: Any = None) -> dict[str, Any]:
        return ok(**self._profiles.update(_text(profile_id, "profile", 128), name=_optional_text(name, t("bridge.profileName"), 128),
                                          color=_optional_text(color, "colour", 16)))

    @guarded
    def profiles_photo(self, profile_id: Any) -> dict[str, Any]:
        return ok(**self._profiles.photo(_text(profile_id, "profile", 128)))

    @guarded
    def profiles_remove_photo(self, profile_id: Any) -> dict[str, Any]:
        return ok(**self._profiles.remove_photo(_text(profile_id, "profile", 128)))

    @guarded
    def profiles_delete(self, profile_id: Any) -> dict[str, Any]:
        return ok(**self._profiles.delete(_text(profile_id, "profile", 128)))

    # ------------------------------------------------- feature pack 2026-11-15
    @guarded
    def access_get(self, ref: Any) -> dict[str, Any]:
        return ok(**self._access.get(_ref(ref)))

    @guarded
    def access_save(self, ref: Any, changes: Any) -> dict[str, Any]:
        result = self._access.save(_ref(ref), _dict(changes, "access"))
        self._changed()
        return ok(**result)

    @guarded
    def travel_get(self) -> dict[str, Any]:
        return ok(**self._travel.get())

    @guarded
    def travel_save(self, collections: Any, tags: Any) -> dict[str, Any]:
        if not isinstance(collections, list) or not isinstance(tags, list) or len(collections) > 100                 or len(tags) > 100:
            raise ApiError("invalid", t("travel.chooseCollections"))
        result = self._travel.save([_text(c, "collection", 64) for c in collections],
                                   [_text(x, "tag", 256) for x in tags])
        self._changed()
        return ok(**result)

    @guarded
    def travel_off(self) -> dict[str, Any]:
        result = self._travel.off()
        self._changed()
        return ok(**result)

    @guarded
    def privacy_proof_get(self) -> dict[str, Any]:
        return ok(**self._privacy.get())

    @guarded
    def privacy_proof_export(self) -> dict[str, Any]:
        return ok(**self._privacy.export())

    @guarded
    def estate_create(self) -> dict[str, Any]:
        return ok(**self._power.estate_create())

    # ---------------------------------------------------------------- startup
    @guarded
    def legacy_import(self) -> dict[str, Any]:
        startup = self._controller.startup
        if startup is None:
            raise ApiError("invalid", t("bridge.thereIsNothingToImport"))
        startup.import_legacy()
        return ok(**self._controller.state())

    @guarded
    def legacy_fresh(self) -> dict[str, Any]:
        startup = self._controller.startup
        if startup is None:
            raise ApiError("invalid", t("bridge.thereIsNothingToDecide"))
        startup.fresh()
        return ok(**self._controller.state())
