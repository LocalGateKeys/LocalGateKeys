"""Page calls for backups, restores, exports, imports, transfers and phone backups. Mixed into ``bridge.Api``."""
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


class _BackupCalls(_ApiCore):

    @guarded
    def import_card_dismiss(self) -> dict[str, Any]:
        return ok(**self._home.dismiss_import_card())

    # ---------------------------------------------------------------- backups
    @guarded
    def backup_status(self) -> dict[str, Any]:
        return ok(**self._recovery.status())

    @guarded
    def backup_create(self, backup_password: Any, confirm: Any, vault_password: Any) -> dict[str, Any]:
        with ExitStack() as owned:  # every SecretText is wiped on exit, even when a later one is refused
            backup_secret = owned.enter_context(_bridge._secret(backup_password, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            vault_secret = owned.enter_context(_bridge._secret(vault_password, "password"))
            return ok(**self._recovery.create_backup(backup_secret, confirmation, vault_secret))

    @guarded
    def backup_choose(self, kind: Any) -> dict[str, Any]:
        return ok(**self._recovery.choose(_text(kind, "kind", 16)))

    @guarded
    def backup_verify(self, backup_password: Any, vault_password: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            backup_secret = owned.enter_context(_bridge._secret(backup_password, "password"))
            vault_secret = owned.enter_context(_bridge._secret(vault_password, "password"))
            return ok(**self._recovery.verify(backup_secret, vault_secret))

    @guarded
    def backup_restore(self, name: Any, backup_password: Any, vault_password: Any) -> dict[str, Any]:
        name_text = _text(name, t("bridge.profileName"), 128)
        with ExitStack() as owned:
            backup_secret = owned.enter_context(_bridge._secret(backup_password, "password"))
            vault_secret = owned.enter_context(_bridge._secret(vault_password, "password"))
            return ok(**self._recovery.restore(name_text, backup_secret, vault_secret))

    @guarded
    def backup_restore_phrase(self, name: Any, backup_password: Any, phrase: Any, new_password: Any,
                              confirm: Any) -> dict[str, Any]:
        name_text = _text(name, t("bridge.profileName"), 128)
        phrase_text = _text(phrase, t("bridge.recoveryPhrase"), 1024)
        with ExitStack() as owned:
            backup_secret = owned.enter_context(_bridge._secret(backup_password, "password"))
            new_secret = owned.enter_context(_bridge._secret(new_password, "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm, "password"))
            return ok(**self._recovery.restore_with_phrase(name_text, backup_secret, phrase_text, new_secret,
                                                           confirmation))

    @guarded
    def backup_factors(self) -> dict[str, Any]:
        return ok(**self._recovery.factors())

    @guarded
    def backup_factor_keyfile(self) -> dict[str, Any]:
        return ok(**self._recovery.choose_keyfile())

    @guarded
    def backup_factors_clear(self) -> dict[str, Any]:
        return ok(**self._recovery.clear_factors())

    @guarded
    def backup_test(self, backup_password: Any, vault_password: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            backup_secret = owned.enter_context(_bridge._secret(backup_password, "password"))
            vault_secret = owned.enter_context(_bridge._secret(vault_password, "password"))
            return ok(**self._recovery.test_restore(backup_secret, vault_secret))

    @guarded
    def backup_verify_trial(self, vault_password: Any) -> dict[str, Any]:
        with _bridge._secret(vault_password, "password") as vault_secret:
            return ok(**self._recovery.verify_trial(vault_secret))

    @guarded
    def backup_kit(self) -> dict[str, Any]:
        return ok(**self._recovery.write_kit())

    @guarded
    def backup_cancel_trial(self) -> dict[str, Any]:
        return ok(**self._recovery.cancel_trial())

    # The main window's banner when scheduled backups are paused, failed or need the user (audit H5).
    @guarded
    def backup_attention(self) -> dict[str, Any]:
        return ok(attention=self._schedule.attention())

    # Scheduled-backup key (docs/design/backup-public-key-2026-10-31.md): set once, then only with proof.
    @guarded
    def backup_password_set(self, first: Any, second: Any) -> dict[str, Any]:
        with ExitStack() as owned:  # both wiped when the call returns
            secret = owned.enter_context(_bridge._secret(first, "password", _BACKUP_PASSWORD_LIMIT))
            confirmation = owned.enter_context(_bridge._secret(second, "password", _BACKUP_PASSWORD_LIMIT))
            return ok(**self._settings.backup_password(secret, confirmation))

    @guarded
    def backup_password_change(self, old: Any, first: Any, second: Any, relock: Any = True) -> dict[str, Any]:
        if not isinstance(relock, bool):
            raise ApiError("invalid", t("bridge.invalid", name="relock"))
        with ExitStack() as owned:
            old_secret = owned.enter_context(_bridge._secret(old, "password", _BACKUP_PASSWORD_LIMIT))
            secret = owned.enter_context(_bridge._secret(first, "password", _BACKUP_PASSWORD_LIMIT))
            confirmation = owned.enter_context(_bridge._secret(second, "password", _BACKUP_PASSWORD_LIMIT))
            return ok(**self._settings.change_backup_password(old_secret, secret, confirmation, relock))

    @guarded
    def backup_password_reset(self, phrase: Any, first: Any, second: Any) -> dict[str, Any]:
        words = _text(phrase, t("bridge.recoveryPhrase"), 1024)
        with ExitStack() as owned:
            secret = owned.enter_context(_bridge._secret(first, "password", _BACKUP_PASSWORD_LIMIT))
            confirmation = owned.enter_context(_bridge._secret(second, "password", _BACKUP_PASSWORD_LIMIT))
            return ok(**self._settings.reset_backup_password(words, secret, confirmation))

    @guarded
    def backup_key_rebind(self, password: Any) -> dict[str, Any]:
        with _bridge._secret(password, "password", _BACKUP_PASSWORD_LIMIT) as secret:
            return ok(**self._settings.rebind_backup_key(secret))

    @guarded
    def backup_key_confirm(self, password: Any) -> dict[str, Any]:
        with _bridge._secret(password, "password", _BACKUP_PASSWORD_LIMIT) as secret:
            return ok(**self._settings.confirm_backup_key(secret))

    @guarded
    def backup_key_remove(self, password: Any = None, phrase: Any = None) -> dict[str, Any]:
        words = _optional_text(phrase, t("bridge.recoveryPhrase"), 1024)
        if password is None or password == "":
            return ok(**self._settings.remove_backup_key(None, words))
        with _bridge._secret(password, "password", _BACKUP_PASSWORD_LIMIT) as secret:
            return ok(**self._settings.remove_backup_key(secret, None))

    @guarded
    def backup_notice_dismiss(self) -> dict[str, Any]:
        return ok(**self._settings.dismiss_backup_notice())


    # ---------------------------------------------------------------- import
    @guarded
    def import_open(self) -> dict[str, Any]:
        return ok(**self._imports.open())

    @guarded
    def import_plan(self, handle: Any, password: Any = None, mapping: Any = None) -> dict[str, Any]:
        if mapping is not None and (not isinstance(mapping, dict) or len(mapping) > 16
                                    or not all(isinstance(k, str) and isinstance(v, str) and len(v) <= 256
                                               for k, v in mapping.items())):
            raise ApiError("invalid", t("bridge.invalidColumnChoice"))
        return ok(**self._imports.plan(_text(handle, "import", 64),
                                       _optional_text(password, "password", MAX_PASSWORD_LENGTH), mapping))

    @guarded
    def import_review(self, handle: Any) -> dict[str, Any]:
        return ok(**self._imports.review(_text(handle, "import", 64)))

    @guarded
    def import_decide(self, handle: Any, rows: Any, mode: Any) -> dict[str, Any]:
        if not isinstance(rows, list) or len(rows) > 100000 or not all(
                isinstance(r, int) and not isinstance(r, bool) for r in rows):
            raise ApiError("invalid", t("bridge.invalidSelection"))
        return ok(**self._imports.decide(_text(handle, "import", 64), rows, _text(mode, "decision", 16)))

    @guarded
    def import_decide_all(self, handle: Any, action: Any) -> dict[str, Any]:
        return ok(**self._imports.decide_all(_text(handle, "import", 64), _text(action, "decision", 32)))

    @guarded
    def import_conflicts(self, handle: Any) -> dict[str, Any]:
        return ok(**self._imports.conflicts(_text(handle, "import", 64)))

    @guarded
    def import_decide_group(self, handle: Any, group: Any, decision: Any, option: Any = None) -> dict[str, Any]:
        if option is not None and (not isinstance(option, int) or isinstance(option, bool) or not 0 <= option < 100000):
            raise ApiError("invalid", t("bridge.invalidSelection"))
        return ok(**self._imports.decide_group(_text(handle, "import", 64), _text(group, "group", 16),
                                               _text(decision, "decision", 16), option))

    @guarded
    def import_use_newest(self, handle: Any) -> dict[str, Any]:
        return ok(**self._imports.use_newest(_text(handle, "import", 64)))

    @guarded
    def import_conflict_reveal(self, handle: Any, group: Any, option: Any) -> dict[str, Any]:
        if not isinstance(option, int) or isinstance(option, bool) or not 0 <= option < 100000:
            raise ApiError("invalid", t("bridge.invalidSelection"))
        return ok(**self._imports.reveal(_text(handle, "import", 64), _text(group, "group", 16), option))

    @guarded
    def import_apply(self, handle: Any) -> dict[str, Any]:
        return ok(**self._imports.apply(_text(handle, "import", 64)))

    @guarded
    def import_cancel(self, handle: Any) -> dict[str, Any]:
        return ok(**self._imports.cancel(_text(handle, "import", 64)))

    @guarded
    def import_undo(self, token: Any) -> dict[str, Any]:
        result = self._imports.undo(_text(token, "import", 64))
        self._changed()
        return ok(**result)

    @guarded
    def import_close(self, handle: Any) -> dict[str, Any]:
        return ok(**self._imports.close(_text(handle, "import", 64)))

    # ---------------------------------------------------------------- export
    @guarded
    def export_formats(self, fmt: Any = "kdbx", include_totp: Any = False) -> dict[str, Any]:
        return ok(**self._exports.formats(_text(fmt, "format", 32), include_totp is True))

    @guarded
    def export_coverage(self) -> dict[str, Any]:
        return ok(**self._exports.coverage())

    @guarded
    def export_items(self) -> dict[str, Any]:
        return ok(**self._exports.items())

    @guarded
    def export_run(self, fmt: Any, include_totp: Any, password: Any = "", confirm: Any = "",
                   ids: Any = None) -> dict[str, Any]:
        selection = {} if ids is None else {"ids": _ids(ids)}  # a CXF export names the selected items
        with ExitStack() as owned:  # both wiped when the call returns
            secret = owned.enter_context(_bridge._secret(password or "", "password"))
            confirmation = owned.enter_context(_bridge._secret(confirm or "", "password"))
            return ok(**self._exports.export(_text(fmt, "format", 32), include_totp is True, secret, confirmation,
                                             **selection))

    # -------------------------------------------------------------- transfer
    @guarded
    def transfer_info(self) -> dict[str, Any]:
        return ok(**self._transfer.info())

    @guarded
    def transfer_choose(self, mode: Any) -> dict[str, Any]:
        return ok(**self._transfer.choose(_text(mode, "mode", 16)))

    @guarded
    def transfer_inspect(self, handle: Any) -> dict[str, Any]:
        return ok(**self._transfer.inspect(_text(handle, "package", 64)))

    @guarded
    def transfer_preview(self, mode: Any, handle: Any, password: Any, scope: Any = None, policy: Any = "skip",
                         allow_replace: Any = False) -> dict[str, Any]:
        return ok(**self._transfer.preview(_text(mode, "mode", 16), _text(handle, "package", 64),
                                           _text(password, "password", MAX_PASSWORD_LENGTH),
                                           _dict(scope or {}, "scope"), _text(policy, "policy", 16),
                                           allow_replace is True))

    @guarded
    def transfer_commit(self, token: Any, mode: Any, handle: Any, password: Any, confirm: Any = "", scope: Any = None,
                        policy: Any = "skip", allow_replace: Any = False) -> dict[str, Any]:
        result = self._transfer.commit(_text(token, "preview", 64), _text(mode, "mode", 16),
                                       _text(handle, "package", 64), _text(password, "password", MAX_PASSWORD_LENGTH),
                                       _text(confirm or "", "password", MAX_PASSWORD_LENGTH),
                                       _dict(scope or {}, "scope"), _text(policy, "policy", 16), allow_replace is True)
        if result.get("changed"):
            self._changed()
        return ok(**result)

    @guarded
    def transfer_cancel(self) -> dict[str, Any]:
        return ok(**self._transfer.cancel())

    # ------------------------------------------------- power-user pack (sub-plan 12)
    @guarded
    def restore_test_status(self) -> dict[str, Any]:
        return ok(**self._power.restore_status())

    @guarded
    def restore_test_pick(self) -> dict[str, Any]:
        picked = self._power.restore_pick()
        # Bound to this unlocked session: a lock or a profile switch ends the session, and with it the pick.
        self._restore_test_pick = (str(picked["path"]), self._controller.session)
        return ok(**picked)

    @guarded
    def restore_test_run(self, path: Any, backup_password: Any, vault_password: Any = None) -> dict[str, Any]:
        with ExitStack() as owned:
            backup_secret = owned.enter_context(_bridge._secret(backup_password, "password"))
            vault_secret = None if vault_password in (None, "") else owned.enter_context(
                _bridge._secret(vault_password, "password"))
            # Only the file the user picked in the dialog: a path from the page alone (for example a UNC
            # path that makes Windows sign in to another computer) is never opened.  Checked after the
            # passwords are taken, so a refused call still wipes them.
            picked_path, picked_session = getattr(self, "_restore_test_pick", (None, None))
            session = self._controller.session
            if session is None or session is not picked_session or _text(path, "path", 4096) != picked_path:
                raise ApiError("invalid", t("restoreTest.reason.unreadable"))
            return ok(**self._power.restore_run(_text(path, "path", 4096), backup_secret, vault_secret))

    # ---------------------------------------------------------- phone backup
    @guarded
    def phone_backup_choose(self) -> dict[str, Any]:
        return ok(**self._phone_backup.choose())

    @guarded
    def phone_backup_preview(self, handle: Any, password: Any) -> dict[str, Any]:
        return ok(**self._phone_backup.preview(_text(handle, "package", 64),
                                               _text(password, "password", MAX_PASSWORD_LENGTH)))

    @guarded
    def phone_backup_commit(self, token: Any, handle: Any) -> dict[str, Any]:
        result = self._phone_backup.commit(_text(token, "preview", 64), _text(handle, "package", 64))
        if result.get("changed"):
            self._changed()
        return ok(**result)

    @guarded
    def phone_backup_cancel(self) -> dict[str, Any]:
        return ok(**self._phone_backup.cancel())
