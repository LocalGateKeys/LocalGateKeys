"""Vault errors, unlock factor inputs and small shared rules (re-exported by localvault.vault)."""
from __future__ import annotations

import functools
import hmac
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import composite_key
from .i18n import t
from .totp import normalize_secret

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


class VaultError(Exception):
    pass


class VaultLockedError(VaultError):
    pass


class InvalidMasterPassword(VaultError):
    pass


class RecoveryPhraseError(VaultError):
    """The recovery phrase is malformed, has a bad checksum, or does not fit this vault."""


class UnlockThrottled(VaultError):
    """Too many wrong master passwords; ``retry_after`` seconds must pass first."""

    def __init__(self, retry_after: float):
        self.retry_after = max(0.0, float(retry_after))
        super().__init__(t("vault.tooManyIncorrectAttempts", seconds=int(self.retry_after + 0.999)))


class VaultTooNew(VaultError):
    """The vault's format version is above the newest this build knows (``VERSION_V4``)."""

    def __init__(self, version: int):
        self.version = int(version)
        super().__init__(t("vault.err.tooNew"))


_FACTOR_REQUIRED_MESSAGES = {
    (composite_key.KEYFILE,): "vault.err.factorRequiredKeyFile",
    (composite_key.YUBIKEY_HMAC,): "vault.err.factorRequiredYubiKey",
    composite_key.KINDS: "vault.err.factorRequiredBoth",
}


class FactorRequired(VaultError):
    """The vault lists key-file / YubiKey factors that were not supplied (``kinds``, in list order).

    Raised before any key derivation; it is not a password failure.  The recovery phrase opens the
    vault without the factors.
    """

    def __init__(self, kinds: Iterable[str]):
        kinds = list(kinds)
        self.kinds = [kind for kind in composite_key.KINDS if kind in kinds]
        super().__init__(t(_FACTOR_REQUIRED_MESSAGES.get(tuple(self.kinds), "vault.err.factorRequiredBoth")))


class FactorMismatch(VaultError, composite_key.FactorMismatch):
    """``composite_key.FactorMismatch`` as a user error: the key file or YubiKey is not this vault's.

    Raised from the factor's ``check`` before Argon2 runs, and never counted by ``UnlockThrottle``.
    """

    def __init__(self, kind: str):
        Exception.__init__(self, t("vault.err.keyFileMismatch" if kind == composite_key.KEYFILE
                                   else "vault.err.yubiKeyMismatch"))
        self.kind = kind


@dataclass(frozen=True)
class FactorSecrets:
    """What the user supplies for a vault's factors at unlock.

    ``keyfile`` is the key file's bytes (``keyfile.key_from_bytes`` turns them into the secret);
    ``yubikey_response`` receives the 64-byte padded challenge and returns the YubiKey's 20-byte
    HMAC-SHA1 response, so the vault code never touches hardware.
    """

    keyfile: bytes | None = None
    yubikey_response: Callable[[bytes], bytes] | None = None


@dataclass(frozen=True)
class FactorInput:
    """A factor to add: ``kind`` "keyfile" (``keyfile_bytes``) or "yubikey-hmac" (``responder``, ``slot`` 1/2)."""

    kind: str
    keyfile_bytes: bytes | None = None
    slot: int | None = None
    responder: Callable[[bytes], bytes] | None = None


class RollbackRequiresConfirmation(VaultError):
    """Restoring this copy would move the vault to an older generation."""

    def __init__(self, *, current_generation: int, restored_generation: int):
        self.current_generation = int(current_generation)
        self.restored_generation = int(restored_generation)
        super().__init__(t("vault.backupOlderThanVault", restored=self.restored_generation,
                           current=self.current_generation))


class LoginChangedError(VaultError):
    """The login was changed (or removed) since its edit token was issued."""

    def __init__(self, message: str | None = None):
        super().__init__(message or t("vault.loginChangedElsewhere"))


class DuplicateLoginError(VaultError):
    """A website login for the same canonical origin and username already exists."""

    def __init__(self, existing_id: str, message: str | None = None):
        super().__init__(message or t("vault.loginAlreadyExists"))
        self.existing_id = str(existing_id)


class ItemLimitReached(VaultError):
    """Creating a new live item would exceed the free plan's item limit."""

    def __init__(self, limit: int, count: int):
        super().__init__(t("vault.freePlanHoldsItems", limit=limit))
        self.limit = int(limit)
        self.count = int(count)


class ItemLocked(VaultError):
    """The item waits for Pro (``waiting_items``): its secrets are not shown, copied, filled or edited.

    Raised by the secret-reading primitives unless the caller passes ``allow_locked=True`` (export, backups,
    transfer source, sync view, delete). Only items that arrived through an import or a phone-backup restore
    beyond the free places can wait; an item the user already had never does.
    """

    def __init__(self, item_id: str = ""):
        super().__init__(t("locked.itemWaits"))
        self.item_id = str(item_id)


class ProFeatureRequired(VaultError):
    """Adding or changing data of a Pro-only feature on the free plan.

    Existing data is never locked: only the write that would add or change
    it is refused, the same way ``ItemLimitReached`` only refuses new items.
    """

    MESSAGES = {
        "totp": "vault.proNeededTotp",
        "attachments": "vault.proNeededAttachments",
        "sync": "vault.proNeededSync",
        "sharing": "vault.proNeededSharing",
        "travel": "travel.needsPro",
        "hygiene_bulk": "hygiene.bulkNeedsPro",
        "access_policies": "access.needsPro",
    }

    def __init__(self, feature: str):
        super().__init__(t(self.MESSAGES.get(feature, "vault.proNeededDefault")))
        self.feature = str(feature)


def require_pro_feature(session: Any, feature: str) -> None:
    """Raise ``ProFeatureRequired`` unless ``session`` allows ``feature``.

    ``session.pro_features`` is ``None`` (no restriction) unless the app set
    it from licensing after unlock, like ``item_limit``.
    """
    allowed = getattr(session, "pro_features", None)
    if allowed is not None and feature not in allowed:
        raise ProFeatureRequired(feature)


def _same_totp(new: dict[str, Any], old: Any) -> bool:
    """Whether normalised ``new`` is the code already saved as ``old``."""
    if not isinstance(old, dict):
        return False
    try:
        saved = {"secret": normalize_secret(str(old.get("secret", ""))),
                 "algorithm": str(old.get("algorithm", "SHA1")).upper(),
                 "digits": int(old.get("digits", 6)), "period": int(old.get("period", 30))}
    except (TypeError, ValueError):
        return False
    return saved == new


# Upper bound for the licence copy stored in the vault catalog.
MAX_STORED_LICENSE_BYTES = 16 * 1024


def free_item_slots(session: Any) -> int | None:
    """New live items the session may still create; ``None`` means unlimited.

    Works on any session-like object: without ``item_limit`` (or a way to count
    live items) there is no limit to apply.  Over the limit reports 0.  Counts the
    items that use free places: live items that do not wait for Pro, plus the
    user's other vaults (``item_limit_offset``), the same count ``_check_can_create`` uses.
    """
    limit = getattr(session, "item_limit", None)
    counter = getattr(session, "usable_item_count", None)
    if not callable(counter):
        counter = getattr(session, "live_item_count", None)
        if limit is None or not callable(counter):
            return None
        count = int(counter()) + max(0, int(getattr(session, "item_limit_offset", 0) or 0))
        return max(0, int(limit) - count)
    if limit is None:
        return None
    return max(0, int(limit) - int(counter()))


# Entry keys that never invalidate a login edit token.  ``site_icon`` is the
# only entry field written in the background (browser capture and the icon
# fetcher via ``set_entry_icon``); it is display metadata, not login data.
# URL rows live in ``scope.urls`` and therefore stay covered by the token.
# collection_ids: a login's collections are device-local metadata, so a move never invalidates an open editor.
_EDIT_TOKEN_IGNORED_KEYS = frozenset({"site_icon", "collection_ids"})


def _same_revision(expected: Any, current: int) -> bool:
    """Equality for credential revisions in constant time; non-int (or bool) expectations never match."""
    return type(expected) is int and hmac.compare_digest(str(expected).encode("ascii"), str(current).encode("ascii"))


def _under_session_lock(method: Any) -> Any:
    """Run a VaultSession method that writes with the data key under the session lock.

    lock() takes the same lock, so it waits for the write instead of zeroing
    the key half way through it (a vault encrypted under a zeroed key).
    """
    @functools.wraps(method)
    def wrapper(self: _vault.VaultSession, *args: Any, **kwargs: Any) -> Any:
        with self._state_lock:
            return method(self, *args, **kwargs)
    return wrapper
