"""Unlock factor and recovery phrase mixin of VaultSession."""
from __future__ import annotations

import copy
import hmac
import json
import os
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag

from . import composite_key
from .composite_key import FactorSpec
from .i18n import t
from .secret_text import SecretText
from .vault_constants import MAX_MASTER_PASSWORD_LENGTH, RECOVERY_WRAPPER_KIND
from .vault_crypto import (
    _b64e,
    _enrol_factor,
    _enrol_yubikey,
    _factor_secret,
    _has_wrapped_key,
    _header_factor_specs,
    _HeldFactors,
    _master_secret,
    _password_kek,
    _password_metadata,
    _resolve_factor_secrets,
    _set_factor_format,
    _validated_wrapper_field,
    _wrap_key,
    _wrapper_aad,
    _zero,
    _zero_all,
)
from .vault_errors import (
    FactorInput,
    FactorMismatch,
    FactorRequired,
    FactorSecrets,
    InvalidMasterPassword,
    RecoveryPhraseError,
    VaultError,
    VaultLockedError,
    _under_session_lock,
)
from .vault_recovery import _recovery_key, bip39_words, entropy_from_phrase, phrase_from_entropy
from .vault_session_typing import SessionMembers
from .vault_throttle import UnlockThrottle

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()



class _FactorsMixin(SessionMembers):
    """Master password, unlock factors and recovery phrase of an unlocked VaultSession."""

    def _matches_key(self, candidate: bytes | bytearray) -> bool:
        """Constant-time compare with the data key; a lock during the KDF reports locked."""
        with self._state_lock:
            if self._key is None:
                raise VaultLockedError(t("vault.err.locked"))
            return hmac.compare_digest(candidate, self._key)

    def _password_wrapper_matches(self, password: SecretText, header: dict[str, Any] | None = None,
                                  factor_secrets: list[bytearray] | None = None) -> bool:
        """Derive the KEK and compare the unwrapped data key; no file is written.

        ``header`` checks a prepared (not yet published) header instead of the current one;
        ``factor_secrets`` are that header's factor secrets in list order (v4).
        """
        if self._key is None:
            raise VaultLockedError(t("vault.err.locked"))
        header = self._header if header is None else header
        specs = _header_factor_specs(header)
        kek = _password_kek(password, header["kdf"], specs, factor_secrets or [])
        try:
            if not _has_wrapped_key(header):
                return self._matches_key(kek)
            wrapper = header["wrappers"]["password"]
            try:
                unwrapped = _vault._unwrap_key(kek, _validated_wrapper_field(wrapper, "nonce", 12),
                                        _validated_wrapper_field(wrapper, "ciphertext", 48),
                                        _wrapper_aad(header, "password", _password_metadata(header, specs)))
            except InvalidTag:
                return False
            try:
                return self._matches_key(unwrapped)
            finally:
                _zero(unwrapped)
        finally:
            _zero(kek)

    def verify_master_password(self, password: str | SecretText, *, factors: FactorSecrets | None = None) -> bool:
        """Throttled, in-memory check of the master password for sensitive actions.

        For a v4 vault the factors are part of the check: ``factors`` if given (they are then held
        for later checks), else the ones this session holds.  A missing or wrong factor raises
        ``FactorRequired`` / ``FactorMismatch`` and is not counted as a failed password.
        """
        _zero_all(self._verify_password(password, factors))
        return True

    def _verify_password(self, password: str | SecretText, factors: FactorSecrets | None) -> list[bytearray]:
        """``verify_master_password`` returning the verified factor secrets (the caller zeroes them)."""
        self._require_payload()
        throttle = UnlockThrottle(self.path)
        throttle.check()
        secret, owned = _master_secret(password, t("vault.err.wrongPassword"))
        try:
            specs = _header_factor_specs(self._header)
            factor_secrets = _resolve_factor_secrets(specs, factors, self._held_factors)
            try:
                if not self._password_wrapper_matches(secret, factor_secrets=factor_secrets):
                    throttle.record_failure()
                    raise InvalidMasterPassword(t("vault.err.wrongPassword"))
            except (InvalidMasterPassword, FactorRequired, FactorMismatch):
                _zero_all(factor_secrets)
                raise
            except VaultError as exc:
                _zero_all(factor_secrets)
                # Malformed wrappers must not count as a password failure nor pass.
                raise VaultError(t("vault.err.passwordNotVerified", detail=exc)) from exc
            except BaseException:
                _zero_all(factor_secrets)
                raise
        finally:
            if owned:
                secret.wipe()
        throttle.reset()
        self._hold_factors(specs, factor_secrets, factors)
        return factor_secrets

    def held_factor_secrets(self) -> FactorSecrets | None:
        """The key file / YubiKey this session holds since its unlock, as ``FactorSecrets`` (``None``: none).

        The key file comes back as its 32-byte KeePass key (a valid raw key file of its own); the
        YubiKey as its responder, asked again on each use.  Sessions opened by Windows Hello, a
        security key or the camera hold none, and ``lock()`` wipes them.
        """
        held = self._held_factors
        if held is None or (held.keyfile_secret is None and held.responder is None):
            return None
        keyfile_secret = None if held.keyfile_secret is None else bytes(held.keyfile_secret)
        return FactorSecrets(keyfile=keyfile_secret, yubikey_response=held.responder)

    def _hold_factors(self, specs: list[FactorSpec], factor_secrets: list[bytearray],
                      factors: FactorSecrets | None) -> None:
        """Keep the verified factors supplied in ``factors`` for later password checks (see ``_HeldFactors``)."""
        if factors is None or not specs:
            return
        held = self._held_factors or _HeldFactors()
        for spec, secret in zip(specs, factor_secrets, strict=True):
            if spec.kind == composite_key.KEYFILE and factors.keyfile is not None:
                _zero(held.keyfile_secret)
                held.keyfile_secret = bytearray(secret)
            elif spec.kind == composite_key.YUBIKEY_HMAC and factors.yubikey_response is not None:
                held.responder = factors.yubikey_response
        self._held_factors = held

    def _password_wrapper(self, header: dict[str, Any], password: SecretText, kdf: dict[str, Any],
                          specs: list[FactorSpec] | None = None,
                          factor_secrets: list[bytearray] | None = None) -> dict[str, Any]:
        """Wrap the data key under ``password`` (+ the factor ``specs`` and their secrets).

        Also sets ``header``'s KDF and its version: v4 with factors, v3 without, so a vault
        without factors is written exactly as before.
        """
        if not isinstance(password, SecretText) or not 12 <= password.char_count <= MAX_MASTER_PASSWORD_LENGTH:
            raise VaultError(t("vault.err.passwordLength"))
        specs = list(specs or [])
        kek = _password_kek(password, kdf, specs, list(factor_secrets or []))
        try:
            header["kdf"] = kdf
            _set_factor_format(header, specs)
            nonce, ciphertext = _wrap_key(kek, self._key or b"",
                                          _wrapper_aad(header, "password", _password_metadata(header, specs)))
        finally:
            _zero(kek)
        # No created_at: it sat outside the wrapper AAD and nothing read it (old vaults may still carry it).
        wrapper: dict[str, Any] = {"nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}
        if specs:
            wrapper["factors"] = [spec.to_json() for spec in specs]
        return wrapper

    def _require_new_wrapper_opens(self, password: SecretText, header: dict[str, Any],
                                   factor_secrets: list[bytearray]) -> None:
        """Before a new password wrapper is committed: it must open with what is in memory.

        The wrapping key is derived again (Argon2id + the factor secrets already held, no YubiKey
        touch) and must unwrap the session's data key, as the KDF upgrade checks.
        """
        if not self._password_wrapper_matches(password, header, factor_secrets):
            raise VaultError("The re-wrapped password key did not verify")

    def _renewed_factors(self, factor_secrets: list[bytearray],
                         factors: FactorSecrets | None) -> tuple[list[FactorSpec], list[bytearray]]:
        """The current factors for a rotated data key: same key file, a new YubiKey challenge.

        The YubiKey (``factors`` or the held responder) must answer the new challenge now; the
        caller zeroes the returned secrets.
        """
        specs = _header_factor_specs(self._header)
        renewed: list[FactorSpec] = []
        renewed_secrets: list[bytearray] = []
        try:
            for spec, secret in zip(specs, factor_secrets, strict=True):
                if spec.kind == composite_key.KEYFILE:
                    renewed.append(spec)
                    renewed_secrets.append(bytearray(secret))
                    continue
                responder = factors.yubikey_response if factors is not None and factors.yubikey_response \
                    else (self._held_factors.responder if self._held_factors is not None else None)
                if responder is None:
                    raise FactorRequired([spec.kind])
                # The key answering the new challenge must be the one that matches the current
                # factor: re-ask the old challenge first (FactorMismatch from its check otherwise),
                # so a swapped YubiKey can never become the vault's factor.
                _zero(_factor_secret(spec, FactorSecrets(yubikey_response=responder), None))
                new_spec, new_secret = _enrol_yubikey(responder, spec.slot or 2)
                renewed.append(new_spec)
                renewed_secrets.append(new_secret)
        except BaseException:
            _zero_all(renewed_secrets)
            raise
        return renewed, renewed_secrets

    @_under_session_lock
    def add_factor(self, password: str | SecretText, new: FactorInput, *,
                   factors: FactorSecrets | None = None) -> list[FactorSpec]:
        """Add a key file or YubiKey to the password wrapper (writes format v4); returns the factor list.

        Needs the master password and the factors already set (``factors`` or the held ones).
        Only the password wrapper is rewritten, with the same KDF and salt: the data key, the
        recovery wrapper and the Hello / security-key / camera sidecars stay valid.  The data key
        is not rotated, so copies of the vault made before still open with the password alone
        (COMPOSITE_KEY_V1.md §5); changing the master password rotates it.
        """
        secret, owned = _master_secret(password, t("vault.err.wrongPassword"))
        try:
            current = self._verify_password(secret, factors)
            added: bytearray | None = None
            try:
                if not _has_wrapped_key(self._header):
                    raise VaultError("Save the vault once before adding a key file or YubiKey")
                specs = _header_factor_specs(self._header)
                if any(spec.kind == new.kind for spec in specs):
                    raise VaultError(t("vault.err.factorAlreadySet"))
                new_spec, added = _enrol_factor(new)
                pairs = sorted([*zip(specs, current, strict=True), (new_spec, added)],
                               key=lambda pair: composite_key.KINDS.index(pair[0].kind))
                merged = [spec for spec, _secret in pairs]
                header = copy.deepcopy(self._header)
                merged_secrets = [value for _spec, value in pairs]
                header["wrappers"]["password"] = self._password_wrapper(
                    header, secret, copy.deepcopy(self._header["kdf"]), merged, merged_secrets)
                self._require_new_wrapper_opens(secret, header, merged_secrets)
                self._commit_header_change(header)
                held_input = FactorSecrets(keyfile=new.keyfile_bytes, yubikey_response=new.responder)
                self._hold_factors([new_spec], [added], held_input)
                return merged
            finally:
                _zero_all(current)
                _zero(added)
        finally:
            if owned:
                secret.wipe()

    @_under_session_lock
    def remove_factor(self, password: str | SecretText, kind: str, *,
                      factors: FactorSecrets | None = None) -> list[FactorSpec]:
        """Remove the factor of ``kind``; returns the remaining list (none left: format v3 again)."""
        secret, owned = _master_secret(password, t("vault.err.wrongPassword"))
        try:
            current = self._verify_password(secret, factors)
            try:
                specs = _header_factor_specs(self._header)
                if not any(spec.kind == kind for spec in specs):
                    raise VaultError(t("vault.err.factorNotSet"))
                kept = [(spec, value) for spec, value in zip(specs, current, strict=True) if spec.kind != kind]
                remaining = [spec for spec, _value in kept]
                header = copy.deepcopy(self._header)
                kept_secrets = [value for _spec, value in kept]
                header["wrappers"]["password"] = self._password_wrapper(
                    header, secret, copy.deepcopy(self._header["kdf"]), remaining, kept_secrets)
                self._require_new_wrapper_opens(secret, header, kept_secrets)
                self._commit_header_change(header)
                if self._held_factors is not None:
                    if kind == composite_key.KEYFILE:
                        _zero(self._held_factors.keyfile_secret)
                        self._held_factors.keyfile_secret = None
                    else:
                        self._held_factors.responder = None
                return remaining
            finally:
                _zero_all(current)
        finally:
            if owned:
                secret.wipe()

    def _commit_header_change(self, header: dict[str, Any], *, before_save: Any = None) -> None:
        """Save with a replacement header; restore the previous header on failure."""
        old_header, old_catalog = self._header, self._catalog_version
        self._header = header
        try:
            if before_save is not None:
                before_save()
            self.save()
        except BaseException:
            self._header, self._catalog_version = old_header, old_catalog
            raise

    def change_master_password(self, current_password: str | SecretText, new_password: str | SecretText, *,
                               recovery_phrase: str | None = None,
                               factors: FactorSecrets | None = None) -> dict[str, Any]:
        """Set a new master password and rotate the data key with it.

        Re-wrapping the old data key would let a leaked old password plus any
        older copy of the vault (rolling backups, exports, synced copies) open
        the current vault.  The catalog is therefore re-encrypted under a fresh
        data key, rolling backups from the previous key are purged, and the
        rollback anchor is re-minted (see ``rotate_data_key`` for the wrapper
        consequences).  The recovery phrase keeps working only when it is
        supplied; otherwise it is invalidated and reported.  Windows Hello and
        camera verification always need to be set up again; the caller removes
        their sidecars and OS keys with ``cleanup_after_password_change``.

        A v4 vault keeps its factors: ``factors`` (or the held ones) must include the YubiKey,
        which answers a new challenge for the new wrapper.
        """
        new_secret, new_owned = _master_secret(new_password, t("vault.err.passwordLength"))
        current_secret = None
        current_owned = False
        try:
            if not 12 <= new_secret.char_count <= 4096:
                raise VaultError(t("vault.err.passwordLength"))
            current_secret, current_owned = _master_secret(current_password, t("vault.err.wrongPassword"))
            factor_secrets = self._verify_password(current_secret, factors)
            try:
                rotated: dict[str, Any] = self._rotate_data_key(
                    current_secret, new_secret, recovery_phrase=recovery_phrase,
                    remove_unlock_envelopes=False, factor_secrets=factor_secrets, factors=factors)
                return rotated
            finally:
                _zero_all(factor_secrets)
        finally:
            if new_owned:
                new_secret.wipe()
            if current_owned and current_secret is not None:
                current_secret.wipe()

    @_under_session_lock
    def set_master_password_after_recovery(self, new_password: str | SecretText) -> dict[str, Any]:
        """Set a new master password for a session opened with the recovery phrase.

        This is a password change, so it rotates the data key exactly like
        ``change_master_password``: the catalog is re-encrypted under a fresh
        key, rolling backups under the old key are purged and the rollback
        anchor is switched crash-safely.  The recovery phrase that opened the
        session is re-wrapped under the new key and keeps working.  Windows
        Hello and camera bindings are revoked; the caller removes their
        sidecars and OS keys with ``cleanup_after_password_change`` (they only
        wrap the retired data key).  Returns the ``_rotate_data_key`` result.

        A key file / YubiKey set on the vault is dropped, since the phrase is
        what opens a vault whose factor was lost: the new password alone opens
        it (format 3 again) and ``factors_removed`` lists the kinds.
        """
        if not self.recovery_unlocked:
            raise VaultError(t("vault.err.newPasswordNeedsRecovery"))
        new_secret, new_owned = _master_secret(new_password, t("vault.err.passwordLength"))
        try:
            if not 12 <= new_secret.char_count <= 4096:
                raise VaultError(t("vault.err.passwordLength"))
            if not _has_wrapped_key(self._header):
                raise VaultError(t("vault.err.recoveryNeedsFormat3"))
            entropy = self._recovery_entropy
            result: dict[str, Any] = self._rotate_data_key(
                None, new_secret, recovery_phrase=None, recovery_entropy=entropy,
                remove_unlock_envelopes=False, drop_factors=True)
        finally:
            if new_owned:
                new_secret.wipe()
        self.recovery_unlocked = False
        _zero(self._recovery_entropy)
        self._recovery_entropy = None
        UnlockThrottle(self.path).reset()
        return result

    # -- recovery phrase ------------------------------------------------------
    def has_recovery_phrase(self) -> bool:
        self._require_payload()
        wrappers = self._header.get("wrappers") if _has_wrapped_key(self._header) else None
        return isinstance(wrappers, dict) and isinstance(wrappers.get("recovery"), dict)

    def recovery_entropy(self, phrase: str | None, *, reauthenticate: Callable[[], bool] | None) -> bytes:
        """The 32-byte entropy of this vault's current recovery phrase, for emergency-access shards (sub-plan 08).

        The vault never stores the phrase or its entropy, so the owner types the phrase (a session opened with
        the phrase may pass ``None``).  ``reauthenticate`` is called first and must return exactly ``True``
        (the app asks for the master password or Windows Hello); anything else raises ``PermissionError``
        before the phrase is looked at.  The phrase must open this vault's current recovery wrapper and yield
        this session's data key, else ``RecoveryPhraseError``.  The caller owns the returned bytes.
        """
        self._require_payload()
        if reauthenticate is None or reauthenticate() is not True:
            raise PermissionError(t("error.cancelled"))
        if phrase is None:
            held = self._recovery_entropy if self.recovery_unlocked else None
            if held is None:
                raise RecoveryPhraseError(t("vault.err.recovery24Words"))
            entropy = bytes(held)
        else:
            entropy = entropy_from_phrase(phrase)
        data_key = self._unwrap_recovery(entropy)
        try:
            if not self._matches_key(data_key):
                raise RecoveryPhraseError(t("vault.err.recoveryWrongVault"))
        finally:
            _zero(data_key)
        return entropy

    _HEIR_PLAN = "heir_plan"

    def heir_plan_record(self) -> dict[str, Any] | None:
        """The stored emergency-access plan record (``heir.py`` validates it), or ``None``."""
        value = self._read_prefs().get(self._HEIR_PLAN)
        return copy.deepcopy(value) if value is not None else None

    @_under_session_lock
    def set_heir_plan_record(self, record: dict[str, Any] | None) -> None:
        """Store (or with ``None`` remove) the emergency-access plan record in one save."""
        if record is not None and not isinstance(record, dict):
            raise VaultError("The emergency access plan is malformed")
        self._commit_prefs({self._HEIR_PLAN: record})

    _HEIR_IDENTITY = "heir_identity"

    def heir_identity_record(self) -> dict[str, Any] | None:
        """This vault's emergency-access requester keys (``heir_flow.RequesterIdentity``), or ``None``."""
        value = self._read_prefs().get(self._HEIR_IDENTITY)
        return copy.deepcopy(value) if value is not None else None

    @_under_session_lock
    def set_heir_identity_record(self, record: dict[str, Any] | None) -> None:
        """Store (or with ``None`` remove) the requester keys in one save."""
        if record is not None and not isinstance(record, dict):
            raise VaultError("The emergency access keys are malformed")
        self._commit_prefs({self._HEIR_IDENTITY: record})

    _HEIR_RECEIVED = "heir_received"

    def heir_received_record(self) -> dict[str, Any] | None:
        """The emergency-access shards and shared folder this vault holds as a holder, or ``None``."""
        value = self._read_prefs().get(self._HEIR_RECEIVED)
        return copy.deepcopy(value) if isinstance(value, dict) else None

    @_under_session_lock
    def set_heir_received_record(self, record: dict[str, Any] | None) -> None:
        """Store (or with ``None`` remove) the holder's shards and folder in one save."""
        if record is not None and not isinstance(record, dict):
            raise VaultError("The emergency access shards are malformed")
        self._commit_prefs({self._HEIR_RECEIVED: record})

    def _recovery_wrapper_outlives_removal(self) -> bool:
        """Whether a local older copy still carries a recovery wrapper of the current data key.

        Releases before 2026-10-24 replaced or removed a phrase without
        rotating the data key, so such a copy (rolling backup, pre-restore
        copy) would still open the current vault with the old phrase.
        """
        directories = {directory for directory in (self.backup_dir, self.path.parent / "Backups") if directory}
        generation = self._header.get("key_generation")
        for directory in directories:
            try:
                candidates = [*directory.glob("vault-*.json"), *directory.glob("before-restore-*.json")]
            except OSError:
                continue
            for candidate in candidates:
                try:
                    if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > _vault.MAX_VAULT_BYTES:
                        continue
                    header = json.loads(candidate.read_bytes())
                except (OSError, ValueError, RecursionError):
                    continue
                if (isinstance(header, dict) and isinstance(header.get("wrappers"), dict)
                        and isinstance(header["wrappers"].get("recovery"), dict)
                        and header.get("vault_id") == self._header.get("vault_id")
                        and header.get("key_generation") == generation):
                    return True
        return False

    @_under_session_lock
    def create_recovery_phrase(self, current_password: str | SecretText) -> str:
        """Create (or replace) the 24-word recovery phrase; the old phrase stops working.

        The phrase is returned exactly once and is never written anywhere.

        Replacing an existing phrase rotates the data key (``_rotate_data_key``):
        re-wrapping the same key would leave every older copy of the vault
        (rolling backups, pre-restore copies, exports, synced or shadow
        copies) wrapping the *current* data key under the old phrase.  The
        rotation purges rolling backups, revokes Windows Hello / camera
        bindings (their sidecars wrap the retired key) and is reported in
        ``last_recovery_phrase_change``.  A first phrase, with no older
        wrapper anywhere, is only an added wrapper.
        """
        secret, owned = _master_secret(current_password, t("vault.err.wrongPassword"))
        factor_secrets: list[bytearray] = []
        try:
            factor_secrets = self._verify_password(secret, None)
            words = bip39_words()  # fail early if the word list is damaged
            if len(words) != 2048:
                raise VaultError("The recovery word list is damaged; recovery phrases are unavailable")
            entropy = os.urandom(32)
            salt = os.urandom(16)
            # Owner decision Q2 (backup-public-key design): a new phrase cannot reset the scheduled-backup
            # password until the record's reset authority is re-bound with the backup password.
            flagged = self._flag_backup_key_rebind()
            try:
                if self.has_recovery_phrase() or self._recovery_wrapper_outlives_removal():
                    result = self._rotate_data_key(secret, secret, recovery_phrase=None,
                                                   new_recovery_entropy=entropy, factor_secrets=factor_secrets)
                    self.last_recovery_phrase_change = {"operation": "replace", **result}
                    return phrase_from_entropy(entropy)
                header = self._promoted_header(catalog_version=self._catalog_version, password=secret)
            except BaseException:
                if flagged:
                    self._prefs().pop(self._BACKUP_KEY_REBIND, None)
                raise
        finally:
            _zero_all(factor_secrets)
            if owned:
                secret.wipe()
        metadata = {"kind": RECOVERY_WRAPPER_KIND, "salt": _b64e(salt)}
        recovery_key = _recovery_key(entropy, salt)
        try:
            nonce, ciphertext = _wrap_key(recovery_key, self._key or b"", _wrapper_aad(header, "recovery", metadata))
        finally:
            _zero(recovery_key)
        header["wrappers"]["recovery"] = {**metadata, "nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}
        try:
            self._commit_header_change(header)
        except BaseException:
            if flagged:
                self._prefs().pop(self._BACKUP_KEY_REBIND, None)
            raise
        self.last_recovery_phrase_change = {"operation": "create", "key_generation": header.get("key_generation"),
                                            "recovery_phrase_invalidated": False, "reenroll_required": [],
                                            "purged_backups": 0, "retained_old_copies": 0}
        return phrase_from_entropy(entropy)

    @_under_session_lock
    def remove_recovery_phrase(self, current_password: str | SecretText) -> dict[str, Any] | None:
        """Remove the recovery phrase by rotating the data key (see ``create_recovery_phrase``).

        Returns the rotation result, or ``None`` when no phrase was enrolled.
        """
        secret, owned = _master_secret(current_password, t("vault.err.wrongPassword"))
        factor_secrets: list[bytearray] = []
        try:
            factor_secrets = self._verify_password(secret, None)
            if not self.has_recovery_phrase():
                return None
            result: dict[str, Any] = self._rotate_data_key(secret, secret, recovery_phrase=None,
                                                           factor_secrets=factor_secrets)
        finally:
            _zero_all(factor_secrets)
            if owned:
                secret.wipe()
        self.last_recovery_phrase_change = {"operation": "remove", **result}
        return result

    def _unwrap_recovery(self, entropy: bytes) -> bytearray:
        header = self._header
        wrapper = header.get("wrappers", {}).get("recovery") if _has_wrapped_key(header) else None
        if not isinstance(wrapper, dict):
            raise RecoveryPhraseError(t("vault.err.noRecoveryPhrase"))
        return _vault._unwrap_recovery_wrapper(header, wrapper, entropy)
