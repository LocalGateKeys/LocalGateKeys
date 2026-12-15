"""2FA lock: TOTP secrets sealed under a separate 2FA key (docs/superpowers/specs/2026-12-02-totp-lock.md).

Pure record and crypto helpers shared by the session (``vault_totp_lock``), the sync normaliser and every
reader.  A plain ``totp`` dict holds ``secret``; a sealed one holds ``sealed`` + ``lock`` instead and keeps
``algorithm`` / ``digits`` / ``period`` as they were.

* ``lock.wrapped`` = AES-256-GCM(KEK, TK), KEK = Argon2id(password NFC UTF-8, salt, t, m KiB, p, 32),
  AAD ``lgk-totp-lock-v1:<key_id>``.
* ``sealed`` = ``v1.<key_id>.<base64(nonce12 || ct + tag16)>``, the normalized Base32 secret under TK,
  AAD ``lgk-totp-v1:<key_id>``.
* Recovery pair (section 7): ``lock.rwrapped`` = AES-256-GCM(RKEK, TK), RKEK = Argon2id(normalized recovery
  code ASCII, ``rsalt``, the lock's t/m/p, 32), AAD ``lgk-totp-recovery-v1:<key_id>``.

Keys (KEK, RKEK, TK) only ever live in ``bytearray`` buffers that the caller wipes.  Nothing here logs.
"""
from __future__ import annotations

import base64
import binascii
import copy
import os
import re
import secrets
import unicodedata
from collections.abc import Mapping
from typing import Any, TypeGuard

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .i18n import t
from .secret_text import (
    SecretText,
    argon2id_raw,
    nfc_secret,
    nfc_utf8,
    scrub_text,
    utf8_scalar_count,
)
from .totp import TotpError, normalize_secret
from .vault_errors import VaultError

LOCK_VERSION = 1
SEALED_PREFIX = "v1"
NEW_TIME_COST = 3
NEW_MEMORY_KIB = 65536
NEW_PARALLELISM = 4
SALT_BYTES = 16
TK_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
#: Spec section 2, "Exact shared rules": the whole ``sealed`` string is at most 4096 characters and its
#: decoded blob (12-byte nonce + at least 1 byte + 16-byte tag) 29..4108 bytes.
MAX_SEALED_CHARS = 4096
MIN_SEALED_BLOB = 29
MAX_SEALED_BLOB = 4108
#: A stored secret longer than this (after compaction) is not sealed when the lock is turned on.
MAX_SEAL_CHARS = 3000
MIN_PASSWORD_CHARS = 8
MAX_PASSWORD_CHARS = 1024
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
_LOCK_KEYS = frozenset({"v", "key_id", "salt", "t", "m", "p", "wrapped"})
#: The optional recovery pair (spec section 7): both present or both absent.
_RECOVERY_KEYS = frozenset({"rsalt", "rwrapped"})
_LOCK_AAD = b"lgk-totp-lock-v1:"
_RECOVERY_AAD = b"lgk-totp-recovery-v1:"
#: Recovery code (spec section 7): 25 characters of this alphabet (no I, O, 0, 1), shown in groups of five.
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
RECOVERY_CHARS = 25
RECOVERY_GROUP = 5
_RECOVERY_SEPARATORS = frozenset(" \t\u00a0-")
_MAX_RECOVERY_INPUT = 200
_SEAL_AAD = b"lgk-totp-v1:"
# Every unlock-timer choice (seconds; 0 = until the vault locks).  Anything else means the default.
UNLOCK_SECONDS_CHOICES = (30, 60, 300, 3600, 0)
DEFAULT_UNLOCK_SECONDS = 300


def _msg(key: str, default: str, **values: Any) -> str:
    text = t(key, **values)
    return default if text == key else text


class TotpLockFormatError(VaultError):
    """A ``lock`` record or ``sealed`` string that does not match the contract."""


class TotpLocked(VaultError):
    """The 2FA secret is sealed and 2FA is locked: no code, no plain secret (API code ``totp_locked``).

    ``collection_id`` / ``collection_name`` name the shared collection whose lock holds it (else None / "")."""

    collection_id: str | None = None
    collection_name: str = ""

    def __init__(self) -> None:
        super().__init__(_msg("totpLock.err.locked", "2FA codes are locked. Unlock them in LocalGateKeys."))


class TotpPasswordError(VaultError):
    """The 2FA password did not open the lock (API code ``totp_password``)."""

    def __init__(self) -> None:
        super().__init__(_msg("totpLock.wrongPassword", "That 2FA password is not correct."))


class TotpRecoveryFormatError(VaultError):
    """A typed recovery code that is not 25 characters of the alphabet (API code ``totp_recovery_format``).
    Checked before any key derivation; it does not count as a try."""

    def __init__(self) -> None:
        super().__init__(_msg("totpLock.recoveryFormat", "That is not a recovery code. It has 25 letters and digits."))


class TotpNoRecovery(VaultError):
    """The lock has no recovery pair (made before recovery codes; API code ``totp_no_recovery``)."""

    def __init__(self) -> None:
        super().__init__(_msg("totpLock.noRecovery",
                              "This 2FA lock has no recovery code. Remove the 2FA keys to start again."))


class TotpShareOwner(VaultError):
    """Only the owner of a shared collection may change its 2FA lock (API code ``totp_share_owner``)."""

    def __init__(self) -> None:
        super().__init__(_msg("totpLock.errShareOwner",
                              "Only the person who shared this collection can change its 2FA lock."))


class TotpShareMulti(VaultError):
    """A TOTP item would sit in two shared collections while one of them has a share lock (spec section 8,
    round 4): the other collection's members could never open it.  Refused, nothing changed."""

    def __init__(self) -> None:
        super().__init__(_msg("totpLock.errShareMulti",
                              "A 2FA code can be in only one shared collection while that collection's 2FA codes are "
                              "locked."))


class TotpThrottled(VaultError):
    """Too many wrong 2FA passwords; ``retry_after`` seconds must pass first (API code ``totp_wait``)."""

    def __init__(self, retry_after: float) -> None:
        self.retry_after = max(0.0, float(retry_after))
        seconds = int(self.retry_after + 0.999)
        super().__init__(_msg("totpLock.wait", f"Too many tries. Try again in {seconds} s.", seconds=seconds))


def validated_unlock_seconds(value: Any) -> int:
    """The unlock timer from settings: one of the choices, anything else 300 (spec section 3)."""
    return value if type(value) is int and value in UNLOCK_SECONDS_CHOICES else DEFAULT_UNLOCK_SECONDS


# ------------------------------------------------------------------ shape
def is_sealed(totp: Any) -> bool:
    return isinstance(totp, Mapping) and isinstance(totp.get("sealed"), str) and bool(totp["sealed"])


def has_totp(totp: Any) -> TypeGuard[dict[str, Any]]:
    """A non-empty ``secret`` or ``sealed``: the record has 2FA, whether or not its code can be shown now."""
    if not isinstance(totp, Mapping):
        return False
    secret = totp.get("secret")
    return (isinstance(secret, str) and bool(secret)) or is_sealed(totp)


def _b64decode(value: Any, what: str) -> bytes:
    """Strict canonical Base64: only the alphabet, padding as required, and no non-zero spare bits (the
    decoded bytes encode back to the very same text), as every platform checks it."""
    if not isinstance(value, str) or len(value) > MAX_SEALED_CHARS:
        raise TotpLockFormatError(f"2FA lock {what} is malformed")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise TotpLockFormatError(f"2FA lock {what} is malformed") from None
    if _b64(decoded) != value:
        raise TotpLockFormatError(f"2FA lock {what} is malformed")
    return decoded


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def validate_lock(lock: Any) -> dict[str, Any]:
    """The lock record checked as spec section 1 allows on read; returns a canonical copy.

    The recovery pair ``rsalt`` / ``rwrapped`` is optional, but both or neither (section 7)."""
    if not isinstance(lock, Mapping) or set(lock) - _LOCK_KEYS - _RECOVERY_KEYS or not _LOCK_KEYS <= set(lock):
        raise TotpLockFormatError("2FA lock record is malformed")
    pair = _RECOVERY_KEYS & set(lock)
    if pair and pair != _RECOVERY_KEYS:
        raise TotpLockFormatError("2FA lock recovery record is malformed")
    for name in ("v", "t", "m", "p"):
        if type(lock[name]) is not int:
            raise TotpLockFormatError("2FA lock record is malformed")
    if lock["v"] != LOCK_VERSION:
        raise TotpLockFormatError("2FA lock record has an unsupported version")
    if not (1 <= lock["t"] <= 6 and 8192 <= lock["m"] <= 65536 and 1 <= lock["p"] <= 8):
        raise TotpLockFormatError("2FA lock parameters are out of range")
    key_id = lock["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise TotpLockFormatError("2FA lock key id is malformed")
    salt = _b64decode(lock["salt"], "salt")
    if not 16 <= len(salt) <= 64:
        raise TotpLockFormatError("2FA lock salt is malformed")
    wrapped = _b64decode(lock["wrapped"], "key")
    if len(wrapped) != NONCE_BYTES + TK_BYTES + TAG_BYTES:
        raise TotpLockFormatError("2FA lock key is malformed")
    out = {name: lock[name] for name in ("v", "key_id", "salt", "t", "m", "p", "wrapped")}
    if pair:
        rsalt = _b64decode(lock["rsalt"], "recovery salt")
        if not 16 <= len(rsalt) <= 64:
            raise TotpLockFormatError("2FA lock recovery salt is malformed")
        if len(_b64decode(lock["rwrapped"], "recovery key")) != NONCE_BYTES + TK_BYTES + TAG_BYTES:
            raise TotpLockFormatError("2FA lock recovery key is malformed")
        out["rsalt"] = lock["rsalt"]
        out["rwrapped"] = lock["rwrapped"]
    return out


def has_recovery(lock: Any) -> bool:
    """Whether a lock carries the recovery pair."""
    return isinstance(lock, Mapping) and "rsalt" in lock and "rwrapped" in lock


def recovery_pair(lock: Mapping[str, Any]) -> dict[str, str] | None:
    """``{"rsalt", "rwrapped"}`` of a lock, or None."""
    return {"rsalt": lock["rsalt"], "rwrapped": lock["rwrapped"]} if has_recovery(lock) else None


def parse_sealed(sealed: Any) -> tuple[str, bytes, bytes]:
    """``(key_id, nonce, ciphertext+tag)`` of a sealed string, or ``TotpLockFormatError``."""
    if not isinstance(sealed, str) or not sealed or len(sealed) > MAX_SEALED_CHARS:
        raise TotpLockFormatError("Sealed 2FA secret is malformed")
    parts = sealed.split(".")
    if len(parts) != 3 or parts[0] != SEALED_PREFIX or not _KEY_ID_RE.fullmatch(parts[1]):
        raise TotpLockFormatError("Sealed 2FA secret is malformed")
    blob = _b64decode(parts[2], "secret")
    if not MIN_SEALED_BLOB <= len(blob) <= MAX_SEALED_BLOB:
        raise TotpLockFormatError("Sealed 2FA secret is malformed")
    return parts[1], blob[:NONCE_BYTES], blob[NONCE_BYTES:]


def check_totp_dict(totp: Mapping[str, Any]) -> None:
    """The 2FA-lock part of the normaliser check (spec section 6), on top of the scalar/type checks.

    ``secret`` and ``sealed`` together are rejected; ``sealed`` needs a valid ``lock`` with the same key id;
    a ``lock`` without ``sealed`` is rejected.
    """
    sealed_present = "sealed" in totp
    if sealed_present and "secret" in totp:
        raise TotpLockFormatError("A 2FA key cannot be both plain and sealed")
    if "lock" in totp and not sealed_present:
        raise TotpLockFormatError("A 2FA lock record needs a sealed secret")
    if not sealed_present:
        return
    key_id, _nonce, _blob = parse_sealed(totp["sealed"])
    lock = validate_lock(totp.get("lock"))
    if lock["key_id"] != key_id:
        raise TotpLockFormatError("Sealed 2FA secret and its lock do not match")


def sealed_key_id(totp: Mapping[str, Any]) -> str:
    return parse_sealed(totp.get("sealed"))[0]


def without_lock_fields(totp: Mapping[str, Any]) -> dict[str, Any]:
    """The dict without ``sealed`` / ``lock`` (what a plain copy keeps beside ``secret``)."""
    return {key: copy.deepcopy(value) for key, value in totp.items() if key not in ("sealed", "lock", "secret")}


# ------------------------------------------------------------------ crypto
def _password_secret(password: str | SecretText) -> SecretText:
    """The password as NFC UTF-8 in a wipeable buffer; the caller wipes it.

    ``secret_text.nfc_utf8`` normalises segment by segment straight from the buffer, so no ``str`` of the
    whole password is made; its output is byte-identical to ``unicodedata.normalize("NFC", ...)``.
    """
    if isinstance(password, SecretText):
        return nfc_secret(password)
    if not isinstance(password, str):
        raise TotpPasswordError()
    try:
        source = SecretText.from_str(password)
    except ValueError:
        raise TotpPasswordError() from None
    try:
        return nfc_secret(source)
    finally:
        source.wipe()


def _scalar_count(password: str | SecretText) -> int | None:
    """Unicode scalar values after NFC (round 4: the same count on every platform); None for bad UTF-8."""
    if isinstance(password, str):
        return len(unicodedata.normalize("NFC", password))
    raw = password.buffer
    if raw.isascii():
        return len(raw)  # ASCII is already NFC: no text copy of the secret
    try:
        normal = nfc_utf8(raw)
    except UnicodeDecodeError:
        return None
    try:
        return utf8_scalar_count(normal)
    finally:
        normal[:] = b"\0" * len(normal)


def password_problem(password: Any) -> str | None:
    """Catalog key of what is wrong with a new 2FA password, or None (length only; the session checks the rest)."""
    if not isinstance(password, (str, SecretText)):
        return "totpLock.tooShort"
    count = _scalar_count(password)
    if count is None:
        return "totpLock.tooShort"
    if count < MIN_PASSWORD_CHARS:
        return "totpLock.tooShort"
    if count > MAX_PASSWORD_CHARS:
        return "totpLock.tooLong"
    return None


def derive_kek(password: str | SecretText, lock: Mapping[str, Any]) -> bytearray:
    """Argon2id of the NFC password with the lock's salt and parameters (validated)."""
    checked = validate_lock(lock)
    secret = _password_secret(password)
    try:
        return argon2id_raw(secret.buffer, base64.b64decode(checked["salt"]), time_cost=checked["t"],
                            memory_cost=checked["m"], parallelism=checked["p"], hash_len=32)
    except RuntimeError:
        raise VaultError("Key derivation failed") from None
    finally:
        secret.wipe()


def _aead_open(key: bytes | bytearray, nonce: bytes, blob: bytes, aad: bytes) -> bytearray:
    from .vault_crypto import _aesgcm_decrypt

    return _aesgcm_decrypt(key, nonce, blob, aad)


def unwrap_with_kek(kek: bytearray, lock: Mapping[str, Any]) -> bytearray:
    """TK from a lock with an already derived KEK; ``TotpPasswordError`` when it does not open."""
    checked = validate_lock(lock)
    wrapped = base64.b64decode(checked["wrapped"])
    try:
        tk = _aead_open(kek, wrapped[:NONCE_BYTES], wrapped[NONCE_BYTES:], _LOCK_AAD + checked["key_id"].encode("ascii"))
    except InvalidTag:
        raise TotpPasswordError() from None
    if len(tk) != TK_BYTES:
        tk[:] = b"\0" * len(tk)
        raise TotpPasswordError()
    return tk


def unwrap_tk(password: str | SecretText, lock: Mapping[str, Any]) -> bytearray:
    """TK (the caller wipes it) or ``TotpPasswordError``."""
    kek = derive_kek(password, lock)
    try:
        return unwrap_with_kek(kek, lock)
    finally:
        kek[:] = b"\0" * len(kek)


def new_key_id() -> str:
    return os.urandom(8).hex()


def new_tk() -> bytearray:
    return bytearray(os.urandom(TK_BYTES))


def build_lock(password: str | SecretText, tk: bytearray, key_id: str, *,
               recovery: str | SecretText | Mapping[str, Any] | None, salt: bytes | None = None,
               nonce: bytes | None = None, time_cost: int | None = None, memory_kib: int | None = None,
               parallelism: int | None = None, rsalt: bytes | None = None,
               rnonce: bytes | None = None) -> dict[str, Any]:
    """A new lock record wrapping ``tk`` under the password.  ``salt`` / ``nonce`` / ``rsalt`` / ``rnonce``
    only for test vectors.

    ``recovery`` is required so no caller forgets it: a recovery code (a new pair wraps ``tk`` under it), the
    old lock record whose ``rsalt`` / ``rwrapped`` pair to keep (change password, recover), or None only to
    rewrite a lock made before recovery codes (it stays without a pair).  The cost parameters default to the
    module's ``NEW_*`` values (read at call time), except that a kept pair also keeps the old lock's t / m / p:
    its RKEK was derived with them (spec section 7), so other values would make the code stop working.
    """
    if isinstance(recovery, Mapping) and has_recovery(recovery):
        old = validate_lock(recovery)
        for given, name in ((time_cost, "t"), (memory_kib, "m"), (parallelism, "p")):
            if given is not None and int(given) != old[name]:
                raise VaultError("A kept 2FA recovery code needs the same lock parameters")
        time_cost, memory_kib, parallelism = old["t"], old["m"], old["p"]
    time_cost = NEW_TIME_COST if time_cost is None else time_cost
    memory_kib = NEW_MEMORY_KIB if memory_kib is None else memory_kib
    parallelism = NEW_PARALLELISM if parallelism is None else parallelism
    if len(tk) != TK_BYTES or not _KEY_ID_RE.fullmatch(key_id):
        raise VaultError("Invalid 2FA key")
    salt = os.urandom(SALT_BYTES) if salt is None else bytes(salt)
    nonce = os.urandom(NONCE_BYTES) if nonce is None else bytes(nonce)
    if len(nonce) != NONCE_BYTES:
        raise VaultError("Invalid 2FA key nonce")
    lock: dict[str, Any] = {"v": LOCK_VERSION, "key_id": key_id, "salt": _b64(salt), "t": int(time_cost),
                            "m": int(memory_kib), "p": int(parallelism), "wrapped": _b64(bytes(NONCE_BYTES + TK_BYTES + TAG_BYTES))}
    kek = derive_kek(password, lock)
    try:
        ciphertext = AESGCM(kek).encrypt(nonce, bytes(tk), _LOCK_AAD + key_id.encode("ascii"))
    finally:
        kek[:] = b"\0" * len(kek)
    lock["wrapped"] = _b64(nonce + ciphertext)
    if isinstance(recovery, Mapping):
        if has_recovery(recovery):
            lock["rsalt"] = recovery["rsalt"]
            lock["rwrapped"] = recovery["rwrapped"]
    elif recovery is not None:
        lock.update(wrap_recovery(recovery, tk, lock, rsalt=rsalt, nonce=rnonce))
    return validate_lock(lock)


# ------------------------------------------------------------------ recovery code (spec section 7)
def new_recovery_code() -> str:
    """25 random characters of the alphabet (125 bits), as five groups of five joined by ``-``."""
    return format_recovery_code("".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CHARS)))


def format_recovery_code(code: str) -> str:
    return "-".join(code[i:i + RECOVERY_GROUP] for i in range(0, len(code), RECOVERY_GROUP))


def normalize_recovery_code(code: Any) -> bytearray:
    """The typed code without spaces and ``-``, upper case, as ASCII in a buffer the caller wipes;
    ``TotpRecoveryFormatError`` (before any key derivation) unless it is 25 characters of the alphabet."""
    owned = isinstance(code, SecretText)
    if isinstance(code, SecretText):
        try:
            text = code.buffer.decode("utf-8")  # straight from the buffer; this private copy is scrubbed below
        except UnicodeDecodeError:
            raise TotpRecoveryFormatError() from None
    elif isinstance(code, str):
        text = code
    else:
        raise TotpRecoveryFormatError()
    try:
        if len(text) > _MAX_RECOVERY_INPUT:
            raise TotpRecoveryFormatError()
        # Identical on every platform (round 4): drop ASCII space, tab, no-break space and "-"; upper-case ASCII
        # a-z only (no Unicode case mapping: "\u00df" or "\u017f" stay and make the code malformed).
        kept = [c for c in text if c not in _RECOVERY_SEPARATORS]
        if len(kept) != RECOVERY_CHARS:
            raise TotpRecoveryFormatError()
        upper = [chr(ord(c) - 32) if "a" <= c <= "z" else c for c in kept]
        if any(c not in RECOVERY_ALPHABET for c in upper):
            raise TotpRecoveryFormatError()
        return bytearray(ord(c) for c in upper)  # every character is in the ASCII alphabet
    finally:
        if owned:
            scrub_text(text)


def check_recovery_code(code: Any) -> None:
    """``TotpRecoveryFormatError`` for a malformed code (no key derivation, not a try)."""
    normalized = normalize_recovery_code(code)
    normalized[:] = b"\0" * len(normalized)


def derive_rkek(code: Any, lock: Mapping[str, Any], rsalt: bytes | None = None) -> bytearray:
    """Argon2id of the normalized recovery code with ``rsalt`` (the lock's own unless given) and the lock's
    t/m/p.  ``TotpRecoveryFormatError`` for a malformed code, ``TotpNoRecovery`` for a lock without the pair."""
    if rsalt is None:
        checked = validate_lock(lock)
        if not has_recovery(checked):
            raise TotpNoRecovery()
        rsalt = base64.b64decode(checked["rsalt"])
    normalized = normalize_recovery_code(code)
    try:
        return argon2id_raw(normalized, bytes(rsalt), time_cost=int(lock["t"]), memory_cost=int(lock["m"]),
                            parallelism=int(lock["p"]), hash_len=32)
    except RuntimeError:
        raise VaultError("Key derivation failed") from None
    finally:
        normalized[:] = b"\0" * len(normalized)


def wrap_recovery(code: Any, tk: bytearray, lock: Mapping[str, Any], *, rsalt: bytes | None = None,
                  nonce: bytes | None = None) -> dict[str, str]:
    """A new ``{"rsalt", "rwrapped"}`` pair wrapping ``tk`` under the recovery code (``lock`` gives the key id
    and t/m/p)."""
    if len(tk) != TK_BYTES or not _KEY_ID_RE.fullmatch(str(lock.get("key_id", ""))):
        raise VaultError("Invalid 2FA key")
    rsalt = os.urandom(SALT_BYTES) if rsalt is None else bytes(rsalt)
    nonce = os.urandom(NONCE_BYTES) if nonce is None else bytes(nonce)
    if len(nonce) != NONCE_BYTES or not 16 <= len(rsalt) <= 64:
        raise VaultError("Invalid 2FA recovery parameters")
    rkek = derive_rkek(code, lock, rsalt)
    try:
        ciphertext = AESGCM(rkek).encrypt(nonce, bytes(tk), _RECOVERY_AAD + str(lock["key_id"]).encode("ascii"))
    finally:
        rkek[:] = b"\0" * len(rkek)
    return {"rsalt": _b64(rsalt), "rwrapped": _b64(nonce + ciphertext)}


def unwrap_with_recovery(code: Any, lock: Mapping[str, Any]) -> bytearray:
    """TK (the caller wipes it) from the recovery pair; ``TotpPasswordError`` when the code does not open it,
    ``TotpNoRecovery`` for a lock without the pair."""
    checked = validate_lock(lock)
    if not has_recovery(checked):
        raise TotpNoRecovery()
    rkek = derive_rkek(code, checked)
    try:
        wrapped = base64.b64decode(checked["rwrapped"])
        try:
            tk = _aead_open(rkek, wrapped[:NONCE_BYTES], wrapped[NONCE_BYTES:],
                            _RECOVERY_AAD + checked["key_id"].encode("ascii"))
        except InvalidTag:
            raise TotpPasswordError() from None
    finally:
        rkek[:] = b"\0" * len(rkek)
    if len(tk) != TK_BYTES:
        tk[:] = b"\0" * len(tk)
        raise TotpPasswordError()
    return tk


def seal_secret(tk: bytearray, key_id: str, secret: str, *, nonce: bytes | None = None, strict: bool = True) -> str:
    """The sealed string of a Base32 secret (normalized first: upper case, no spaces or padding).

    ``strict=False`` (turning the lock on) seals a stored secret that is not valid Base32 in its compact
    upper-case form instead of failing, so one broken old record does not block the switch; its code
    fails as it did before.
    """
    if len(tk) != TK_BYTES or not _KEY_ID_RE.fullmatch(key_id):
        raise VaultError("Invalid 2FA key")
    try:
        plain = normalize_secret(secret).rstrip("=")
    except TotpError as exc:
        lenient = None if strict else lenient_secret(secret)
        if lenient is None:
            raise VaultError(str(exc)) from None
        plain = lenient
    if not plain or len(plain) > MAX_SEAL_CHARS:
        raise VaultError("2FA secret cannot be sealed")
    nonce = os.urandom(NONCE_BYTES) if nonce is None else bytes(nonce)
    if len(nonce) != NONCE_BYTES:
        raise VaultError("Invalid 2FA nonce")
    data = bytearray(plain.encode("ascii"))
    try:
        ciphertext = AESGCM(tk).encrypt(nonce, bytes(data), _SEAL_AAD + key_id.encode("ascii"))
    finally:
        data[:] = b"\0" * len(data)
    return f"{SEALED_PREFIX}.{key_id}.{_b64(nonce + ciphertext)}"


def lenient_secret(secret: Any) -> str | None:
    """A stored secret that is not valid Base32, compacted for sealing (spec section 2): spaces, ``-`` and
    ``=`` removed, upper case; None when the result is empty, not ASCII or longer than 3000 characters
    (turning the lock on then leaves that dict plain and counts it as ``left_plain``)."""
    if not isinstance(secret, str):
        return None
    compact = "".join(ch for ch in secret if not ch.isspace() and ch not in "-=").upper()
    if not compact or not compact.isascii() or len(compact) > MAX_SEAL_CHARS:
        return None
    return compact


def sealable(secret: Any) -> bool:
    """Whether turning the lock on can seal ``secret`` (valid Base32, or compactable as above)."""
    try:
        plain = normalize_secret(secret).rstrip("=")
    except TotpError:
        return lenient_secret(secret) is not None
    return bool(plain) and len(plain) <= MAX_SEAL_CHARS


def unseal_secret(tk: bytearray, sealed: str) -> str:
    """The plain Base32 secret of a sealed string; ``TotpLockFormatError`` when TK does not open it."""
    key_id, nonce, blob = parse_sealed(sealed)
    try:
        plain = _aead_open(tk, nonce, blob, _SEAL_AAD + key_id.encode("ascii"))
    except InvalidTag:
        raise TotpLockFormatError("Sealed 2FA secret could not be opened") from None
    try:
        return plain.decode("ascii")
    except UnicodeDecodeError:
        raise TotpLockFormatError("Sealed 2FA secret is malformed") from None
    finally:
        plain[:] = b"\0" * len(plain)


def shared_collection_ids(payload: Mapping[str, Any]) -> frozenset[str]:
    """Collections that sync to other people (spec section 2: their items are never sealed).

    A collection shared from this device (``shared_group_id`` on its row or a share group record) or from
    another of this person's devices (a share link), view-only or editable.  Malformed rows count as shared
    when they name a collection: wrongly leaving a secret plain only loses the lock, while a sealed secret in
    a share is lost to the other members.
    """
    ids: set[str] = set()
    rows = payload.get("collections")
    if isinstance(rows, list):
        ids.update(row["id"] for row in rows
                   if isinstance(row, Mapping) and isinstance(row.get("id"), str) and row.get("shared_group_id"))
    links = payload.get("collection_links")
    if isinstance(links, Mapping):
        ids.update(cid for cid in links if isinstance(cid, str))
    groups = payload.get("share_groups")
    if isinstance(groups, Mapping):
        ids.update(record["collection_id"] for record in groups.values()
                   if isinstance(record, Mapping) and isinstance(record.get("collection_id"), str))
    return frozenset(ids)


def in_shared(record: Any, shared: frozenset[str] | set[str]) -> bool:
    """Whether ``record`` (a login, a typed item or a stored copy of one) is in one of the ``shared`` collections."""
    ids = record.get("collection_ids") if isinstance(record, Mapping) else None
    return bool(shared) and isinstance(ids, (list, tuple)) and any(isinstance(v, str) and v in shared for v in ids)


def sealed_dict(plain: Mapping[str, Any], tk: bytearray, lock: Mapping[str, Any]) -> dict[str, Any]:
    """``plain`` (a dict with ``secret``) as stored sealed: ``secret`` removed, ``sealed`` + ``lock`` added."""
    checked = validate_lock(lock)
    out = without_lock_fields(plain)
    out["sealed"] = seal_secret(tk, checked["key_id"], str(plain.get("secret", "")))
    out["lock"] = checked
    return out


def plain_dict(sealed: Mapping[str, Any], tk: bytearray) -> dict[str, Any]:
    """``sealed`` opened: ``sealed`` / ``lock`` removed, ``secret`` added."""
    out = without_lock_fields(sealed)
    out["secret"] = unseal_secret(tk, str(sealed.get("sealed", "")))
    return out


# ------------------------------------------------------------------ readers
def opened_or_left_out(session: Any, totp: Any) -> tuple[Any, bool]:
    """For a reader that needs the plain secret (export, share, transfer, CXF): ``(dict, False)`` with the
    secret opened, or ``(None, True)`` when the secret is sealed and 2FA is locked (left out, spec section 4).

    A value that is not a sealed dict comes back as it is (a copy).
    """
    if not is_sealed(totp):
        return copy.deepcopy(totp), False
    opener = getattr(session, "totp_plain", None)
    if opener is None:
        return None, True
    try:
        return opener(totp), False
    except TotpLocked:
        return None, True
    except TotpLockFormatError:
        return None, True


def locked_state(session: Any, totp: Any) -> bool:
    """True when ``totp`` is sealed and its code cannot be made now (2FA locked).

    Asked per row on every repaint, so it never runs Argon2: a key id sealed on another device counts as
    locked until it has been opened once (on unlock or on use).
    """
    if not is_sealed(totp):
        return False
    can_open = getattr(session, "totp_can_open", None)
    if can_open is None or not can_open(totp):
        return True
    try:
        session.totp_plain(totp).clear()
    except (TotpLocked, TotpLockFormatError):
        return True
    return False
