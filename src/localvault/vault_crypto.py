"""Vault encoding, key derivation and key wrapping helpers (re-exported by localvault.vault)."""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import sys
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import composite_key, keyfile, secret_text
from .composite_key import FactorSpec
from .i18n import t
from .item_schema import (
    CATALOG_FORMAT,
    CATALOG_VERSION,
)
from .secret_text import SecretText, as_secret
from .vault_constants import (
    AAD_PREFIX,
    AAD_PREFIX_V2,
    AAD_PREFIX_V3,
    CATALOG_ENVELOPE_VERSION,
    FORMAT_V2_IDENTIFIER,
    FORMAT_V3_IDENTIFIER,
    FORMAT_V4,
    FORMAT_VERSION,
    KDF_LOW_MEMORY_RAM_BYTES,
    LEGACY_FORMAT_VERSION,
    LOW_MEMORY_KDF_MEMORY_KIB,
    MAX_FACTORS,
    MAX_KDF_MEMORY_KIB,
    MAX_MASTER_PASSWORD_LENGTH,
    MAX_WRAPPER_FIELD_CHARS,
    MIN_KDF_MEMORY_KIB,
    THROTTLE_BINDING_FIELD,
    UNLOCK_CONTEXT_PREFIX,
    VERSION_V4,
    WRAPPED_KEY_VERSIONS,
    WRAPPER_AAD_PREFIX,
)
from .vault_errors import (
    FactorInput,
    FactorMismatch,
    FactorRequired,
    FactorSecrets,
    InvalidMasterPassword,
    VaultError,
)

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


class _HeldFactors:
    """The factors a session was unlocked with, for later password checks; ``lock()`` wipes them.

    Only the key file's 32-byte secret is kept (a zeroable buffer).  A YubiKey is kept as its
    responder callable and asked again each time: its response is never stored beyond one use.
    """

    def __init__(self, keyfile_secret: bytearray | None = None,
                 responder: Callable[[bytes], bytes] | None = None) -> None:
        self.keyfile_secret = keyfile_secret
        self.responder = responder

    def wipe(self) -> None:
        _zero(self.keyfile_secret)
        self.keyfile_secret = None
        self.responder = None


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001 - convert parser details to a stable error
        raise VaultError("Vault contains invalid base64 data") from exc


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _canonical_json_chunks(value: Any, *, ensure_ascii: bool = True) -> Iterable[str]:
    """Small chunks of the ``_canonical_json`` text, never one string holding the whole document.

    ``_one_shot=False`` selects the pure-Python encoder, which yields pieces;
    the C encoder returns the complete document as a single string.
    """
    encoder = json.JSONEncoder(separators=(",", ":"), sort_keys=True, ensure_ascii=ensure_ascii)
    return encoder.iterencode(value, _one_shot=False)


def _canonical_json_buffer(value: Any) -> bytearray:
    """``_canonical_json`` built straight into one zeroable buffer (the caller zeroes it).

    Only short fragments, comparable to the payload's own field strings, are
    ever held as immutable objects; no immutable copy of the whole catalog is.
    """
    chunks = [chunk.encode("utf-8") for chunk in _canonical_json_chunks(value)]
    buffer = bytearray(sum(len(chunk) for chunk in chunks))
    position = 0
    for chunk in chunks:
        buffer[position:position + len(chunk)] = chunk
        position += len(chunk)
    chunks.clear()
    return buffer


def _scrub_str(text: str) -> None:
    """Best effort: overwrite a private, freshly decoded ASCII ``str`` before it is freed.

    CPython stores a compact ASCII string's characters right after its object
    header.  Only a string this module created and still owns alone is passed
    here; anything else (other interpreters, non-ASCII text) is left as is.
    """
    if sys.implementation.name != "cpython" or len(text) < 2 or not text.isascii():
        return
    try:
        offset = sys.getsizeof(text) - len(text) - 1
        ctypes.memset(id(text) + offset, 0x20, len(text))
    except Exception:  # noqa: BLE001, S110 - scrubbing is defence in depth only
        pass


def _json_from_buffer(buffer: bytearray) -> Any:
    """``json.loads`` from a decrypted buffer; the transient full-text copy is scrubbed."""
    try:
        text = buffer.decode("ascii")
    except UnicodeDecodeError:
        # Non-ASCII catalogs (written elsewhere) are parsed directly; the
        # interpreter's internal decode cannot be scrubbed.
        return json.loads(buffer)
    try:
        return json.loads(text)
    finally:
        _scrub_str(text)
        del text


def _header_version(header: dict[str, Any]) -> int:
    try:
        return int(header.get("version", LEGACY_FORMAT_VERSION))
    except (TypeError, ValueError) as exc:
        raise VaultError("Vault format version is malformed") from exc


def _has_wrapped_key(header: dict[str, Any]) -> bool:
    """Format 3 or 4: a random data key behind password / recovery wrappers."""
    return _header_version(header) in WRAPPED_KEY_VERSIONS


def _v3_identity(header: dict[str, Any]) -> dict[str, Any]:
    """Public, stable identity fields shared by every v3 authenticated encoding.

    A v4 header authenticates the literal v3 identity (COMPOSITE_KEY_V1.md §5), so its catalog,
    recovery wrapper and unlock context match the same header written as v3.
    """
    return {
        "version": FORMAT_VERSION,
        "format": FORMAT_V3_IDENTIFIER if _header_version(header) == VERSION_V4
        else header.get("format", FORMAT_V3_IDENTIFIER),
        "catalog": header.get("catalog", CATALOG_FORMAT),
        "catalog_version": header.get("catalog_version", CATALOG_VERSION),
        "vault_id": header.get("vault_id", ""),
        "key_generation": header.get("key_generation", 1),
    }


def _aad(header: dict[str, Any]) -> bytes:
    """Associated data for the encrypted catalog.

    v1/v2 bind the KDF because the Argon2 output *is* the catalog key.  v3
    binds the vault identity, catalog version, key generation and the write
    generation instead; wrapper metadata is authenticated by the wrappers.
    """
    version = _header_version(header)
    if version in WRAPPED_KEY_VERSIONS:
        authenticated_header = _v3_identity(header)
        authenticated_header["generation"] = header.get("generation", 0)
        authenticated_header["cipher"] = {"name": header["cipher"]["name"]}
        if THROTTLE_BINDING_FIELD in header:
            # R-8: deleting or swapping the throttle key would change this and fail the unlock.
            authenticated_header[THROTTLE_BINDING_FIELD] = header[THROTTLE_BINDING_FIELD]
        return AAD_PREFIX_V3 + _canonical_json(authenticated_header)
    authenticated_header = {
        "version": header["version"],
        "kdf": header["kdf"],
        "cipher": {"name": header["cipher"]["name"]},
    }
    prefix = AAD_PREFIX_V2 if version == CATALOG_ENVELOPE_VERSION else AAD_PREFIX
    if version == CATALOG_ENVELOPE_VERSION:
        authenticated_header["format"] = header.get("format", FORMAT_V2_IDENTIFIER)
        authenticated_header["catalog"] = header.get("catalog", CATALOG_FORMAT)
    return prefix + _canonical_json(authenticated_header)


def _wrapper_aad(header: dict[str, Any], name: str, metadata: dict[str, Any]) -> bytes:
    """Every wrapper authenticates the vault identity plus its own public metadata."""
    body = _v3_identity(header)
    body["wrapper"] = name
    body["metadata"] = metadata
    return WRAPPER_AAD_PREFIX + _canonical_json(body)


def _header_factor_specs(header: dict[str, Any]) -> list[FactorSpec]:
    """The factor list of a v4 header (validated, §2 order); ``[]`` for any other version."""
    if _header_version(header) != VERSION_V4:
        return []
    wrappers = header.get("wrappers")
    wrapper = wrappers.get("password") if isinstance(wrappers, dict) else None
    value = wrapper.get("factors") if isinstance(wrapper, dict) else None
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_FACTORS:
        raise VaultError("Vault key factors are malformed")
    try:
        specs = [FactorSpec.from_json(item) for item in value]
        composite_key.validate_specs(specs)
    except (ValueError, TypeError) as exc:
        raise VaultError("Vault key factors are malformed") from exc
    return specs


def _password_metadata(header: dict[str, Any], specs: list[FactorSpec]) -> dict[str, Any]:
    """The password wrapper's authenticated metadata: the KDF, plus the factor list in v4."""
    metadata: dict[str, Any] = {"kdf": header["kdf"]}
    if specs:
        metadata["factors"] = [spec.to_json() for spec in specs]
    return metadata


def _set_factor_format(header: dict[str, Any], specs: list[FactorSpec]) -> None:
    """v4 while a factor is set, v3 otherwise (a vault without factors stays v3 byte for byte)."""
    if specs:
        header["version"], header["format"] = VERSION_V4, FORMAT_V4
    else:
        header["version"], header["format"] = FORMAT_VERSION, FORMAT_V3_IDENTIFIER


def _zero_all(buffers: Iterable[bytearray]) -> None:
    for buffer in buffers:
        _zero(buffer)


def _factor_secret(spec: FactorSpec, factors: FactorSecrets | None, held: _HeldFactors | None) -> bytearray:
    """One factor's 32-byte secret, checked against ``spec.check`` (raises ``FactorMismatch``)."""
    if spec.kind == composite_key.KEYFILE:
        if factors is not None and factors.keyfile is not None:
            try:
                secret = bytearray(keyfile.key_from_bytes(bytes(factors.keyfile)))
            except ValueError:  # KeyFileError: not a usable key file
                raise FactorMismatch(spec.kind) from None
        else:
            if held is None or held.keyfile_secret is None:
                raise FactorRequired([spec.kind])
            secret = bytearray(held.keyfile_secret)
    else:
        responder = factors.yubikey_response if factors is not None and factors.yubikey_response else None
        if responder is None:
            if held is None or held.responder is None:
                raise FactorRequired([spec.kind])
            responder = held.responder
        try:
            response = responder(spec.padded_challenge)
        except VaultError:
            raise
        except Exception as exc:  # noqa: BLE001 - no answer from the YubiKey: treat it as not there
            raise FactorRequired([spec.kind]) from exc
        try:
            secret = bytearray(composite_key.yubikey_secret(response))
        except (ValueError, TypeError):
            raise FactorMismatch(spec.kind) from None
        finally:
            if isinstance(response, bytearray):
                _zero(response)
    if not hmac.compare_digest(composite_key.factor_check(secret), spec.check):
        _zero(secret)
        raise FactorMismatch(spec.kind)
    return secret


def _resolve_factor_secrets(specs: list[FactorSpec], factors: FactorSecrets | None,
                            held: _HeldFactors | None = None) -> list[bytearray]:
    """The secrets for ``specs`` in list order (the caller zeroes them); no key derivation runs.

    Every factor must be supplied (``factors`` first, then what the session holds), else
    ``FactorRequired`` names the missing ones before anything is asked of a YubiKey.  Each secret
    is checked as soon as it is known, so a wrong key file is reported before the YubiKey is used.
    """
    missing = []
    for spec in specs:
        if spec.kind == composite_key.KEYFILE:
            supplied = (factors is not None and factors.keyfile is not None) or \
                (held is not None and held.keyfile_secret is not None)
        else:
            supplied = (factors is not None and factors.yubikey_response is not None) or \
                (held is not None and held.responder is not None)
        if not supplied:
            missing.append(spec.kind)
    if missing:
        raise FactorRequired(missing)
    found: list[bytearray] = []
    try:
        for spec in specs:
            found.append(_factor_secret(spec, factors, held))
    except BaseException:
        _zero_all(found)
        raise
    return found


def _password_kek(password: str | SecretText, kdf: dict[str, Any], specs: list[FactorSpec],
                  factor_secrets: list[bytearray]) -> bytearray:
    """The password wrapper's key: the Argon2id KEK, combined with the factor secrets in v4 (§4)."""
    try:
        return composite_key.derive_wrapping_key(lambda: _vault._derive_key(password, kdf), specs, factor_secrets)
    except composite_key.FactorMismatch as exc:
        if isinstance(exc, FactorMismatch):
            raise
        raise FactorMismatch(exc.kind) from None


def _enrol_yubikey(responder: Callable[[bytes], bytes], slot: int) -> tuple[FactorSpec, bytearray]:
    """A ``yubikey-hmac`` factor with a new challenge, answered by ``responder`` now."""
    challenge = composite_key.new_challenge()
    try:
        response = responder(composite_key.pad_challenge(challenge))
    except VaultError:
        raise
    except Exception as exc:  # noqa: BLE001 - no answer from the YubiKey: treat it as not there
        raise FactorRequired([composite_key.YUBIKEY_HMAC]) from exc
    try:
        secret = bytearray(composite_key.yubikey_secret(response))
    except (ValueError, TypeError):
        # Not a 20-byte HMAC-SHA1 answer: the slot is most likely not set up for challenge-response.
        raise VaultError(t("vault.err.yubiKeyBadAnswer", slot=slot)) from None
    finally:
        if isinstance(response, bytearray):
            _zero(response)
    spec = FactorSpec(kind="yubikey-hmac", check=composite_key.factor_check(secret), slot=slot,
                      challenge=challenge.hex())
    return spec, secret


def _enrol_factor(new: FactorInput) -> tuple[FactorSpec, bytearray]:
    """The spec and secret of a factor being added (the caller zeroes the secret)."""
    if not isinstance(new, FactorInput):
        raise VaultError("Unknown unlock factor")
    if new.kind == composite_key.KEYFILE:
        if not isinstance(new.keyfile_bytes, (bytes, bytearray)):
            raise VaultError(t("vault.err.keyFileInvalid"))
        try:
            secret = bytearray(keyfile.key_from_bytes(bytes(new.keyfile_bytes)))
        except ValueError:
            raise VaultError(t("vault.err.keyFileInvalid")) from None
        return FactorSpec(kind="keyfile", check=composite_key.factor_check(secret)), secret
    if new.kind == composite_key.YUBIKEY_HMAC:
        slot = 2 if new.slot is None else new.slot
        if type(slot) is not int or slot not in composite_key.YUBIKEY_SLOTS or not callable(new.responder):
            raise VaultError("A YubiKey factor needs slot 1 or 2 and a responder")
        return _enrol_yubikey(new.responder, slot)
    raise VaultError("Unknown unlock factor")


def _unlock_sidecar_kinds() -> list[tuple[str, str, Any]]:
    """``(name, payload binding key, upgrade_envelope_context)`` for every local unlock sidecar."""
    from .face_unlock import upgrade_envelope_context as upgrade_face
    from .fido_unlock import upgrade_envelope_context as upgrade_fido
    from .hello_unlock import upgrade_envelope_context as upgrade_hello
    return [("face", "face_binding", upgrade_face), ("fido", "fido_binding", upgrade_fido),
            ("hello", "hello_binding", upgrade_hello)]


def unlock_context_for_header(header: dict[str, Any]) -> str:
    """Hex digest that local unlock sidecars (Hello/camera) bind to.

    It is stable across ordinary saves, and changes when the master password,
    the key generation or the vault format changes, so a stale sidecar is
    refused before any native prompt is shown.  Adding or removing a key-file /
    YubiKey factor (v3 <-> v4) does not change it: v4 uses the v3 identity.
    """
    if _has_wrapped_key(header):
        body = _v3_identity(header)
        body["kdf"] = header.get("kdf", {})
        body["cipher"] = {"name": header["cipher"]["name"]}
        return hashlib.sha256(UNLOCK_CONTEXT_PREFIX + _canonical_json(body)).hexdigest()
    return hashlib.sha256(_aad(header)).hexdigest()


def _hkdf(key_material: bytes | bytearray, info: bytes, *, salt: bytes = b"", length: int = 32) -> bytearray:
    # The buffer is passed as is: no immutable copy of the key material is made here.
    return bytearray(HKDF(algorithm=hashes.SHA256(), length=length, salt=salt or None, info=info).derive(key_material))


def _aesgcm_decrypt(key: bytes | bytearray, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytearray:
    """AES-GCM decrypt straight into a zeroable buffer (the caller zeroes it)."""
    if len(ciphertext) < 16:
        raise InvalidTag()
    cipher = _vault.AESGCM(key)
    decrypt_into = getattr(cipher, "decrypt_into", None)
    if decrypt_into is None:  # cryptography < 44: one transient immutable copy
        return bytearray(cipher.decrypt(nonce, ciphertext, aad))
    plaintext = bytearray(len(ciphertext) - 16)
    try:
        decrypt_into(nonce, ciphertext, aad, plaintext)
    except BaseException:
        _zero(plaintext)
        raise
    return plaintext


def _wrap_key(wrapping_key: bytes | bytearray, key: bytes | bytearray, aad: bytes) -> tuple[bytes, bytes]:
    if len(wrapping_key) != 32 or len(key) != 32:
        raise VaultError("Invalid key-wrapping parameters")
    nonce = os.urandom(12)
    return nonce, _vault.AESGCM(wrapping_key).encrypt(nonce, key, aad)


def _unwrap_key(wrapping_key: bytes | bytearray, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytearray:
    """Return the unwrapped key or raise InvalidTag; never partially trusts the input."""
    if len(wrapping_key) != 32 or len(nonce) != 12 or len(ciphertext) != 48:
        raise InvalidTag()
    return _aesgcm_decrypt(wrapping_key, nonce, ciphertext, aad)


def _zero(buffer: bytearray | None) -> None:
    if buffer is not None:
        buffer[:] = b"\0" * len(buffer)


def _validated_wrapper_field(wrapper: Any, name: str, size: int) -> bytes:
    if not isinstance(wrapper, dict):
        raise VaultError("Vault key wrapper is malformed")
    value = wrapper.get(name)
    if not isinstance(value, str) or len(value) > MAX_WRAPPER_FIELD_CHARS:
        raise VaultError("Vault key wrapper is malformed")
    decoded = _b64d(value)
    if len(decoded) != size:
        raise VaultError("Vault key wrapper is malformed")
    return decoded


def _master_secret(value: Any, message: str) -> tuple[SecretText, bool]:
    """Public-entry conversion of a master password: ``(secret, owned)``; owned means the caller wipes it."""
    if not isinstance(value, (str, SecretText)):
        raise VaultError(message)
    try:
        return as_secret(value)
    except ValueError:
        raise VaultError(t("vault.err.passwordTextInvalid")) from None


def _derive_key(password: str | SecretText, kdf: dict[str, Any]) -> bytearray:
    if not isinstance(password, (str, SecretText)):
        raise InvalidMasterPassword(t("vault.err.passwordEmpty"))
    try:
        secret, owned = as_secret(password)
    except ValueError:
        raise VaultError(t("vault.err.passwordTextInvalid")) from None
    try:
        if secret.char_count == 0:
            raise InvalidMasterPassword(t("vault.err.passwordEmpty"))
        if secret.char_count > MAX_MASTER_PASSWORD_LENGTH:
            raise InvalidMasterPassword(t("vault.err.passwordTooLong"))
        if kdf.get("name") != "argon2id":
            raise VaultError("Unsupported KDF")

        salt = _b64d(str(kdf.get("salt", "")))
        if len(salt) < 16:
            raise VaultError("Vault KDF salt is too short")

        try:
            time_cost = int(kdf["time_cost"])
            memory_cost = int(kdf["memory_cost_kib"])
            parallelism = int(kdf["parallelism"])
            hash_len = int(kdf["hash_len"])
            if not (1 <= time_cost <= 10):
                raise ValueError("time_cost is outside the accepted range")
            if not (MIN_KDF_MEMORY_KIB <= memory_cost <= MAX_KDF_MEMORY_KIB):
                raise ValueError("memory_cost_kib is outside the accepted range")
            if not (1 <= parallelism <= 16):
                raise ValueError("parallelism is outside the accepted range")
            if hash_len != 32:
                raise ValueError("hash_len must be 32 bytes")
            return secret_text.argon2id_raw(
                secret.buffer,
                salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
                hash_len=hash_len,
            )
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            # OverflowError: int() of an out-of-range float such as 1e400 (parsed as inf).
            raise VaultError("Invalid KDF parameters") from exc
        except RuntimeError:
            raise VaultError("Key derivation failed") from None
    finally:
        if owned:
            secret.wipe()


def _total_physical_memory_bytes() -> int | None:
    """Installed physical RAM in bytes, or None when it cannot be read."""
    try:
        if sys.platform == "win32":
            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return None
            return int(status.ullTotalPhys) or None
        total = int(os.sysconf("SC_PAGE_SIZE")) * int(os.sysconf("SC_PHYS_PAGES"))
        return total if total > 0 else None
    except (AttributeError, OSError, ValueError, TypeError):
        return None


def _low_memory_machine() -> bool:
    total = _vault._total_physical_memory_bytes()
    return total is None or total < KDF_LOW_MEMORY_RAM_BYTES


def _default_kdf() -> dict[str, Any]:
    """KDF parameters for a new password wrapper on this machine (no salt)."""
    kdf: dict[str, Any] = dict(_vault.DEFAULT_KDF)
    if _vault._low_memory_machine():
        kdf["memory_cost_kib"] = min(int(kdf["memory_cost_kib"]), LOW_MEMORY_KDF_MEMORY_KIB)
    return kdf
