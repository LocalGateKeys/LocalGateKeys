"""BIP39 recovery phrase helpers (re-exported by localvault.vault)."""
from __future__ import annotations

import hashlib
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING

from .i18n import t
from .vault_constants import BIP39_ENGLISH_SHA256, RECOVERY_KEY_INFO
from .vault_crypto import _has_wrapped_key, _hkdf
from .vault_errors import RecoveryPhraseError, VaultError

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


# Recovery phrase (BIP39 English, 24 words = 256 bits of entropy + checksum)
# --------------------------------------------------------------------------

_BIP39_WORDS: list[str] | None = None


def bip39_words() -> list[str]:
    """Load and verify the bundled BIP39 English list exactly once."""
    global _BIP39_WORDS
    if _BIP39_WORDS is None:
        source = Path(__file__).with_name("assets") / "bip39_english.txt"
        try:
            words = source.read_text(encoding="utf-8").split()
        except OSError as exc:
            raise VaultError("The recovery word list is missing from this installation") from exc
        digest = hashlib.sha256(("\n".join(words) + "\n").encode("utf-8")).hexdigest()
        if len(words) != 2048 or digest != BIP39_ENGLISH_SHA256:
            raise VaultError("The recovery word list is damaged; recovery phrases are unavailable")
        _BIP39_WORDS = words
    return _BIP39_WORDS


def phrase_from_entropy(entropy: bytes) -> str:
    if len(entropy) != 32:
        raise RecoveryPhraseError("Recovery entropy must be 256 bits")
    words = bip39_words()
    checksum = hashlib.sha256(entropy).digest()[0]  # first 8 bits for 256-bit entropy
    bits = int.from_bytes(entropy, "big") << 8 | checksum
    indices = [(bits >> (11 * (23 - position))) & 0x7FF for position in range(24)]
    return " ".join(words[index] for index in indices)


def normalize_recovery_phrase(text: str) -> list[str]:
    if not isinstance(text, str) or len(text) > 2048:
        raise RecoveryPhraseError(t("vault.err.recoveryMalformed"))
    tokens = unicodedata.normalize("NFKD", text).casefold().split()
    if len(tokens) != 24:
        raise RecoveryPhraseError(t("vault.err.recovery24Words"))
    return tokens


def entropy_from_phrase(text: str) -> bytes:
    words = bip39_words()
    lookup = {word: index for index, word in enumerate(words)}
    tokens = normalize_recovery_phrase(text)
    bits = 0
    for token in tokens:
        index = lookup.get(token)
        if index is None:
            raise RecoveryPhraseError(t("vault.err.recoveryUnknownWord"))
        bits = (bits << 11) | index
    checksum = bits & 0xFF
    entropy = (bits >> 8).to_bytes(32, "big")
    if hashlib.sha256(entropy).digest()[0] != checksum:
        raise RecoveryPhraseError(t("vault.err.recoveryChecksum"))
    return entropy


def _recovery_key(entropy: bytes, salt: bytes) -> bytearray:
    return _hkdf(entropy, RECOVERY_KEY_INFO, salt=salt)


def recovery_phrase_enrolled(path: Path) -> bool:
    """Report whether a recovery-phrase wrapper exists without decrypting anything."""
    try:
        header, _source = _vault._read_vault_header(Path(path))
    except (VaultError, OSError):
        return False
    wrappers = header.get("wrappers") if _has_wrapped_key(header) else None
    return isinstance(wrappers, dict) and isinstance(wrappers.get("recovery"), dict)
