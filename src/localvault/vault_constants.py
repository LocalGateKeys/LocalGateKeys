"""Vault format constants and limits (re-exported by localvault.vault)."""
from __future__ import annotations

import logging
import time
from typing import Any

from . import composite_key


class VaultLookup:
    """Looks a name up on localvault.vault each time it is used.

    Code moved out of vault.py reaches names that tests monkeypatch on vault (and names that
    stay in vault.py) through this, so a patched vault.<name> still takes effect there.
    """

    __slots__ = ()

    def __getattr__(self, name: str) -> Any:
        from . import vault

        return getattr(vault, name)


LEGACY_FORMAT_VERSION = 1
CATALOG_ENVELOPE_VERSION = 2  # format v2: Argon2id output used directly as the catalog key
FORMAT_VERSION = 3  # format v3: random data key wrapped by an Argon2id-derived KEK
# Format v4: v3 plus key-file / YubiKey factors in the password wrapper (docs/formats/COMPOSITE_KEY_V1.md
# §5).  Written only while a factor is set; every AAD keeps the literal v3 identity.
VERSION_V4 = 4
SUPPORTED_FORMAT_VERSIONS = (LEGACY_FORMAT_VERSION, CATALOG_ENVELOPE_VERSION, FORMAT_VERSION, VERSION_V4)
# Versions with a random data key behind wrappers (same catalog, wrapper and unlock-context encodings).
WRAPPED_KEY_VERSIONS = (FORMAT_VERSION, VERSION_V4)
FORMAT_V2_IDENTIFIER = "localgatekeys-vault-v2"
FORMAT_V3_IDENTIFIER = "localgatekeys-vault-v3"
FORMAT_V4 = "localgatekeys-vault-v4"
MAX_PASSWORD_WRAPPER_FIELDS_V4 = 3  # nonce, ciphertext, factors
MAX_FACTORS = len(composite_key.KINDS)
LEGACY_CATALOG_IDENTIFIER = "localgatekeys-credentials-v1"
AAD_PREFIX = b"localvault-prototype|vault|v1|"
AAD_PREFIX_V2 = b"localgatekeys|vault|v2|"
AAD_PREFIX_V3 = b"localgatekeys|vault|v3|"
WRAPPER_AAD_PREFIX = b"localgatekeys|vault-key-wrapper|v3|"
UNLOCK_CONTEXT_PREFIX = b"localgatekeys|unlock-context|v3|"
ROLLBACK_ANCHOR_INFO = b"localgatekeys|rollback-anchor|v1"
# HKDF info of the key behind BaseVaultSession.site_pair_id (phishing-shield "same account" ids).
SITE_PAIR_INFO = b"localgatekeys|site-pair|v1"
RECOVERY_KEY_INFO = b"localgatekeys|recovery-key|v1"
ROLLBACK_ANCHOR_SCHEME = "hkdf-hmac-sha256-v1"
# Recorded inside the encrypted payload of v3 vaults: an anchor must exist.
ANCHOR_REQUIRED_KEY = "rollback_anchor_required"
RECOVERY_WRAPPER_KIND = "bip39-english-24"
BIP39_ENGLISH_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
# 256 MiB since 2026-10-30 (was 64 MiB).  The vault, ``.lgk``, ``.lgkfull`` and
# selective-transfer files copy this default; their only readers are Windows and
# the Mac (``FullBackupV2.KDF.isAccepted`` / ``DesktopVaultFile``), both of which
# accept 8-512 MiB.  Phone backup, sync keyring, share and the phone app-password
# KDFs are separate fixed formats and do not follow it.
DEFAULT_KDF = {
    "name": "argon2id",
    "time_cost": 3,
    "memory_cost_kib": 262144,
    "parallelism": 4,
    "hash_len": 32,
}
# Machines with less physical RAM keep the previous 64 MiB for new vaults and are
# never upgraded on unlock (an unknown RAM size counts as low).
KDF_LOW_MEMORY_RAM_BYTES = 4 * 1024 ** 3
LOW_MEMORY_KDF_MEMORY_KIB = 64 * 1024
# Encrypted-payload preference written by a KDF upgrade while Hello/camera were
# bound: the unlock context the sidecars had before it, so a crash between the
# vault publish and the sidecar rewrite is repaired at the next password unlock.
KDF_UPGRADE_CONTEXT_PREF = "kdf_upgrade_previous_context"

MIN_KDF_MEMORY_KIB = 8 * 1024
MAX_KDF_MEMORY_KIB = 512 * 1024
MAX_MASTER_PASSWORD_LENGTH = 4096
MAX_VAULT_BYTES = 24 * 1024 * 1024
MAX_WRAPPER_FIELD_CHARS = 512
MAX_WRAPPERS = 4
VAULT_MIGRATION_JOURNAL_VERSION = 2
MIGRATION_OPERATIONS = ("catalog-v1-to-v2", "envelope-v2-to-v3", "kdf-upgrade")

# Master-password throttling: the first five attempts are free; afterwards the
# wait doubles from two seconds up to one minute until a success resets it.
THROTTLE_FREE_ATTEMPTS = 5
THROTTLE_BASE_SECONDS = 2.0
THROTTLE_MAX_SECONDS = 60.0
THROTTLE_FAIL_CLOSED_FAILURES = 10
# v3 header field (authenticated through the catalog AAD) naming the unlock-throttle key in use at
# this vault's location, so a deleted, replaced or downgraded throttle key fails closed (R-8).
THROTTLE_BINDING_FIELD = "throttle_binding"

_LOG = logging.getLogger("localvault.vault")
_monotonic = time.monotonic  # patched by tests with a fake clock


_CLOCK_SLACK_SECONDS = 2 * 86400
# A stored time may run ahead of this computer's clock by at most this much when it moves the clock
# anchor forward (W-L12): a synced record from a peer whose clock is far in the future cannot lift
# the anchor (and so switch off the clock-jump guard) beyond local time plus one day.
_CLOCK_FUTURE_SKEW_SECONDS = 86400
