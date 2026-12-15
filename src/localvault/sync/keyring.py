"""Password- and device-wrapped group keyring for LocalGateKeys device sync.

The keyring is the file in the user's cloud folder that holds the sync group key
``G`` wrapped by the sync password and by every member device's key.  The iOS app
implements it byte-for-byte, so every rule below is part of the format.

Format rules (version 2; version 1 is still read)
-------------------------------------------------
* JSON shape (exactly these fields at every level)::

    {"format":2,"group_id","epoch",
     "kdf":{"name":"argon2id","salt","memory_kib":131072,"iterations":4,"parallelism":4},
     "password_wrap":{"nonce","ct"},
     "device_wraps":{device_id:{"eph","nonce","ct"}},
     "members":[{"device_id","name_ct","exchange_public","signing_public","signing_proof","added_at"}],
     "prev_mac":null|base64,"mac":base64}

  Format 1 is the same without ``signing_public`` and ``signing_proof`` in a member.  A
  format-1 keyring is read and accepted exactly as before; every write (create, join,
  attach, rotate) produces format 2, and a join or attach to a format-1 keyring lists the
  existing members with ``signing_public`` and ``signing_proof`` null.
* Member signing key (format 2, audit R-4): ``signing_public`` is the member's raw 32-byte
  Ed25519 view-signing key (``DeviceIdentity.signing_public_key``) and ``signing_proof`` the
  member's own Ed25519 signature (64 raw bytes) over ``b"localgatekeys|sync|keyring-member|v2|"
  + group_id + b"|" + device_id + b"|" + exchange_public + b"|" + signing_public`` (both keys as
  the base64 text of the entry), so a member entry names only a key its device holds.  Both are
  null (a member carried over from format 1, which never added its key) or both set; the
  structure check verifies every proof (``bad-member-proof``).  A device adds its own key when
  it creates, joins or attaches; a rotation carries every member's key and proof unchanged.
  Like the rest of the body they are covered by ``mac``.  The folder transport verifies a
  member's view signatures against this key first (``member_signing_keys``).

* Share groups (sub-plan 07, shared collections): a format-2 keyring MAY carry two more
  top-level fields, always together (a keyring with only one of them is ``bad-fields``; a
  format-1 keyring with them is ``bad-fields``)::

    "metadata":{"kind":"share","collection_id","name_ct","shared_mode","owner","owner_key"},
    "owner_sig":{"members":[device_id, ...],"sig"}

  ``kind`` is ``"share"``; ``collection_id`` a canonical lowercase UUID string; ``shared_mode``
  ``"read"`` or ``"edit"``; ``owner`` the device id of the member that created the group and
  ``owner_key`` its raw 32-byte Ed25519 key (``signing_public``), which must equal that member's
  ``signing_public`` in ``members``: the owner is always listed.  ``name_ct`` is the collection
  name (1..100 characters, no outer whitespace, so 1..400 UTF-8 bytes) encrypted under ``G``
  exactly like a member name: ``share_name_key = HKDF(SHA256, 32, salt=group_id utf-8,
  info=b"localgatekeys|sync|share-name|v1|" + str(epoch)).derive(G)``, ``name_ct`` =
  base64(nonce (12) || AES-256-GCM(share_name_key).encrypt(nonce, name utf-8, AAD =
  ``b"lgk-keyring-share-name-v1|" + group_id + b"|" + str(epoch) + b"|" + collection_id``)),
  29..428 raw bytes.  Nothing in the folder names the collection in clear.

  ``owner_sig`` is the owner's authority over the group (members hold ``G`` too, so the MAC
  alone cannot stop a member).  ``members`` is the sorted, duplicate-free list of approved
  member ids (the owner among them, each listed in ``members`` with a ``signing_public``);
  ``sig`` the owner's Ed25519 signature (64 bytes) over
  ``b"localgatekeys|sync|share-owner|v1|" + canonical_json({"group_id","epoch","metadata",
  "members":[{"device_id","exchange_public","signing_public"} of each approved member, in
  id order]})``.  The structure check verifies it (``bad-owner``, ``bad-owner-sig``), so a
  share keyring whose metadata, epoch or approved roster was changed by anyone but the owner
  is refused everywhere.  Only the owner rotates a share keyring (``not-owner``) and every
  rotation re-encrypts ``name_ct`` and signs the remaining members; a password join carries
  both fields unchanged, so the new member is listed but not approved until the owner signs
  again (``owner_approve_members``).  Both fields are covered by ``mac`` as well.  A keyring
  without them (every personal group, every keyring written before them) reads as before.
  Random draws: ``create_group`` and ``rotate`` draw the name nonce (12) after every draw of
  the body.

* Share v2 (format 3, ``docs/superpowers/specs/2026-11-12-collections-crypto-gating.md``): a share
  keyring whose item views are sealed with a content key ``C`` that only approved members can open.
  Format 3 is a format-2 share keyring (both share fields required) plus one top-level field::

    "content":{"commit","wraps":{device_id:{"eph","nonce","ct"}}}

  ``C`` is 32 random bytes per epoch; the share's views are sealed with ``GroupKey(group_id, epoch, C)``
  (``open_content_key``) instead of ``G``, so the share password (which opens ``G``) opens no item.
  ``commit`` = SHA256(``b"localgatekeys|sync|share-content|v1|" + group_id + b"|" + str(epoch) + b"|" + C``).
  A content wrap is a device wrap of ``C`` with its own labels: key = HKDF(SHA256, 32, salt=group_id utf-8,
  info=``b"localgatekeys|sync|content-wrap|v1|" + device_id``) over X25519(eph, member exchange key),
  AAD = ``b"lgk-keyring-content-wrap-v1|" + group_id + b"|" + str(epoch) + b"|" + device_id``.  The
  ``wraps`` keys are exactly ``owner_sig.members`` (``bad-content``), and ``owner_sig.sig`` signs
  ``b"localgatekeys|sync|share-owner|v2|" + canonical_json({"group_id","epoch","metadata","members",
  "content","kdf","password_wrap","device_wraps","prev_mac"})`` (``members`` the roster as in v1;
  ``kdf``, ``password_wrap``, ``content`` and ``prev_mac``, null or base64, exactly as in the keyring;
  ``device_wraps`` the keyring's device wraps of the approved members only, keyed by device id), so only
  the owner adds, drops or swaps a content wrap, and the owner's signature commits to ``G`` itself: an
  approved member's device wrap, the password wrap and the chain MAC all open or check only with the
  ``G`` the owner wrapped (audit 2026-11-12 F-01: before, a removed member holding the old ``G`` could
  reuse the owner's epoch + 1 signature over wraps of a ``G`` it picked).  A password join changes none
  of the signed fields (it appends a pending member and its wrap), so it keeps the signature valid.
  Writers set ``prev_mac`` before signing (null at create; the chain MAC at a rotation).  A format-3
  keyring without the share
  fields, or a format-2 one with ``content``, is ``bad-fields``; a format above 3 is ``newer-format``
  (the app says "update the app").  Joining keeps format 3 and adds no content wrap (the joiner is
  pending); ``owner_approve_members`` wraps ``C`` to each newly approved member (id order, eph 32 +
  nonce 12 each); ``rotate`` of a format-3 keyring (or with ``upgrade=True`` of a format-2 share,
  ``upgrade_share_keyring``) draws like a format-2 share rotation, then ``C`` (32), then one content
  wrap per approved member in id order; the approved members are the previous ones minus the removed.
  ``create_group`` with share metadata writes format 3 (``share_format=2`` only for the legacy vectors)
  and draws ``C`` and the owner's content wrap after the share-name nonce.

* Canonical JSON is ``localvault.updates.canonical_json``; base64 is standard with
  padding, decoded strictly (see ``group.py``); non-finite numbers are rejected.
  Identifiers (``group_id`` and every ``device_id``) are ASCII ``[A-Za-z0-9._:-]``,
  1..128 chars.  ``epoch`` starts at 1.  ``members`` has 1..16 entries with unique
  ``device_id``; ``added_at`` is an int in 0..2**53-1; ``exchange_public`` is a raw
  32-byte X25519 key; ``name_ct`` is the encrypted device name (below), 29..92 raw bytes.
* KDF (fixed for format 1): Argon2id, memory 131072 KiB, iterations 4, parallelism 4,
  16-byte random salt, 32-byte output, password encoded as UTF-8.  A keyring whose
  ``kdf`` differs in any field is rejected.
* Password wrap: AES-256-GCM, key = Argon2id(password), 12 random nonce bytes,
  plaintext ``G`` (32 bytes), ``ct`` = ciphertext || 16-byte tag (48 bytes), AAD =
  ``b"lgk-keyring-password-wrap-v1|" + group_id + b"|" + str(epoch)``.
* Device wrap: ephemeral X25519 key pair, ``shared = X25519(eph_private,
  member.exchange_public)``, key = ``HKDF(SHA256, length=32, salt=group_id utf-8,
  info=b"localgatekeys|sync|device-wrap|v1|" + device_id)``, AES-256-GCM over ``G``
  with AAD = ``b"lgk-keyring-device-wrap-v1|" + group_id + b"|" + str(epoch) + b"|" +
  device_id``.  ``eph`` is the raw 32-byte ephemeral public key.
* Member name: the device's name (plaintext 1..64 UTF-8 bytes, checked before
  encrypting) is never stored in clear.  ``name_key = HKDF(SHA256, length=32,
  salt=group_id utf-8, info=b"localgatekeys|sync|member-name|v1|" + str(epoch)).derive(G)``;
  ``name_ct`` = base64(nonce (12 random bytes) || AES-256-GCM(name_key).encrypt(nonce,
  name utf-8, AAD = ``b"lgk-keyring-member-name-v1|" + group_id + b"|" + str(epoch) + b"|" +
  device_id``)), so 12 + 1..64 + 16 = 29..92 raw bytes.  The structure check validates only
  the base64 and that length (``bad-name`` otherwise); names are decrypted
  (``member_names``) only from a keyring the caller has already accepted.  A name that fails
  to decrypt (or is not 1..64 bytes of UTF-8) reads as ``None``: the UI shows "Unnamed
  device" and the folder run reports ``bad-name`` without stopping.  Every rotation
  re-encrypts all remaining names under the new epoch's key (a name that cannot be read is
  re-encrypted as "Unnamed device").  The default name of a Windows device is the generic
  ``DEFAULT_DEVICE_NAME_PC`` ("Windows PC"), not its host name.
* Random draw order (deterministic test vectors replace ``os.urandom`` with one stream):
  ``create_group`` draws G (32), the KDF salt (16), the password-wrap nonce (12), then per
  member in member order the device wrap (ephemeral X25519 private key 32, wrap nonce 12)
  followed by that member's name nonce (12).  ``join_with_password`` draws the new
  member's ephemeral key (32), wrap nonce (12) and name nonce (12).  ``rotate`` draws like
  ``create_group`` (new G, salt, password nonce, then wrap + name nonce per remaining
  member in member order).  ``create_for_existing_group`` draws like ``create_group``
  without G (salt, password nonce, wrap, name nonce); ``attach_with_password`` like
  ``join_with_password``, and so does ``rejoin_with_password`` (a device that left and comes back
  with its kept identity: its own entry is rewritten in place, no second entry is added).
* Sync password: at least 12 characters and ``estimate_strength(pw).score >= 3``.

Trust model
-----------
There is NO writer signature: anyone with cloud-folder access could produce one.
The keyring is authenticated by knowledge of ``G``.

* ``mac_key(G, e)`` = ``HKDF(SHA256, 32, salt=group_id utf-8,
  info=b"localgatekeys|sync|keyring-mac|v1|" + str(e)).derive(G)``.
  ``mac`` = HMAC-SHA256(mac_key(G, epoch), canonical_json(keyring without "mac"));
  it therefore covers ``prev_mac``.
  ``prev_mac`` (``null`` at epoch 1, and in the first keyring of a group that existed
  before it had one, at any epoch) = HMAC-SHA256(mac_key(G_e, e), b"rotate|" +
  group_id + b"|" + str(e+1) + b"|" + lowercase-hex(SHA256(mac_key(G_{e+1}, e+1))))
  with e = epoch - 1: the previous key commits to the new MAC key, independent of the
  body, so a later join (which rewrites members, wraps and ``mac`` but keeps
  ``prev_mac``) does not break the chain for a device that missed the rotation.
* Each device stores a trusted ``(group_id, epoch, G)``.  A keyring is accepted only
  if ``group_id`` matches and either: epoch == stored epoch and ``mac`` verifies
  under the stored ``G``; or epoch == stored epoch + 1, ``prev_mac`` verifies under
  the device's wrap opens the new ``G``, ``prev_mac`` verifies under the stored ``G``
  against the commitment computed from that new ``G``, and ``mac`` verifies under the
  new ``G``.  An older epoch is a rollback, a larger jump is a missed rotation
  (re-join with the sync password); a bad MAC is "tampered".
* Joining with the password: unwrap ``G`` from the password wrap, require ``mac`` to
  verify under ``G``, add the member and its device wrap, recompute ``mac``.
* A Wi-Fi-only group (``G`` delivered by QR enrollment, no keyring) adds a cloud folder
  with ``create_for_existing_group``: a first keyring for the stored ``(group_id, epoch,
  G)`` with ``prev_mac`` null.  Its other devices ``attach_with_password``: like a join,
  but the password must open exactly the stored ``G`` at the stored group id and epoch, and
  the device keeps its identity.  The chain rule is unchanged: a keyring at the trusted
  epoch + 1 still needs a valid ``prev_mac``, so a null one there is "tampered".
* Every rotation (removing a device, changing the password) is ``rotate``: new ``G``,
  epoch + 1, new salt, a NEW sync password (reusing the current one is rejected by
  trying to open the current password wrap with it), wraps for the remaining members.  A
  removed participant who knew the old password or old ``G`` cannot open the new
  epoch.
* Residual risk: a device that was offline during a removal accepts the first valid
  epoch + 1 keyring it sees; a removed device that still has cloud access and the old
  ``G`` can race the genuine rotation.  Users removing a lost device should also sign
  it out of the cloud account.  A share v2 keyring (format 3) closes this: its owner
  signature binds the new ``G`` (above), so only the owner makes an acceptable epoch + 1
  keyring.  Personal groups and share v1 keyrings (format 2, whose owner signature does
  not cover the wraps; a removal upgrades a share to v2) keep the race.

Canonical JSON (must be byte-identical on iOS)
----------------------------------------------
Python ``json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
allow_nan=False)`` encoded as UTF-8: no whitespace; object keys sorted by Unicode code
point; strings escape only the double quote and the backslash (each preceded by a
backslash), the short forms backslash-b, -f, -n, -r, -t, and every other C0 control
character as backslash-u00xx with lowercase hex; nothing else is escaped (slash, DEL
and all non-ASCII are emitted literally as UTF-8).  Integers are plain decimal.  Object keys sort by
Unicode code point (equivalently by UTF-8 bytes), NOT by UTF-16 code unit, so the key U+FF5A sorts
before the key U+1F511.  Floats are Python ``repr(float)``: the shortest decimal that round-trips,
lowercase ``e`` with a signed two-digit-minimum exponent when the exponent is below -4 or at least 16
(``1e-07``, ``1e+16``, ``1.5e+300``), plain positional notation otherwise (``0.1``, ``100.0``,
``123456789012345.0``), always with a ``.0`` or an exponent, and ``-0.0`` keeps its sign.  NaN and the
infinities are rejected.  A float is never equal to an int on the wire (``100.0`` is not ``100``).
Digests of canonical JSON (``conflict_copy_id``, item ranking, the vector ``canonical_sha256`` values)
hash exactly these bytes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from typing import Any, cast

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from localvault.password_tools import estimate_strength, scrubbed_copies
from localvault.secret_text import SecretText, argon2id_raw, as_secret, scrub_text
from localvault.sync.engine import is_valid_id
from localvault.sync.group import GroupKey
from localvault.sync.pairing import DeviceIdentity
from localvault.updates import canonical_json

FORMAT = 2
#: Keyring formats this version reads (format 1 has no member signing keys; format 3 is a share v2 keyring).
READ_FORMATS = (1, 2, 3)
#: The keyring format of a share v2 keyring (item views sealed with the content key).
SHARE_FORMAT = 3
#: The share keyring formats ``create_group`` writes (2: share v1, legacy vectors only).
_SHARE_FORMATS = (2, SHARE_FORMAT)
KDF_NAME = "argon2id"
KDF_MEMORY_KIB = 131072
KDF_ITERATIONS = 4
KDF_PARALLELISM = 4
KDF_SALT_LEN = 16
MAX_MEMBERS = 16
MAX_KEYRING_BYTES = 256 * 1024
MIN_PASSWORD_LEN = 12
MIN_PASSWORD_SCORE = 3
MAX_NAME_LEN = 64
#: The name a Windows device gives itself in the keyring (no host name: it would leak to the cloud).
DEFAULT_DEVICE_NAME_PC = "Windows PC"
#: Re-encrypted in place of a name that cannot be read when rotating.
UNNAMED_DEVICE = "Unnamed device"

PASSWORD_AAD = b"lgk-keyring-password-wrap-v1|"
DEVICE_AAD = b"lgk-keyring-device-wrap-v1|"
DEVICE_INFO = b"localgatekeys|sync|device-wrap|v1|"
MAC_INFO = b"localgatekeys|sync|keyring-mac|v1|"
NAME_AAD = b"lgk-keyring-member-name-v1|"
NAME_INFO = b"localgatekeys|sync|member-name|v1|"
MEMBER_PROOF_LABEL = b"localgatekeys|sync|keyring-member|v2|"

_MAX_INT = 2**53 - 1
_NONCE_LEN = 12
_KEY_LEN = 32
_WRAP_CT_LEN = _KEY_LEN + 16
_MAC_LEN = 32
_TAG_LEN = 16
_NAME_CT_MIN = _NONCE_LEN + 1 + _TAG_LEN
_NAME_CT_MAX = _NONCE_LEN + MAX_NAME_LEN + _TAG_LEN

_TOP_FIELDS = frozenset(
    {"format", "group_id", "epoch", "kdf", "password_wrap", "device_wraps", "members", "prev_mac", "mac"}
)
_SHARE_TOP_FIELDS = frozenset({"metadata", "owner_sig"})
_KDF_FIELDS = frozenset({"name", "salt", "memory_kib", "iterations", "parallelism"})
_METADATA_FIELDS = frozenset({"kind", "collection_id", "name_ct", "shared_mode", "owner", "owner_key"})
_SHARE_SPEC_FIELDS = frozenset({"kind", "collection_id", "name", "shared_mode"})
_OWNER_SIG_FIELDS = frozenset({"members", "sig"})
SHARE_NAME_AAD = b"lgk-keyring-share-name-v1|"
SHARE_NAME_INFO = b"localgatekeys|sync|share-name|v1|"
OWNER_SIG_LABEL = b"localgatekeys|sync|share-owner|v1|"
OWNER_SIG_LABEL_V2 = b"localgatekeys|sync|share-owner|v2|"
CONTENT_AAD = b"lgk-keyring-content-wrap-v1|"
CONTENT_INFO = b"localgatekeys|sync|content-wrap|v1|"
CONTENT_COMMIT_LABEL = b"localgatekeys|sync|share-content|v1|"
_CONTENT_FIELDS = frozenset({"commit", "wraps"})
#: ``metadata.kind`` of a shared-collection keyring.
SHARE_KIND = "share"
#: Allowed ``metadata.shared_mode`` values: members only read, or members may edit.
SHARED_MODES = ("read", "edit")
MAX_SHARE_NAME_LEN = 100
_SHARE_NAME_CT_MIN = 12 + 1 + 16
_SHARE_NAME_CT_MAX = 12 + 4 * MAX_SHARE_NAME_LEN + 16
_PW_WRAP_FIELDS = frozenset({"nonce", "ct"})
_DEV_WRAP_FIELDS = frozenset({"eph", "nonce", "ct"})
_MEMBER_FIELDS_V1 = frozenset({"device_id", "name_ct", "exchange_public", "added_at"})
_MEMBER_FIELDS = _MEMBER_FIELDS_V1 | {"signing_public", "signing_proof"}
_PROOF_LEN = 64

# (memory_kib, iterations, parallelism); tests substitute a cheap profile.
_PRODUCTION_KDF = (KDF_MEMORY_KIB, KDF_ITERATIONS, KDF_PARALLELISM)


# Test-vector hook (``_rand``): a ``Callable[[int], bytes]`` replacing ``os.urandom`` for every
# random value a keyring operation draws (group key, salts, nonces, ephemeral X25519 keys).
# Only ``scripts/make_sync_vectors.py`` passes it; production code never does
# (``tests/test_sync_vectors.py`` scans the source tree for that).
RandomSource = Callable[[int], bytes]


class KeyringError(ValueError):
    """A keyring is malformed, fails authentication, or an operation is not allowed."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class WeakSyncPassword(ValueError):
    """The sync password is too short or too guessable."""


def _random(rand: RandomSource | None, n: int) -> bytes:
    raw = (rand or os.urandom)(n)
    if not isinstance(raw, bytes) or len(raw) != n:
        raise KeyringError("bad-random", f"random source must return exactly {n} bytes")
    return raw


def _profile(override: tuple[int, int, int] | None) -> tuple[int, int, int]:
    if override is None:
        return _PRODUCTION_KDF
    mem, its, par = override
    return int(mem), int(its), int(par)


def password_length(password: str | SecretText) -> int:
    """The characters (Unicode code points) of a sync or share password."""
    return password.char_count if isinstance(password, SecretText) else len(password)


def password_score(password: str | SecretText) -> int:
    """The 0-4 ``estimate_strength`` score of a sync or share password.

    The estimator works on text: a ``SecretText`` (it stays the caller's) is decoded into one private ``str``,
    and that copy and every copy the estimator derives from it are overwritten before this returns
    (``scrubbed_copies``, as for the master password's strength line).
    """
    if not isinstance(password, SecretText):
        return estimate_strength(password).score
    try:
        text = password.buffer.decode("utf-8")
    except UnicodeDecodeError:
        raise WeakSyncPassword("sync password must be text") from None  # the decoder's error carries bytes
    try:
        with scrubbed_copies():
            return estimate_strength(text).score
    finally:
        scrub_text(text)


def _check_password(password: object) -> str | SecretText:
    if not isinstance(password, (str, SecretText)):
        raise WeakSyncPassword("sync password must be text")
    if password_length(password) < MIN_PASSWORD_LEN or password_score(password) < MIN_PASSWORD_SCORE:
        raise WeakSyncPassword("sync password is too short or too easy to guess")
    return password


def _argon2(password: str | SecretText, salt: bytes, profile: tuple[int, int, int]) -> bytearray:
    """Argon2id (version 0x13) of the password's UTF-8 bytes exactly as typed: no Unicode normalisation.

    A ``SecretText`` is hashed in place (it stays the caller's to wipe); a ``str`` is copied into a wipeable
    buffer that is wiped before return.  The key comes back as a new ``bytearray`` that the caller owns and
    wipes (``_wipe_key``) once the one operation that needs it is done.
    """
    mem, its, par = profile
    secret, owned = as_secret(password)
    try:
        return argon2id_raw(secret.buffer, salt, time_cost=its, memory_cost=mem, parallelism=par,
                            hash_len=_KEY_LEN)
    finally:
        if owned:
            secret.wipe()


def _wipe_key(key: bytearray) -> None:
    """Overwrite a derived key in place (best effort: copies made by libraries are out of reach)."""
    key[:] = bytes(len(key))


def _password_cipher(key: bytearray) -> AESGCM:
    """The AES-256-GCM cipher for a password-derived *key*; a wiped (all-zero) or wrong-size key is refused.

    Argon2id gives an all-zero 32-byte output with probability 2**-256, so a zero key can only be a buffer
    that was already wiped: using it would wrap ``G`` under a known key, so it fails closed.
    """
    if not isinstance(key, bytearray) or len(key) != _KEY_LEN or hmac.compare_digest(key, bytes(_KEY_LEN)):
        raise KeyringError("wiped-key", "the password key is no longer available")
    return AESGCM(key)


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d_any(value: object, what: str) -> bytes:
    if not isinstance(value, str):
        raise KeyringError("bad-base64", what)
    try:
        raw = base64.b64decode(value, validate=True)
        if base64.b64encode(raw).decode("ascii") != value:
            raise ValueError("non-canonical base64")
    except (binascii.Error, ValueError) as exc:
        raise KeyringError("bad-base64", what) from exc
    return raw


def _b64d(value: object, length: int, what: str) -> bytes:
    raw = _b64d_any(value, what)
    if len(raw) != length:
        raise KeyringError("bad-length", what)
    return raw


def _is_int(value: object, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= _MAX_INT


def _password_aad(group_id: str, epoch: int) -> bytes:
    return PASSWORD_AAD + group_id.encode("ascii") + b"|" + str(epoch).encode("ascii")


def _device_aad(group_id: str, epoch: int, device_id: str) -> bytes:
    return (
        DEVICE_AAD + group_id.encode("ascii") + b"|" + str(epoch).encode("ascii") + b"|" + device_id.encode("ascii")
    )


def _device_key(shared: bytes, group_id: str, device_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=group_id.encode("utf-8"),
        info=DEVICE_INFO + device_id.encode("ascii"),
    ).derive(shared)


def _wrap_password(
    gk: GroupKey, password: str | SecretText, salt: bytes, profile: tuple[int, int, int],
    rand: RandomSource | None = None
) -> dict[str, Any]:
    nonce = _random(rand, _NONCE_LEN)
    key = _argon2(password, salt, profile)
    try:
        ct = _password_cipher(key).encrypt(nonce, gk.key, _password_aad(gk.group_id, gk.epoch))
    finally:
        _wipe_key(key)
    return {"nonce": _b64e(nonce), "ct": _b64e(ct)}


def _wrap_device(
    gk: GroupKey, device_id: str, exchange_public: bytes, rand: RandomSource | None = None, *,
    info: bytes = DEVICE_INFO, aad_label: bytes = DEVICE_AAD,
) -> dict[str, Any]:
    """Wrap ``gk.key`` to *device_id*'s X25519 key (the device wrap of ``G``; with the content labels, of ``C``)."""
    if rand is None:
        eph = x25519.X25519PrivateKey.generate()
    else:
        eph = x25519.X25519PrivateKey.from_private_bytes(_random(rand, 32))
    try:
        shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(exchange_public))
    except ValueError as exc:
        raise KeyringError("bad-member-key", "exchange key unusable") from exc
    nonce = _random(rand, _NONCE_LEN)
    key = HKDF(algorithm=hashes.SHA256(), length=_KEY_LEN, salt=gk.group_id.encode("utf-8"),
               info=info + device_id.encode("ascii")).derive(shared)
    aad = aad_label + gk.group_id.encode("ascii") + b"|" + str(gk.epoch).encode("ascii") + b"|" + device_id.encode("ascii")
    ct = AESGCM(key).encrypt(nonce, gk.key, aad)
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"eph": _b64e(eph_pub), "nonce": _b64e(nonce), "ct": _b64e(ct)}


def _wrap_content(ck: GroupKey, device_id: str, exchange_public: str, rand: RandomSource | None = None) -> dict[str, Any]:
    """The content wrap of ``C`` (*ck*) for *device_id* (share v2, module docstring)."""
    return _wrap_device(ck, device_id, _b64d(exchange_public, 32, "exchange_public"), rand,
                        info=CONTENT_INFO, aad_label=CONTENT_AAD)


def _content_commit(ck: GroupKey) -> bytes:
    """``content.commit``: SHA-256 over the label, group id, epoch and ``C``."""
    return hashlib.sha256(CONTENT_COMMIT_LABEL + ck.group_id.encode("ascii") + b"|"
                          + str(ck.epoch).encode("ascii") + b"|" + ck.key).digest()


def _check_content_shape(content: object) -> None:
    c = _fields(content, _CONTENT_FIELDS, "content fields")
    _b64d(c["commit"], 32, "content commit")
    wraps = c["wraps"]
    if not isinstance(wraps, dict):
        raise KeyringError("bad-content", "content wraps must be an object")
    for device_id, wrap in wraps.items():
        if not is_valid_id(device_id):
            raise KeyringError("bad-content", "content wrap device id")
        w = _fields(wrap, _DEV_WRAP_FIELDS, "content wrap fields")
        _b64d(w["eph"], 32, "content wrap eph")
        _b64d(w["nonce"], _NONCE_LEN, "content wrap nonce")
        _b64d(w["ct"], _WRAP_CT_LEN, "content wrap ct")


def share_version(keyring: Mapping[str, Any]) -> int | None:
    """1 for a share v1 keyring (items sealed with ``G``), 2 for share v2 (format 3), None for a personal one.

    Call it only on a keyring that passed the structure check.
    """
    if "metadata" not in keyring:
        return None
    return 2 if keyring["format"] == SHARE_FORMAT else 1


def open_content_key(keyring: Mapping[str, Any], identity: DeviceIdentity) -> GroupKey | None:
    """``GroupKey(group_id, epoch, C)`` of share v2 *keyring* from this device's content wrap.

    None when the owner has not wrapped ``C`` for this device (not approved yet).  Raises
    ``KeyringError``: ``not-share-v2`` for any other keyring, ``content-key`` when the wrap does not
    open or opens a key other than the committed one.  Call it only on an accepted keyring.
    """
    if keyring.get("format") != SHARE_FORMAT or "content" not in keyring:
        raise KeyringError("not-share-v2", "this keyring has no content key")
    _member(keyring, identity)
    wrap = keyring["content"]["wraps"].get(identity.device_id)
    if wrap is None:
        return None
    group_id, epoch = keyring["group_id"], keyring["epoch"]
    try:
        shared = identity.exchange_key.exchange(x25519.X25519PublicKey.from_public_bytes(_b64d(wrap["eph"], 32, "eph")))
        key = HKDF(algorithm=hashes.SHA256(), length=_KEY_LEN, salt=group_id.encode("utf-8"),
                   info=CONTENT_INFO + identity.device_id.encode("ascii")).derive(shared)
        aad = (CONTENT_AAD + group_id.encode("ascii") + b"|" + str(epoch).encode("ascii") + b"|"
               + identity.device_id.encode("ascii"))
        plain = AESGCM(key).decrypt(_b64d(wrap["nonce"], _NONCE_LEN, "nonce"),
                                    _b64d(wrap["ct"], _WRAP_CT_LEN, "ct"), aad)
    except (InvalidTag, ValueError) as exc:
        raise KeyringError("content-key", "the content wrap cannot be opened") from exc
    ck = GroupKey(group_id, epoch, plain)
    if not hmac.compare_digest(_content_commit(ck), _b64d(keyring["content"]["commit"], 32, "content commit")):
        raise KeyringError("content-key", "the content key differs from the committed one")
    return ck


def _name_key(gk: GroupKey) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=gk.group_id.encode("utf-8"),
        info=NAME_INFO + str(gk.epoch).encode("ascii"),
    ).derive(gk.key)


def _name_aad(group_id: str, epoch: int, device_id: str) -> bytes:
    return NAME_AAD + group_id.encode("ascii") + b"|" + str(epoch).encode("ascii") + b"|" + device_id.encode("ascii")


def _seal_name(gk: GroupKey, device_id: str, name: str, rand: RandomSource | None = None) -> str:
    """``name_ct`` for *device_id* at *gk*'s epoch (*name* already checked by ``_check_name``)."""
    nonce = _random(rand, _NONCE_LEN)
    ct = AESGCM(_name_key(gk)).encrypt(nonce, name.encode("utf-8"), _name_aad(gk.group_id, gk.epoch, device_id))
    return _b64e(nonce + ct)


def _open_name(key: bytes, gk: GroupKey, device_id: object, value: object) -> str | None:
    if not isinstance(device_id, str) or not is_valid_id(device_id):
        return None
    try:
        raw = _b64d_any(value, "member name_ct")
        if not _NAME_CT_MIN <= len(raw) <= _NAME_CT_MAX:
            return None
        plain = AESGCM(key).decrypt(raw[:_NONCE_LEN], raw[_NONCE_LEN:], _name_aad(gk.group_id, gk.epoch, device_id))
        return _check_name(plain.decode("utf-8"))
    except (KeyringError, InvalidTag, UnicodeDecodeError, ValueError):
        return None


def member_names(keyring: Mapping[str, Any], gk: GroupKey) -> dict[str, str | None]:
    """Decrypt every member's name: ``{device_id: name}``, ``None`` for a name that cannot be read.

    Call it ONLY on a keyring the caller has already accepted (``accept_keyring``,
    ``create_group``, ``join_with_password``, ``rotate`` or a stored accepted copy) with that
    keyring's group key; it does not authenticate the keyring.
    """
    key = _name_key(gk)
    out: dict[str, str | None] = {}
    for m in keyring["members"]:
        out[m["device_id"]] = _open_name(key, gk, m["device_id"], m.get("name_ct"))
    return out


def _proof_message(group_id: str, device_id: str, exchange_public: str, signing_public: str) -> bytes:
    """What ``signing_proof`` signs (the two keys as the entry's base64 text)."""
    return (MEMBER_PROOF_LABEL + group_id.encode("ascii") + b"|" + device_id.encode("ascii") + b"|"
            + exchange_public.encode("ascii") + b"|" + signing_public.encode("ascii"))


def _member_entry(gk: GroupKey, member: Mapping[str, Any], rand: RandomSource | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """(member entry, device wrap) for *member* (``device_id``, ``name``, ``exchange_public``, ``added_at``,
    and either ``identity``, whose key signs a new proof, or the carried ``signing_public``/``signing_proof``).

    Draw order: the device wrap (eph 32, nonce 12), then the name nonce (12).  The proof
    (Ed25519) draws nothing.
    """
    device_id = member["device_id"]
    wrap = _wrap_device(gk, device_id, _b64d(member["exchange_public"], 32, "exchange_public"), rand)
    identity = member.get("identity")
    signing_public: str | None
    if isinstance(identity, DeviceIdentity):
        signing_public = _b64e(identity.signing_public_key)
        proof: str | None = _b64e(identity.signing_key.sign(
            _proof_message(gk.group_id, device_id, member["exchange_public"], signing_public)))
    else:
        signing_public, proof = member.get("signing_public"), member.get("signing_proof")
    entry = {
        "device_id": device_id,
        "name_ct": _seal_name(gk, device_id, member["name"], rand),
        "exchange_public": member["exchange_public"],
        "signing_public": signing_public,
        "signing_proof": proof,
        "added_at": member["added_at"],
    }
    return entry, wrap


def _new_member(identity: DeviceIdentity, name: str, now: int | None = None) -> dict[str, Any]:
    return {
        "device_id": identity.device_id,
        "name": name,
        "exchange_public": _b64e(identity.exchange_public_key),
        "identity": identity,
        "added_at": int(time.time()) if now is None else now,
    }


def _as_format2(member: Mapping[str, Any]) -> dict[str, Any]:
    """A member entry in format 2 (a format-1 entry gets null ``signing_public`` and ``signing_proof``)."""
    out = dict(member)
    out.setdefault("signing_public", None)
    out.setdefault("signing_proof", None)
    return out


def member_signing_keys(keyring: Mapping[str, Any]) -> dict[str, str]:
    """``{device_id: base64 Ed25519 key}`` of every member whose entry lists its view-signing key.

    Call it only on a keyring the caller has already accepted; the structure check
    (``verify_keyring_structure``) verified each listed key's ``signing_proof``.
    Members without a key (format 1, or carried over from it) are absent.
    """
    out: dict[str, str] = {}
    for m in keyring.get("members", ()):
        key = m.get("signing_public") if isinstance(m, Mapping) else None
        if isinstance(key, str) and isinstance(m.get("device_id"), str):
            out[m["device_id"]] = key
    return out


def _check_name(name: object) -> str:
    if not isinstance(name, str):
        raise KeyringError("bad-name", "device name must be text")
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise KeyringError("bad-name", "device name is not encodable") from exc
    if not 1 <= size <= MAX_NAME_LEN:
        raise KeyringError("bad-name", "device name must be 1..64 UTF-8 bytes")
    return name


def _check_identity(identity: DeviceIdentity) -> None:
    if not is_valid_id(identity.device_id):
        raise KeyringError("bad-device-id", "device id must be ASCII [A-Za-z0-9._:-], 1..128 chars")


def _mac_key(key: bytes, group_id: str, epoch: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=group_id.encode("utf-8"),
        info=MAC_INFO + str(epoch).encode("ascii"),
    ).derive(key)


def _mac(key: bytes, group_id: str, epoch: int, ring: Mapping[str, Any]) -> bytes:
    body = {k: v for k, v in ring.items() if k != "mac"}
    return hmac.new(_mac_key(key, group_id, epoch), canonical_json(body), hashlib.sha256).digest()


def _chain_mac(old: GroupKey, new: GroupKey) -> bytes:
    """``prev_mac``: the old epoch's key commits to the new epoch's MAC key."""
    commitment = hashlib.sha256(_mac_key(new.key, new.group_id, new.epoch)).hexdigest()
    message = b"rotate|" + new.group_id.encode("ascii") + b"|" + str(new.epoch).encode("ascii") + b"|"
    message += commitment.encode("ascii")
    return hmac.new(_mac_key(old.key, old.group_id, old.epoch), message, hashlib.sha256).digest()


def _chain_ok(value: object, old: GroupKey, new: GroupKey) -> bool:
    try:
        return hmac.compare_digest(_b64d(value, _MAC_LEN, "prev_mac"), _chain_mac(old, new))
    except (KeyringError, ValueError, TypeError):
        return False


def _mac_ok(value: object, key: bytes, group_id: str, epoch: int, ring: Mapping[str, Any]) -> bool:
    try:
        given = _b64d(value, _MAC_LEN, "mac")
        return hmac.compare_digest(given, _mac(key, group_id, epoch, ring))
    except (KeyringError, ValueError, TypeError):
        return False


def _finish(body: Mapping[str, Any], gk: GroupKey, prev: GroupKey | None, prev_mac: object = None) -> dict[str, Any]:
    """Return *body* with ``prev_mac`` and ``mac`` set (``prev_mac`` carried over if *prev* is None)."""
    out = {k: v for k, v in body.items() if k not in ("mac", "prev_mac")}
    out["prev_mac"] = _b64e(_chain_mac(prev, gk)) if prev is not None else prev_mac
    out["mac"] = _b64e(_mac(gk.key, gk.group_id, gk.epoch, out))
    return out


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"non-finite number: {name}")


def _parse_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def parse_keyring(raw: object) -> dict[str, Any]:
    """Parse keyring bytes: size bound, UTF-8, no duplicate keys, finite numbers, object only."""
    if not isinstance(raw, bytes):
        raise KeyringError("bad-keyring", "keyring must be bytes")
    if len(raw) > MAX_KEYRING_BYTES:
        raise KeyringError("too-large", f"{len(raw)} > {MAX_KEYRING_BYTES}")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
        )
    except (ValueError, RecursionError) as exc:
        raise KeyringError("bad-json", "keyring is not valid JSON") from exc
    if not isinstance(value, dict):
        raise KeyringError("bad-keyring", "keyring must be an object")
    return value


def _fields(value: object, expected: frozenset[str], what: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise KeyringError("bad-fields", what)
    return value


def verify_keyring_structure(keyring: object, *, _kdf_override: tuple[int, int, int] | None = None) -> None:
    """Validate shape, bounds, KDF parameters and wrap/member sets (no authentication)."""
    profile = _profile(_kdf_override)
    if isinstance(keyring, dict) and type(keyring.get("format")) is int and keyring["format"] > max(READ_FORMATS):
        raise KeyringError("newer-format", "this keyring needs a newer version of the app")
    share = isinstance(keyring, dict) and bool(_SHARE_TOP_FIELDS & set(keyring))
    v2 = isinstance(keyring, dict) and type(keyring.get("format")) is int and keyring["format"] == SHARE_FORMAT
    expected = _TOP_FIELDS | _SHARE_TOP_FIELDS if share else _TOP_FIELDS
    ring = _fields(keyring, expected | {"content"} if v2 else expected, "keyring fields")
    if type(ring["format"]) is not int or ring["format"] not in READ_FORMATS:
        raise KeyringError("bad-format", "unsupported keyring format")
    if v2 and not share:
        raise KeyringError("bad-fields", "a format-3 keyring is a share keyring")
    if share:
        if ring["format"] < 2:
            raise KeyringError("bad-fields", "a format-1 keyring has no share fields")
        check_metadata(ring["metadata"])
    member_fields = _MEMBER_FIELDS if ring["format"] >= 2 else _MEMBER_FIELDS_V1
    group_id, epoch = ring["group_id"], ring["epoch"]
    if not is_valid_id(group_id):
        raise KeyringError("bad-group-id", "group_id")
    if not _is_int(epoch, 1):
        raise KeyringError("bad-epoch", "epoch")

    kdf = _fields(ring["kdf"], _KDF_FIELDS, "kdf fields")
    if kdf["name"] != KDF_NAME or not isinstance(kdf["name"], str):
        raise KeyringError("bad-kdf", "unsupported kdf")
    for field_name, want in zip(("memory_kib", "iterations", "parallelism"), profile, strict=True):
        if type(kdf[field_name]) is not int or kdf[field_name] != want:
            raise KeyringError("bad-kdf", f"{field_name} differs from the format parameters")
    _b64d(kdf["salt"], KDF_SALT_LEN, "kdf salt")

    pw = _fields(ring["password_wrap"], _PW_WRAP_FIELDS, "password_wrap fields")
    _b64d(pw["nonce"], _NONCE_LEN, "password_wrap nonce")
    _b64d(pw["ct"], _WRAP_CT_LEN, "password_wrap ct")

    members = ring["members"]
    if not isinstance(members, list) or not members:
        raise KeyringError("bad-members", "members must be a non-empty list")
    if len(members) > MAX_MEMBERS:
        raise KeyringError("too-many-members", "members must have at most 16 entries")
    ids: set[str] = set()
    for m in members:
        m = _fields(m, member_fields, "member fields")
        if not is_valid_id(m["device_id"]):
            raise KeyringError("bad-device-id", "member device_id")
        if m["device_id"] in ids:
            raise KeyringError("duplicate-member", "member device ids must be unique")
        ids.add(m["device_id"])
        if not _NAME_CT_MIN <= len(_b64d_any(m["name_ct"], "member name_ct")) <= _NAME_CT_MAX:
            raise KeyringError("bad-name", "member name_ct must be 29..92 bytes")
        if not _is_int(m["added_at"]):
            raise KeyringError("bad-fields", "member added_at")
        _b64d(m["exchange_public"], 32, "member exchange_public")
        if ring["format"] >= 2:
            _check_member_proof(group_id, m)

    wraps = ring["device_wraps"]
    if not isinstance(wraps, dict) or set(wraps) != ids:
        raise KeyringError("wrap-mismatch", "device_wraps must match members exactly")
    for wrap in wraps.values():
        w = _fields(wrap, _DEV_WRAP_FIELDS, "device wrap fields")
        _b64d(w["eph"], 32, "device wrap eph")
        _b64d(w["nonce"], _NONCE_LEN, "device wrap nonce")
        _b64d(w["ct"], _WRAP_CT_LEN, "device wrap ct")

    if epoch == 1:
        if ring["prev_mac"] is not None:
            raise KeyringError("bad-fields", "prev_mac must be null at epoch 1")
    elif ring["prev_mac"] is not None:  # null: the first keyring of an existing group
        _b64d(ring["prev_mac"], _MAC_LEN, "prev_mac")
    _b64d(ring["mac"], _MAC_LEN, "mac")
    if v2:
        _check_content_shape(ring["content"])
    if share:
        _check_owner_sig(ring)


def _canonical_uuid(value: object) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def check_share_spec(spec: object) -> dict[str, Any]:
    """Validate the caller's plaintext share description ``{"kind","collection_id","name","shared_mode"}``."""
    meta = _fields(spec, _SHARE_SPEC_FIELDS, "share fields")
    if not isinstance(meta["kind"], str) or meta["kind"] != SHARE_KIND:
        raise KeyringError("bad-metadata", "unsupported metadata kind")
    if not _canonical_uuid(meta["collection_id"]):
        raise KeyringError("bad-metadata", "collection_id must be a canonical UUID")
    name = meta["name"]
    if not isinstance(name, str) or not 1 <= len(name) <= MAX_SHARE_NAME_LEN or name != name.strip():
        raise KeyringError("bad-metadata", "name must be 1..100 characters without outer spaces")
    try:
        name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise KeyringError("bad-metadata", "name is not encodable") from exc
    if not isinstance(meta["shared_mode"], str) or meta["shared_mode"] not in SHARED_MODES:
        raise KeyringError("bad-metadata", "shared_mode must be read or edit")
    return dict(meta)


def check_metadata(metadata: object) -> dict[str, Any]:
    """Validate a stored share ``metadata`` block (see the module docstring); returns a plain dict."""
    meta = _fields(metadata, _METADATA_FIELDS, "metadata fields")
    if not isinstance(meta["kind"], str) or meta["kind"] != SHARE_KIND:
        raise KeyringError("bad-metadata", "unsupported metadata kind")
    if not _canonical_uuid(meta["collection_id"]):
        raise KeyringError("bad-metadata", "collection_id must be a canonical UUID")
    if not _SHARE_NAME_CT_MIN <= len(_b64d_any(meta["name_ct"], "metadata name_ct")) <= _SHARE_NAME_CT_MAX:
        raise KeyringError("bad-metadata", "name_ct must be 29..428 bytes")
    if not isinstance(meta["shared_mode"], str) or meta["shared_mode"] not in SHARED_MODES:
        raise KeyringError("bad-metadata", "shared_mode must be read or edit")
    if not is_valid_id(meta["owner"]):
        raise KeyringError("bad-metadata", "owner")
    _b64d(meta["owner_key"], 32, "metadata owner_key")
    return dict(meta)


def keyring_metadata(keyring: Mapping[str, Any]) -> dict[str, Any] | None:
    """The stored share ``metadata`` of *keyring* (``name_ct``, not the name), None for a personal group.

    It validates the block but does not authenticate the keyring: decide only refusals on it until
    the keyring is accepted (``accept_keyring``) or its MAC verified (``join_with_password``).
    """
    meta = keyring.get("metadata")
    return None if meta is None else check_metadata(meta)


def _share_name_key(gk: GroupKey) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=gk.group_id.encode("utf-8"),
        info=SHARE_NAME_INFO + str(gk.epoch).encode("ascii"),
    ).derive(gk.key)


def _share_name_aad(gk: GroupKey, collection_id: str) -> bytes:
    return (SHARE_NAME_AAD + gk.group_id.encode("ascii") + b"|" + str(gk.epoch).encode("ascii") + b"|"
            + collection_id.encode("ascii"))


def _seal_share_name(gk: GroupKey, collection_id: str, name: str, rand: RandomSource | None = None) -> str:
    nonce = _random(rand, _NONCE_LEN)
    ct = AESGCM(_share_name_key(gk)).encrypt(nonce, name.encode("utf-8"), _share_name_aad(gk, collection_id))
    return _b64e(nonce + ct)


def share_name(keyring: Mapping[str, Any], gk: GroupKey) -> str:
    """Decrypt the collection name of share *keyring* with its epoch's key *gk*.

    Call it only on a keyring the caller has accepted.  Raises ``KeyringError("bad-metadata")``
    when the name cannot be read.
    """
    meta = check_metadata(keyring["metadata"])
    try:
        raw = _b64d_any(meta["name_ct"], "metadata name_ct")
        plain = AESGCM(_share_name_key(gk)).decrypt(raw[:_NONCE_LEN], raw[_NONCE_LEN:],
                                                    _share_name_aad(gk, meta["collection_id"]))
        name = plain.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError, ValueError) as exc:
        raise KeyringError("bad-metadata", "the collection name cannot be read") from exc
    if not 1 <= len(name) <= MAX_SHARE_NAME_LEN or name != name.strip():
        raise KeyringError("bad-metadata", "the collection name is malformed")
    return name


def _owner_message(ring: Mapping[str, Any], approved: Iterable[str]) -> bytes:
    approved = sorted(approved)
    by_id = {m["device_id"]: m for m in ring["members"]}
    roster = [{"device_id": d, "exchange_public": by_id[d]["exchange_public"],
               "signing_public": by_id[d]["signing_public"]} for d in approved]
    body = {"group_id": ring["group_id"], "epoch": ring["epoch"], "metadata": ring["metadata"], "members": roster}
    if ring["format"] == SHARE_FORMAT:
        # Share v2 also binds G (audit 2026-11-12 F-01): the approved members' device wraps, the password
        # wrap with its KDF, and the chain MAC, so a removed member who still holds the old G cannot reuse
        # this signature over wraps of a G it picked.  A password join changes none of them.
        return OWNER_SIG_LABEL_V2 + canonical_json({
            **body, "content": ring["content"], "kdf": ring["kdf"], "password_wrap": ring["password_wrap"],
            "device_wraps": {d: ring["device_wraps"][d] for d in approved}, "prev_mac": ring["prev_mac"]})
    return OWNER_SIG_LABEL + canonical_json(body)


def _check_owner_sig(ring: Mapping[str, Any]) -> frozenset[str]:
    """Verify ``owner_sig`` of a structurally valid share keyring; returns the approved member ids."""
    meta = ring["metadata"]
    sig = _fields(ring["owner_sig"], _OWNER_SIG_FIELDS, "owner_sig fields")
    approved = sig["members"]
    by_id = {m["device_id"]: m for m in ring["members"]}
    if (not isinstance(approved, list) or not all(isinstance(d, str) for d in approved)
            or approved != sorted(set(approved))):
        raise KeyringError("bad-owner", "owner_sig members must be sorted, unique ids")
    owner = by_id.get(meta["owner"])
    if owner is None or owner.get("signing_public") != meta["owner_key"]:
        raise KeyringError("bad-owner", "the owner is not listed with its key")
    if meta["owner"] not in approved or any(d not in by_id or by_id[d].get("signing_public") is None
                                            for d in approved):
        raise KeyringError("bad-owner", "owner_sig lists a member that is not in the keyring")
    if ring["format"] == SHARE_FORMAT and set(ring["content"]["wraps"]) != set(approved):
        raise KeyringError("bad-content", "content wraps must match the approved members exactly")
    raw_sig = _b64d(sig["sig"], _PROOF_LEN, "owner_sig sig")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(_b64d(meta["owner_key"], 32, "owner_key")).verify(
            raw_sig, _owner_message(ring, approved))
    except (InvalidSignature, ValueError) as exc:
        raise KeyringError("bad-owner-sig", "the owner's signature does not verify") from exc
    return frozenset(approved)


def approved_members(keyring: Mapping[str, Any]) -> frozenset[str] | None:
    """Member ids the owner approved (share keyring), None for a personal keyring.

    Call it only on a keyring that passed ``verify_keyring_structure`` (which verified the signature).
    """
    sig = keyring.get("owner_sig")
    return None if sig is None else frozenset(sig["members"])


def _sign_owner(body: Mapping[str, Any], identity: DeviceIdentity, approve: Iterable[str] | None = None, *,
                content: GroupKey | None = None, rand: RandomSource | None = None,
                reuse: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """*body* with ``owner_sig`` by *identity* (the owner) approving *approve* (None: every member it lists).

    A format-3 *body* also gets its ``content`` block for the content key *content* (``C``): the wraps it
    already holds for that ``C`` are kept, then *reuse* (the owner's own earlier wraps of this epoch), and
    every other approved member gets a new wrap, drawn in member id order.
    """
    meta = body["metadata"]
    if meta["owner"] != identity.device_id or meta["owner_key"] != _b64e(identity.signing_public_key):
        raise KeyringError("not-owner", "only the owner changes a share group")
    out = {k: v for k, v in body.items() if k not in ("mac", "owner_sig")}
    listed = {m["device_id"] for m in out["members"]}
    chosen = listed if approve is None else set(approve) | {identity.device_id}
    if not chosen <= listed:
        raise KeyringError("not-member", "an approved device is not a member")
    approved = sorted(chosen)
    if out["format"] == SHARE_FORMAT:
        if "prev_mac" not in out:
            raise KeyringError("bad-fields", "set prev_mac before the owner signs a share v2 keyring")
        if content is None:
            raise KeyringError("content-key", "a share v2 keyring needs its content key")
        commit = _b64e(_content_commit(content))
        old = out.get("content")
        have = dict(old["wraps"]) if isinstance(old, Mapping) and old.get("commit") == commit else {}
        by_id = {m["device_id"]: m for m in out["members"]}
        wraps: dict[str, Mapping[str, Any]] = {}
        for d in approved:
            if d in have:
                wraps[d] = have[d]
            elif reuse is not None and d in reuse:
                wraps[d] = reuse[d]
            else:
                wraps[d] = _wrap_content(content, d, by_id[d]["exchange_public"], rand)
        out["content"] = {"commit": commit, "wraps": wraps}
    sig = identity.signing_key.sign(_owner_message(out, approved))
    out["owner_sig"] = {"members": approved, "sig": _b64e(sig)}
    return out


def _check_member_proof(group_id: str, m: Mapping[str, Any]) -> None:
    """``signing_public`` and ``signing_proof`` both null, or a key with its member's valid proof."""
    key, proof = m["signing_public"], m["signing_proof"]
    if key is None and proof is None:
        return
    if key is None or proof is None:
        raise KeyringError("bad-member-proof", "signing_public and signing_proof must both be set or both null")
    raw_key = _b64d(key, 32, "member signing_public")
    raw_proof = _b64d(proof, _PROOF_LEN, "member signing_proof")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(raw_key).verify(
            raw_proof, _proof_message(group_id, m["device_id"], m["exchange_public"], key))
    except (InvalidSignature, ValueError) as exc:
        raise KeyringError("bad-member-proof", f"member {m['device_id']}: signing proof does not verify") from exc


def _member(ring: Mapping[str, Any], identity: DeviceIdentity) -> Mapping[str, Any]:
    for m in ring["members"]:
        if m["device_id"] == identity.device_id:
            if m["exchange_public"] != _b64e(identity.exchange_public_key):
                raise KeyringError("key-mismatch", "device key differs from the registered member")
            if m.get("signing_public") not in (None, _b64e(identity.signing_public_key)):
                raise KeyringError("key-mismatch", "signing key differs from the registered member")
            return cast("Mapping[str, Any]", m)
    raise KeyringError("not-member", "device is not a member of this keyring")


def _unwrap_password(ring: Mapping[str, Any], password: str | SecretText,
                     profile: tuple[int, int, int]) -> GroupKey:
    pw = ring["password_wrap"]
    salt = _b64d(ring["kdf"]["salt"], KDF_SALT_LEN, "kdf salt")
    key = _argon2(password, salt, profile)
    try:
        plain = _password_cipher(key).decrypt(
            _b64d(pw["nonce"], _NONCE_LEN, "nonce"),
            _b64d(pw["ct"], _WRAP_CT_LEN, "ct"),
            _password_aad(ring["group_id"], ring["epoch"]),
        )
    except InvalidTag as exc:
        raise KeyringError("password", "wrong sync password or damaged keyring") from exc
    finally:
        _wipe_key(key)
    return GroupKey(ring["group_id"], ring["epoch"], plain)


def _unwrap_device(ring: Mapping[str, Any], identity: DeviceIdentity) -> GroupKey:
    _member(ring, identity)
    wrap = ring["device_wraps"][identity.device_id]
    try:
        shared = identity.exchange_key.exchange(
            x25519.X25519PublicKey.from_public_bytes(_b64d(wrap["eph"], 32, "eph"))
        )
        plain = AESGCM(_device_key(shared, ring["group_id"], identity.device_id)).decrypt(
            _b64d(wrap["nonce"], _NONCE_LEN, "nonce"),
            _b64d(wrap["ct"], _WRAP_CT_LEN, "ct"),
            _device_aad(ring["group_id"], ring["epoch"], identity.device_id),
        )
    except (InvalidTag, ValueError) as exc:
        raise KeyringError("device-wrap", "device wrap cannot be opened") from exc
    return GroupKey(ring["group_id"], ring["epoch"], plain)


def _fresh_body(
    gk: GroupKey,
    password: str | SecretText,
    members: list[dict[str, Any]],
    profile: tuple[int, int, int],
    rand: RandomSource | None = None,
) -> dict[str, Any]:
    """A new epoch's body; *members* hold plaintext ``name`` (see ``_member_entry``)."""
    salt = _random(rand, KDF_SALT_LEN)
    mem, its, par = profile
    password_wrap = _wrap_password(gk, password, salt, profile, rand)
    entries: list[dict[str, Any]] = []
    wraps: dict[str, dict[str, Any]] = {}
    for member in members:
        entry, wrap = _member_entry(gk, member, rand)
        entries.append(entry)
        wraps[entry["device_id"]] = wrap
    return {
        "format": FORMAT,
        "group_id": gk.group_id,
        "epoch": gk.epoch,
        "kdf": {
            "name": KDF_NAME,
            "salt": _b64e(salt),
            "memory_kib": mem,
            "iterations": its,
            "parallelism": par,
        },
        "password_wrap": password_wrap,
        "device_wraps": wraps,
        "members": entries,
    }


def _with_member(keyring: Mapping[str, Any], gk: GroupKey, identity: DeviceIdentity, name: str,
                 rand: RandomSource | None, now: int | None) -> dict[str, Any]:
    """*keyring* (authenticated under *gk*) plus *identity* and its wrap; ``prev_mac`` carried over."""
    body = {k: v for k, v in keyring.items() if k != "mac"}
    entry, wrap = _member_entry(gk, _new_member(identity, name, now), rand)
    body["format"] = max(FORMAT, keyring["format"])  # a format-1 keyring is written back as format 2; 3 stays 3
    body["members"] = [*(_as_format2(m) for m in keyring["members"]), entry]
    body["device_wraps"] = {**keyring["device_wraps"], identity.device_id: wrap}
    return _finish(body, gk, None, keyring["prev_mac"])


def drop_members(
    keyring: dict[str, Any],
    trusted: GroupKey,
    identity: DeviceIdentity,
    remove: Iterable[str],
    *,
    _kdf_override: tuple[int, int, int] | None = None,
) -> dict[str, Any]:
    """*keyring* at the SAME epoch without the *remove* members and their wraps (plain removal, no key change).

    *keyring* must authenticate under *trusted* at its epoch (``stale-trust`` if the epochs differ,
    ``tampered`` if the MAC does not verify); ``prev_mac`` is carried over and ``mac`` recomputed, as
    ``_with_member`` does.  Refuses ``cannot-remove-self``, ``not-member`` and a share group
    (``share-group``: its owner signature covers the members; a share removes members by rotating).
    """
    verify_keyring_structure(keyring, _kdf_override=_kdf_override)
    if keyring["epoch"] != trusted.epoch:
        raise KeyringError("stale-trust", "adopt the current keyring before removing a device")
    gk = accept_keyring(keyring, trusted, identity, _kdf_override=_kdf_override)
    if "metadata" in keyring:
        raise KeyringError("share-group", "a share group removes members by rotating")
    _member(keyring, identity)
    drop = set(remove)
    if identity.device_id in drop:
        raise KeyringError("cannot-remove-self", "a device cannot remove itself")
    if not drop <= {m["device_id"] for m in keyring["members"]}:
        raise KeyringError("not-member", "device to remove is not a member")
    body = {k: v for k, v in keyring.items() if k != "mac"}
    body["members"] = [m for m in keyring["members"] if m["device_id"] not in drop]
    body["device_wraps"] = {d: w for d, w in keyring["device_wraps"].items() if d not in drop}
    return _finish(body, gk, None, keyring["prev_mac"])


def renamed(
    keyring: Mapping[str, Any],
    gk: GroupKey,
    device_id: str,
    name: str,
    *,
    rand: RandomSource | None = None,
) -> dict[str, Any] | None:
    """*keyring* (at *gk*'s epoch) with only *device_id*'s ``name_ct`` sealed again as *name*; ``mac`` recomputed.

    Port of Swift ``Keyring.renamed``: nothing else changes (keys, wraps, proofs, ``added_at``, ``prev_mac``).
    None when the stored name already reads *name*, *device_id* is not listed, or the keyring is a share
    group (its owner signature covers the roster).  Raises ``stale-trust`` for another epoch and
    ``tampered`` when the MAC does not verify under *gk*.  The other members track one another by id, so
    they take the new name on their next run without a member-added or member-dropped warning.
    """
    _check_name(name)
    if keyring.get("group_id") != gk.group_id or keyring.get("epoch") != gk.epoch:
        raise KeyringError("stale-trust", "adopt the current keyring before renaming this device")
    if not _mac_ok(keyring.get("mac"), gk.key, gk.group_id, gk.epoch, keyring):
        raise KeyringError("tampered", "keyring MAC does not verify under the group key")
    if "metadata" in keyring:
        return None
    if member_names(keyring, gk).get(device_id, None) == name:
        return None
    members = list(keyring["members"])
    index = next((i for i, m in enumerate(members) if m.get("device_id") == device_id), None)
    if index is None:
        return None
    members[index] = {**members[index], "name_ct": _seal_name(gk, device_id, name, rand)}
    body = {k: v for k, v in keyring.items() if k != "mac"}
    body["members"] = members
    return _finish(body, gk, None, keyring["prev_mac"])


def create_group(
    password: str | SecretText,
    identity: DeviceIdentity,
    name: str,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
    _now: int | None = None,
    _group_id: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    share_format: int = SHARE_FORMAT,
) -> tuple[dict[str, Any], GroupKey]:
    """Create a new group (epoch 1) with *identity* as its first member.

    *metadata* (``{"kind":"share","collection_id","name","shared_mode"}``, plaintext) makes it a
    share group owned by *identity*: the name is sealed into ``name_ct`` and the owner signs
    (``owner_sig``); the keyring is share v2 (format 3, ``C`` wrapped to the owner) unless
    *share_format* is 2 (share v1: only the legacy vectors and the migration tests write it).
    None (every personal group) writes neither field.
    ``_rand``, ``_now`` and ``_group_id`` exist only for the deterministic test vectors.
    """
    if share_format not in _SHARE_FORMATS:
        raise KeyringError("bad-format", "unsupported share format")
    spec = None if metadata is None else check_share_spec(metadata)
    _check_password(password)
    _check_identity(identity)
    _check_name(name)
    profile = _profile(_kdf_override)
    gk = GroupKey(str(uuid.uuid4()) if _group_id is None else _group_id, 1, _random(_rand, _KEY_LEN))
    body = _fresh_body(gk, password, [_new_member(identity, name, _now)], profile, _rand)
    if spec is not None:
        body["metadata"] = {
            "kind": SHARE_KIND, "collection_id": spec["collection_id"],
            "name_ct": _seal_share_name(gk, spec["collection_id"], spec["name"], _rand),
            "shared_mode": spec["shared_mode"], "owner": identity.device_id,
            "owner_key": _b64e(identity.signing_public_key),
        }
        content = None
        if share_format == SHARE_FORMAT:
            body["format"] = SHARE_FORMAT
            body["prev_mac"] = None  # signed by the owner (share v2)
            content = GroupKey(gk.group_id, gk.epoch, _random(_rand, _KEY_LEN))
        body = _sign_owner(body, identity, content=content, rand=_rand)
    return _finish(body, gk, None), gk


def join_with_password(
    keyring: dict[str, Any],
    password: str | SecretText,
    identity: DeviceIdentity,
    name: str,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
    _now: int | None = None,
) -> tuple[dict[str, Any], GroupKey]:
    """Join by sync password: open ``G``, require the MAC, add this device, recompute the MAC."""
    profile = _profile(_kdf_override)
    verify_keyring_structure(keyring, _kdf_override=_kdf_override)
    _check_identity(identity)
    _check_name(name)
    if not isinstance(password, (str, SecretText)):
        raise KeyringError("password", "wrong sync password or damaged keyring")
    if any(m["device_id"] == identity.device_id for m in keyring["members"]):
        raise KeyringError("already-member", "device is already a member")
    if len(keyring["members"]) >= MAX_MEMBERS:
        raise KeyringError("too-many-members", "the group already has 16 devices")
    gk = _unwrap_password(keyring, password, profile)
    if not _mac_ok(keyring["mac"], gk.key, gk.group_id, gk.epoch, keyring):
        raise KeyringError("tampered", "keyring MAC does not verify under the group key")
    return _with_member(keyring, gk, identity, name, _rand, _now), gk


def listed_with_key(keyring: Mapping[str, Any], identity: DeviceIdentity) -> bool:
    """True if *keyring* lists *identity*'s device id with its exchange key (and its signing key, if any).

    A member entry names the device that holds its keys: the same id with another key is another
    device (or a forgery) and is never rewritten in place.
    """
    for m in keyring.get("members") or ():
        if isinstance(m, Mapping) and m.get("device_id") == identity.device_id:
            return (m.get("exchange_public") == _b64e(identity.exchange_public_key)
                    and m.get("signing_public") in (None, _b64e(identity.signing_public_key)))
    return False


def rejoin_with_password(
    keyring: dict[str, Any],
    password: str | SecretText,
    identity: DeviceIdentity,
    name: str,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
    _now: int | None = None,
) -> tuple[dict[str, Any], GroupKey]:
    """Join by sync password a group that still lists this device (it left and comes back, same keys).

    Like ``join_with_password``, but the member entry of *identity* is rewritten in place (new device
    wrap, name and proof, as a join writes a member) instead of a second entry being added, so every
    reader, older builds included, sees the same member with the same key.  The entry must list the
    identity's own exchange key (and signing key, if it has one): otherwise ``key-mismatch``; an id
    that is not listed is ``not-member``.  Draws like ``join_with_password``.
    """
    profile = _profile(_kdf_override)
    verify_keyring_structure(keyring, _kdf_override=_kdf_override)
    _check_identity(identity)
    _check_name(name)
    if not isinstance(password, (str, SecretText)):
        raise KeyringError("password", "wrong sync password or damaged keyring")
    if "metadata" in keyring:
        # A share keyring's owner signature covers its members' wraps: only the owner rewrites one.
        raise KeyringError("share-group", "a shared collection's keyring is not rejoined in place")
    index = next((i for i, m in enumerate(keyring["members"]) if m["device_id"] == identity.device_id), None)
    if index is None:
        raise KeyringError("not-member", "device is not a member of this keyring")
    if not listed_with_key(keyring, identity):
        raise KeyringError("key-mismatch", "device key differs from the registered member")
    gk = _unwrap_password(keyring, password, profile)
    if not _mac_ok(keyring["mac"], gk.key, gk.group_id, gk.epoch, keyring):
        raise KeyringError("tampered", "keyring MAC does not verify under the group key")
    body = {k: v for k, v in keyring.items() if k != "mac"}
    entry, wrap = _member_entry(gk, _new_member(identity, name, _now), _rand)
    members = [_as_format2(m) for m in keyring["members"]]
    members[index] = entry
    body["format"] = max(FORMAT, keyring["format"])
    body["members"] = members
    body["device_wraps"] = {**keyring["device_wraps"], identity.device_id: wrap}
    return _finish(body, gk, None, keyring["prev_mac"]), gk


def create_for_existing_group(
    gk: GroupKey,
    password: str | SecretText,
    identity: DeviceIdentity,
    name: str,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
    _now: int | None = None,
) -> dict[str, Any]:
    """The first keyring of an existing group (*gk* from Wi-Fi enrollment), *identity* its only member.

    Same body as ``create_group`` but for the given ``(group_id, epoch, G)``; ``prev_mac``
    is null at any epoch.  ``_rand`` and ``_now`` exist only for the deterministic test vectors.
    """
    if not isinstance(gk, GroupKey):
        raise KeyringError("bad-group-key", "a GroupKey is required")
    _check_password(password)
    _check_identity(identity)
    _check_name(name)
    profile = _profile(_kdf_override)
    body = _fresh_body(gk, password, [_new_member(identity, name, _now)], profile, _rand)
    return _finish(body, gk, None)


def attach_with_password(
    keyring: dict[str, Any],
    password: str | SecretText,
    identity: DeviceIdentity,
    name: str,
    stored: GroupKey,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
    _now: int | None = None,
) -> dict[str, Any]:
    """Add a device that is already in the group (*stored* key, e.g. from Wi-Fi) to *keyring*.

    Like ``join_with_password``, but the password must open exactly *stored*: a keyring of
    another group id or another key gives ``different-group-key``, another epoch
    ``epoch-mismatch``; ``password``, ``tampered`` and ``too-many-members`` as for a join.
    The device keeps its identity.  Returns the new keyring (``prev_mac`` carried over).
    Idempotent: if this identity is already listed with its own exchange key and its
    device wrap opens to *stored* (an earlier attach that did not finish), *keyring*
    itself is returned unchanged; a listed device id that fails either check is
    ``already-member``.
    """
    profile = _profile(_kdf_override)
    if not isinstance(stored, GroupKey):
        raise KeyringError("bad-group-key", "a GroupKey is required")
    verify_keyring_structure(keyring, _kdf_override=_kdf_override)
    _check_identity(identity)
    _check_name(name)
    if not isinstance(password, (str, SecretText)):
        raise KeyringError("password", "wrong sync password or damaged keyring")
    if keyring["group_id"] != stored.group_id:
        raise KeyringError("different-group-key", "the folder holds another sync group")
    if keyring["epoch"] != stored.epoch:
        raise KeyringError("epoch-mismatch", "the folder's group key is from another epoch")
    listed = any(m["device_id"] == identity.device_id for m in keyring["members"])
    if listed and not any(m["device_id"] == identity.device_id
                          and m["exchange_public"] == _b64e(identity.exchange_public_key)
                          for m in keyring["members"]):
        raise KeyringError("already-member", "another device is listed under this device id")
    if not listed and len(keyring["members"]) >= MAX_MEMBERS:
        raise KeyringError("too-many-members", "the group already has 16 devices")
    gk = _unwrap_password(keyring, password, profile)
    if not hmac.compare_digest(gk.key, stored.key):
        raise KeyringError("different-group-key", "the password opens a different group key")
    if not _mac_ok(keyring["mac"], gk.key, gk.group_id, gk.epoch, keyring):
        raise KeyringError("tampered", "keyring MAC does not verify under the group key")
    if listed:
        # An earlier attach wrote the keyring but did not finish (vault locked, save failed):
        # this exact device is already in, so the attach succeeds without a rewrite.
        try:
            own = _unwrap_device(keyring, identity)
        except KeyringError as exc:
            raise KeyringError("already-member", "device is already a member") from exc
        if not hmac.compare_digest(own.key, stored.key):
            raise KeyringError("already-member", "device is already a member")
        return keyring
    return _with_member(keyring, gk, identity, name, _rand, _now)


def accept_keyring(
    keyring: dict[str, Any],
    trusted: GroupKey,
    identity: DeviceIdentity,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
) -> GroupKey:
    """Authenticate *keyring* against the device's trusted ``(group_id, epoch, G)``.

    Returns the trusted key (same epoch) or the new key (epoch + 1).  Raises
    ``KeyringError`` with reason ``group-mismatch``, ``rollback``, ``missed-rotation``
    or ``tampered`` (or a structural reason).
    """
    verify_keyring_structure(keyring, _kdf_override=_kdf_override)
    if keyring["group_id"] != trusted.group_id:
        raise KeyringError("group-mismatch", "keyring belongs to another group")
    epoch = keyring["epoch"]
    if epoch < trusted.epoch:
        raise KeyringError("rollback", "keyring is older than the trusted epoch")
    if epoch > trusted.epoch + 1:
        raise KeyringError("missed-rotation", "rejoin with the sync password")
    if epoch == trusted.epoch:
        if not _mac_ok(keyring["mac"], trusted.key, trusted.group_id, trusted.epoch, keyring):
            raise KeyringError("tampered", "keyring MAC does not verify")
        return trusted
    new_gk = _unwrap_device(keyring, identity)
    if not _chain_ok(keyring["prev_mac"], trusted, new_gk):
        raise KeyringError("tampered", "keyring does not chain from the trusted epoch")
    if not _mac_ok(keyring["mac"], new_gk.key, new_gk.group_id, new_gk.epoch, keyring):
        raise KeyringError("tampered", "keyring MAC does not verify under the new group key")
    return new_gk


def open_with_device_wrap(
    keyring: dict[str, Any],
    identity: DeviceIdentity,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
) -> GroupKey:
    """Open *keyring* with this device's own wrap and require ``mac`` under that key.

    It does NOT establish trust (anyone can wrap a key of their choosing to a
    member's public key); callers use it only to tell a competing rotation at
    the trusted epoch apart from a keyring that is plainly damaged.  Raises
    ``KeyringError`` (``not-member``, ``key-mismatch``, ``device-wrap``,
    ``tampered`` or a structural reason).
    """
    verify_keyring_structure(keyring, _kdf_override=_kdf_override)
    gk = _unwrap_device(keyring, identity)
    if not _mac_ok(keyring["mac"], gk.key, gk.group_id, gk.epoch, keyring):
        raise KeyringError("tampered", "keyring MAC does not verify under the wrapped key")
    return gk


def rotate(
    keyring: dict[str, Any],
    trusted: GroupKey,
    identity: DeviceIdentity,
    new_password: str | SecretText,
    *,
    remove: Iterable[str] = (),
    upgrade: bool = False,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
    _allow_same_password: bool = False,
) -> tuple[dict[str, Any], GroupKey]:
    """New ``G``, epoch + 1, new salt and a NEW sync password; drop the *remove* devices.

    A share v2 keyring (format 3) stays share v2 with a new content key; *upgrade* makes a share v1
    keyring share v2 in the same rotation (``not-share`` for a personal keyring).  A share v1 rotation
    approves every remaining member (callers drop pending ones with *remove*); a share v2 rotation keeps
    the previous approvals minus the removed devices.
    """
    profile = _profile(_kdf_override)
    _check_password(new_password)
    gk = accept_keyring(keyring, trusted, identity, _kdf_override=_kdf_override)
    if gk.epoch != trusted.epoch:
        raise KeyringError("stale-trust", "adopt the current keyring before rotating")
    if upgrade and "metadata" not in keyring:
        raise KeyringError("not-share", "a personal keyring has no share version")
    _member(keyring, identity)
    drop = set(remove)
    have = {m["device_id"] for m in keyring["members"]}
    if identity.device_id in drop:
        raise KeyringError("cannot-remove-self", "a device cannot remove itself")
    if not drop <= have:
        raise KeyringError("not-member", "device to remove is not a member")
    if not _allow_same_password:
        try:
            _unwrap_password(keyring, new_password, profile)
        except KeyringError:
            pass
        else:
            raise KeyringError("password-reused", "choose a sync password different from the current one")
    new_gk = GroupKey(gk.group_id, gk.epoch + 1, _random(_rand, _KEY_LEN))
    names = member_names(keyring, gk)
    remaining = [
        {
            "device_id": m["device_id"],
            "name": names[m["device_id"]] or UNNAMED_DEVICE,
            "exchange_public": m["exchange_public"],
            "signing_public": m.get("signing_public"),  # carried unchanged (null for a format-1 member)
            "signing_proof": m.get("signing_proof"),
            "added_at": m["added_at"],
        }
        for m in keyring["members"]
        if m["device_id"] not in drop
    ]
    body = _fresh_body(new_gk, new_password, remaining, profile, _rand)
    if "metadata" in keyring:
        # A share group: only the owner rotates; the name is re-sealed for the new epoch and the
        # owner approves every remaining member (drop unapproved ones with *remove* first).
        old = keyring["metadata"]
        body["metadata"] = {**old, "name_ct": _seal_share_name(new_gk, old["collection_id"],
                                                               share_name(keyring, gk), _rand)}
        if upgrade or keyring["format"] == SHARE_FORMAT:
            body["format"] = SHARE_FORMAT
            body["prev_mac"] = _b64e(_chain_mac(gk, new_gk))  # signed by the owner (share v2); _finish keeps it
            content = GroupKey(new_gk.group_id, new_gk.epoch, _random(_rand, _KEY_LEN))
            keep = (approved_members(keyring) or frozenset()) - drop
            body = _sign_owner(body, identity, keep, content=content, rand=_rand)
        else:
            body = _sign_owner(body, identity)
    return _finish(body, new_gk, gk), new_gk


def upgrade_share_keyring(
    keyring: dict[str, Any],
    trusted: GroupKey,
    identity: DeviceIdentity,
    password: str | SecretText,
    *,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
) -> tuple[dict[str, Any], GroupKey]:
    """The owner upgrades share v1 *keyring* to share v2: a rotation to epoch + 1 that removes nobody.

    New ``G`` and a content key ``C`` wrapped to the members already approved (pending ones stay
    pending).  *password* is the share password for the new epoch: the current one may be kept (it no
    longer opens any item); it must pass the share password rules.  Refused: ``not-share``,
    ``already-v2``, ``not-owner`` and what ``rotate`` refuses.
    """
    if "metadata" not in keyring:
        raise KeyringError("not-share", "a personal keyring has no share version")
    if keyring.get("format") == SHARE_FORMAT:
        raise KeyringError("already-v2", "this share is already share v2")
    return rotate(keyring, trusted, identity, password, upgrade=True, _kdf_override=_kdf_override, _rand=_rand,
                  _allow_same_password=True)


def owner_approve_members(
    keyring: dict[str, Any],
    trusted: GroupKey,
    identity: DeviceIdentity,
    *,
    approve: Iterable[str] | None = None,
    reuse_wraps: Mapping[str, Any] | None = None,
    _kdf_override: tuple[int, int, int] | None = None,
    _rand: RandomSource | None = None,
) -> dict[str, Any]:
    """The owner (*identity*) approves members of share *keyring* at the trusted epoch.

    The new roster is the members already approved plus *approve* (None: every member).  Same
    epoch, key, metadata and device wraps; only ``owner_sig`` (and ``mac``) change, ``prev_mac`` is
    carried.  Share v2: the owner opens ``C`` from its own content wrap and wraps it to each newly
    approved member (id order); *reuse_wraps* (the ``content`` block of the owner's own stored keyring
    of this epoch) gives the wraps it already made, so a merge grows from that keyring.  Raises
    ``not-share``, ``stale-trust``, ``not-owner``, ``not-member``, ``content-key`` (or what
    ``accept_keyring`` raises).
    """
    gk = accept_keyring(keyring, trusted, identity, _kdf_override=_kdf_override)
    if gk.epoch != trusted.epoch:
        raise KeyringError("stale-trust", "adopt the current keyring first")
    if "metadata" not in keyring:
        raise KeyringError("not-share", "a personal keyring has no owner")
    _member(keyring, identity)
    meta = keyring["metadata"]
    if meta["owner"] != identity.device_id or meta["owner_key"] != _b64e(identity.signing_public_key):
        raise KeyringError("not-owner", "only the owner changes a share group")
    chosen = None if approve is None else set(approved_members(keyring) or ()) | set(approve)
    content = reuse = None
    if keyring["format"] == SHARE_FORMAT:
        content = open_content_key(keyring, identity)
        if content is None:
            raise KeyringError("content-key", "the owner has no content wrap")
        if isinstance(reuse_wraps, Mapping) and reuse_wraps.get("commit") == keyring["content"]["commit"]:
            reuse = reuse_wraps.get("wraps")
    signed = _sign_owner(keyring, identity, chosen, content=content, rand=_rand, reuse=reuse)
    return _finish(signed, gk, None, keyring["prev_mac"])
