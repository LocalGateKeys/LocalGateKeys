"""Rollback anchor and rollback marks (re-exported by localvault.vault)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag

from . import outside_marks
from .config import read_json
from .i18n import t
from .vault_constants import _LOG, ANCHOR_REQUIRED_KEY, ROLLBACK_ANCHOR_INFO, ROLLBACK_ANCHOR_SCHEME
from .vault_crypto import _aesgcm_decrypt, _b64d, _b64e, _canonical_json, _hkdf, _zero
from .vault_errors import VaultError

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


def _generation_anchor_path(path: Path) -> Path:
    return path.with_name(path.stem + ".generation.json")


def _rollback_anchor_key(data_key: bytes | bytearray) -> bytearray:
    """HKDF(DK, "rollback-anchor"): only a holder of the data key can mint anchors."""
    return _hkdf(data_key, ROLLBACK_ANCHOR_INFO)


def _anchor_mac(anchor_key: bytes | bytearray, generation: int, vault_id: str) -> bytes:
    body = _canonical_json({"generation": int(generation), "vault_id": vault_id})
    return hmac.new(anchor_key, body, hashlib.sha256).digest()


def _dpapi() -> Any:
    """Return win32crypt when the current-user DPAPI is importable, else None."""
    if os.name != "nt":
        return None
    try:
        import win32crypt  # type: ignore[import-not-found, unused-ignore]
    except Exception:  # noqa: BLE001 - optional dependency / non-Windows image
        return None
    return win32crypt


_DPAPI_WARNED = False


def _warn_dpapi_unavailable() -> None:
    global _DPAPI_WARNED
    if not _DPAPI_WARNED:
        _DPAPI_WARNED = True
        _LOG.warning("Windows data protection is unavailable; the rollback anchor is HMAC-protected only.")


def _dpapi_protect(blob: bytes, description: str, entropy: bytes) -> str | None:
    api = _vault._dpapi()
    if api is None:
        _warn_dpapi_unavailable()
        return None
    try:
        flags = int(getattr(api, "CRYPTPROTECT_UI_FORBIDDEN", 0x1))
        return _b64e(bytes(api.CryptProtectData(blob, description, entropy, None, None, flags)))
    except Exception:  # noqa: BLE001 - a DPAPI failure must not block the vault
        _warn_dpapi_unavailable()
        return None


def _dpapi_unprotect(value: str, entropy: bytes) -> bytes | None:
    """Return the protected bytes, None when DPAPI is unavailable, or raise ValueError."""
    api = _vault._dpapi()
    if api is None:
        return None
    try:
        flags = int(getattr(api, "CRYPTPROTECT_UI_FORBIDDEN", 0x1))
        result = api.CryptUnprotectData(_b64d(value), entropy, None, None, flags)
    except Exception as exc:  # noqa: BLE001 - normalize the pywin32 error surface
        raise ValueError("DPAPI unprotect failed") from exc
    return bytes(result[1] if isinstance(result, tuple) else result)


def _anchor_protection_matches(protection: Any, anchor_key: bytes | bytearray, generation: int,
                               vault_id: str, *, check_dpapi: bool = True) -> bool:
    """Return whether one anchor protection record authenticates under ``anchor_key``."""
    try:
        if not isinstance(protection, dict) or protection.get("scheme") != ROLLBACK_ANCHOR_SCHEME:
            return False
        expected = _anchor_mac(anchor_key, generation, str(protection.get("vault_id", "")))
        if not hmac.compare_digest(_b64d(str(protection.get("mac", ""))), expected):
            return False
        if vault_id and str(protection.get("vault_id", "")) not in ("", vault_id):
            return False
        sealed = protection.get("dpapi") if check_dpapi else None
        if isinstance(sealed, str) and sealed:
            opened = _vault._dpapi_unprotect(sealed, expected)
            if opened is not None and not hmac.compare_digest(opened, expected):
                return False
    except (ValueError, TypeError, AttributeError):
        return False
    return True


def _read_generation_anchor(path: Path, anchor_key: bytes | bytearray | None = None,
                            vault_id: str = "", *, require_mac: bool = False) -> tuple[int, bool]:
    """Return (generation, needs_upgrade).

    An anchor with a MAC must authenticate under this vault's data key.  The
    legacy plaintext form is accepted once and rewritten with a MAC by the
    caller, but only where it can be legitimate: ``require_mac`` (set for v3
    envelopes, which have always had MAC anchors) refuses it, so an attacker
    cannot downgrade the anchor without unlocking.  A ``previous`` MAC is the
    second half of an in-flight data-key rotation and is accepted once.  Any
    other failure raises instead of being treated as generation 0.
    """
    anchor_path = _generation_anchor_path(path)
    if not anchor_path.exists():
        return 0, False
    try:
        if anchor_path.stat().st_size > 64 * 1024:
            raise ValueError
        raw = read_json(anchor_path)
        generation = raw.get("generation") if isinstance(raw, dict) else None
        if type(generation) is not int or not 0 <= generation <= 2**63 - 1:
            raise ValueError
        protection = raw.get("anchor")
        previous = raw.get("previous")
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise VaultError("Vault rollback-protection metadata is malformed") from exc
    if protection is None:
        if require_mac:
            raise VaultError("Vault rollback-protection metadata was downgraded to an unauthenticated form")
        return generation, True
    if anchor_key is None:
        # The caller cannot authenticate (no data key yet); report the value only.
        return generation, False
    if _anchor_protection_matches(protection, anchor_key, generation, vault_id):
        return generation, previous is not None
    if previous is not None and _anchor_protection_matches(previous, anchor_key, generation, vault_id,
                                                           check_dpapi=False):
        return generation, True
    raise VaultError("Vault rollback-protection metadata failed authentication")


def _anchor_protection(anchor_key: bytes | bytearray, generation: int, vault_id: str, *,
                       seal: bool = True) -> dict[str, Any]:
    mac = _anchor_mac(anchor_key, generation, vault_id)
    return {
        "scheme": ROLLBACK_ANCHOR_SCHEME,
        "vault_id": vault_id,
        "mac": _b64e(mac),
        "dpapi": _dpapi_protect(mac, "LocalGateKeys rollback anchor", mac) if seal else None,
    }


def _write_generation_anchor(path: Path, generation: int, anchor_key: bytes | bytearray,
                             vault_id: str = "", *, previous_key: bytes | bytearray | None = None,
                             previous_vault_id: str = "") -> None:
    """Write the anchor; ``previous_key`` also authenticates it during a data-key rotation.

    A rotation publishes the anchor before the re-encrypted vault, so a crash
    between the two must leave an anchor that opens whichever vault is on disk.
    """
    record: dict[str, Any] = {
        "version": 1,
        "generation": int(generation),
        "anchor": _anchor_protection(anchor_key, generation, vault_id),
    }
    if previous_key is not None:
        record["previous"] = _anchor_protection(previous_key, generation, previous_vault_id, seal=False)
    _vault.atomic_write_json(_generation_anchor_path(path), record)


def _check_generation_anchor(path: Path, payload: dict[str, Any], anchor_key: bytes | bytearray,
                             vault_id: str = "", *, require_mac: bool = False) -> bool:
    """Enforce the anchor; return True when a required anchor was missing (and was re-minted).

    ``rollback_anchor_required`` lives inside the authenticated payload, so a
    deleted anchor is reported instead of silently looking like a new vault.
    It is a warning rather than a refusal because copying a vault without its
    anchor (backup verification, restore into a new profile) is legitimate.
    """
    generation = int(payload.get("generation", 0))
    missing = (payload.get(ANCHOR_REQUIRED_KEY) is True
               and not _generation_anchor_path(path).exists())
    anchor, needs_upgrade = _read_generation_anchor(path, anchor_key, vault_id, require_mac=require_mac)
    if generation < anchor:
        raise VaultError(t("vault.err.rollbackOlder"))
    if generation > anchor or needs_upgrade:
        try:
            _vault._write_generation_anchor(path, generation, anchor_key, vault_id)
        except OSError as exc:
            raise VaultError("Could not update vault rollback-protection metadata") from exc
    if missing:
        _LOG.warning("Vault rollback-protection anchor was missing; a new one was written.")
    return missing


# --------------------------------------------------------------------------
# Rollback marks outside the vault folder (known-limitations plan, item 1)
# --------------------------------------------------------------------------
#
# The anchor beside the vault cannot tell an older vault+anchor pair copied back from the real one, so every
# committed generation is also recorded outside the folder (``outside_marks``: HKCU on Windows, DPAPI-sealed when
# available): generation + HMAC under the rollback-anchor key, bound to the vault id.  Two values, as the unlock
# throttle keeps: one named by the vault's path, one by its vault id (which also holds, encrypted under the anchor
# key, the path where it was last raised).
#
# Rules (a false "rolled back" refusal locks the owner out of a good vault, so each refusal needs proof):
# - A mark refuses only when it authenticates under this vault's data key and is higher than the vault.
# - A mark that does not authenticate (another vault that lived at this path, a copy whose data key was rotated,
#   garbage) is ignored and replaced, never a refusal: whoever can write it can also delete it, so refusing on it
#   adds no protection and only creates lock-outs.  An unreadable store (or a sealed value without DPAPI here) is
#   ignored and left as it is.  A missing mark is minted again.
# - The path mark decides at its path.  The vault-id mark decides only on the app's own unlock of the live vault
#   (``MARKS_LIVE``) at a path without a valid path mark (a moved folder): it refuses when the place it was raised
#   at is this path or no longer holds this vault (the folder was moved, then an older copy put there); when that
#   place still holds the vault (two live copies, e.g. a backup restored as a second profile) the unlock is only
#   flagged (``rollback_anchor_missing``), since refusing would lock the restored profile out.
# - Copies (``check_anchor=False``, read-only probes) never read or write a mark.  Restores set the destination's
#   marks to exactly the restored generation once the restored vault is in place (``write_rollback_anchor``,
#   ``mark_restored``), never before: a restore that stops earlier leaves them as they were.
# - A data-key rotation (every master-password change) keeps a record under each retired key, the last
#   ``_ROLLBACK_MARK_RETIRED_MAX`` of them, so a copy under one of those keys is refused too; the v3 upgrade keeps
#   one for the format 1/2 vault it replaced (no vault id).

_ROLLBACK_MARK_ENTROPY = b"localgatekeys|rollback-mark|v1"
_ROLLBACK_MARK_PLACE_INFO = b"localgatekeys|rollback-mark-place|v1"
_ROLLBACK_MARK_NONCE_INFO = b"localgatekeys|rollback-mark-place-nonce|v1"
_ROLLBACK_MARK_SCHEME = "localgatekeys-rollback-mark-v1"
_ROLLBACK_MARK_PURPOSE = "rollback-mark"
_ROLLBACK_ID_MARK_PURPOSE = "rollback-mark-id"
#: ``_decrypt_vault`` mark handling: none (copies and probes), the path mark only, or the app's live unlock.
MARKS_OFF, MARKS_COPY, MARKS_LIVE = "off", "copy", "live"


@dataclass(frozen=True)
class _RollbackMark:
    state: str  # "ok", "missing", "foreign" (does not authenticate) or "unreadable"
    generation: int = 0
    place: str | None = None  # vault-id mark: where it was last raised (normalised absolute path)
    settled: bool = True  # False while it still carries a data-key rotation's second MAC
    retired: Any = None  # the records of the data keys rotations retired (newest first), carried forward by raises
    own: bool = True  # False: it authenticated only through one of those records (a vault under a retired key)


def _mark_place(path: Path) -> str:
    return os.path.normcase(str(Path(path).absolute()))


def _mark_location(path: Path) -> str:
    return hashlib.sha256(b"localgatekeys|rollback-mark-location|v1|"
                          + _mark_place(path).encode("utf-8")).hexdigest()[:32]


def _rollback_mark_names(path: Path, vault_id: str) -> list[tuple[str, str]]:
    names = [("path", outside_marks.name_for(_ROLLBACK_MARK_PURPOSE, path))]
    if vault_id:
        names.append(("id", outside_marks.name_for_id(_ROLLBACK_ID_MARK_PURPOSE, vault_id)))
    return names


def _rollback_mark_mac(anchor_key: bytes | bytearray, kind: str, generation: int, vault_id: str,
                       place: str) -> bytes:
    body = _canonical_json({"scheme": _ROLLBACK_MARK_SCHEME, "kind": kind, "generation": int(generation),
                            "vault_id": vault_id, "place": place})
    return hmac.new(anchor_key, body, hashlib.sha256).digest()


def _seal_mark_place(anchor_key: bytes | bytearray, vault_id: str, generation: int, path: Path) -> str:
    """The place, encrypted under the anchor key with the vault id as AAD.  The nonce is derived (HMAC under its own
    subkey over the generation, vault id and place), never drawn: raising a mark must take nothing from the random
    source, or it would shift every later random byte of the save it follows (the deterministic backup vectors
    replay that stream).  A nonce repeats only for the same generation, vault id and place, i.e. the same
    plaintext and AAD, which gives the same ciphertext again and reveals nothing new."""
    key = _hkdf(anchor_key, _ROLLBACK_MARK_PLACE_INFO)
    nonce_key = _hkdf(anchor_key, _ROLLBACK_MARK_NONCE_INFO)
    try:
        place = _mark_place(path)
        nonce = hmac.new(nonce_key, _canonical_json({"generation": int(generation), "vault_id": vault_id,
                                                     "place": place}), hashlib.sha256).digest()[:12]
        # As for the catalog: the key is handed over as its bytearray and the plaintext is a buffer zeroed after.
        plaintext = bytearray(place.encode("utf-8"))
        try:
            return _b64e(nonce + _vault.AESGCM(key).encrypt(nonce, plaintext, vault_id.encode("utf-8")))
        finally:
            _zero(plaintext)
    finally:
        _zero(key)
        _zero(nonce_key)


def _open_mark_place(anchor_key: bytes | bytearray, vault_id: str, sealed: str) -> str | None:
    key = _hkdf(anchor_key, _ROLLBACK_MARK_PLACE_INFO)
    try:
        raw = _b64d(sealed)
        if len(raw) < 12 + 16:
            return None
        plaintext = _aesgcm_decrypt(key, raw[:12], raw[12:], vault_id.encode("utf-8"))
        try:
            return plaintext.decode("utf-8")
        finally:
            _zero(plaintext)
    except (VaultError, InvalidTag, ValueError):
        return None  # sealed under a rotation's other key
    finally:
        _zero(key)


#: Retired-key records a mark keeps (newest first): a copy from before more data-key changes than this (each
#: master-password change is one) is no longer recognised by the marks.  Bounded so a value stays small.
_ROLLBACK_MARK_RETIRED_MAX = 8


def _retired_mark(retired_key: bytes | bytearray, kind: str, generation: int, vault_id: str,
                  path: Path) -> dict[str, Any]:
    """After a data-key rotation: the generation the new key starts at, under the retired key.  Any vault still
    under that key is older, so a copy taken before a master-password change and put back is refused too.
    ``vault_id`` is the one the retired vault had: "" for a format 1/2 vault the v3 upgrade gave its id."""
    place = _mark_location(path) if kind == "path" else ""
    return {"generation": int(generation),
            "mac": _b64e(_rollback_mark_mac(retired_key, "retired-" + kind, generation, vault_id, place))}


def _retired_records(value: Any) -> list[dict[str, Any]]:
    """A stored ``retired`` field as a list (values written before the chain kept a single record)."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [record for record in value[:_ROLLBACK_MARK_RETIRED_MAX] if isinstance(record, dict)]
    return []


def _rollback_mark_value(anchor_key: bytes | bytearray, kind: str, generation: int, vault_id: str, path: Path, *,
                         previous_key: bytes | bytearray | None = None, retired: Any = None) -> str:
    """The stored value; ``previous_key`` adds a second MAC so a data-key rotation cut short opens either vault,
    ``retired`` keeps the records of the data keys rotations retired (``_retired_mark``, newest first)."""
    place = _mark_location(path) if kind == "path" else _seal_mark_place(anchor_key, vault_id, generation, path)
    record: dict[str, Any] = {"version": 1, "generation": int(generation), "place": place,
                              "mac": _b64e(_rollback_mark_mac(anchor_key, kind, generation, vault_id, place))}
    if previous_key is not None:
        record["previous"] = _b64e(_rollback_mark_mac(previous_key, kind, generation, vault_id, place))
    retired = _retired_records(retired)
    if retired:
        record["retired"] = retired
    body = _canonical_json(record)
    sealed = _dpapi_protect(body, "LocalGateKeys rollback mark", _ROLLBACK_MARK_ENTROPY)
    return json.dumps({"dpapi": sealed}) if sealed is not None else body.decode("utf-8")


def _read_rollback_mark(name: str, kind: str, anchor_key: bytes | bytearray, vault_id: str,
                        path: Path) -> _RollbackMark:
    try:
        raw = outside_marks.read(name)
    except OSError:
        return _RollbackMark("unreadable")
    if raw is None:
        return _RollbackMark("missing")
    try:
        record = json.loads(raw)
        if not isinstance(record, dict):
            raise ValueError
        if "dpapi" in record:
            if not isinstance(record["dpapi"], str):
                raise ValueError
            opened = _vault._dpapi_unprotect(record["dpapi"], _ROLLBACK_MARK_ENTROPY)
            if opened is None:
                return _RollbackMark("unreadable")  # sealed, and no DPAPI here to open it
            record = json.loads(opened)
            if not isinstance(record, dict):
                raise ValueError
        generation, place = record.get("generation"), record.get("place")
        if type(generation) is not int or not 0 <= generation <= 2**63 - 1 or not isinstance(place, str):
            raise ValueError
        if kind == "path" and place != _mark_location(path):
            raise ValueError
        expected = _rollback_mark_mac(anchor_key, kind, generation, vault_id, place)
        macs = [record.get(field) for field in ("mac", "previous")]
        retired = _retired_records(record.get("retired"))
        if any(isinstance(mac, str) and hmac.compare_digest(_b64d(mac), expected) for mac in macs):
            where = _open_mark_place(anchor_key, vault_id, place) if kind == "id" else None
            return _RollbackMark("ok", generation, where, "previous" not in record, retired or None)
        for entry in retired:
            retired_generation, retired_mac = entry.get("generation"), entry.get("mac")
            if (type(retired_generation) is int and 0 <= retired_generation <= 2**63 - 1
                    and isinstance(retired_mac, str)
                    and hmac.compare_digest(retired_mac,
                                            _retired_mark(anchor_key, kind, retired_generation, vault_id,
                                                          path)["mac"])):
                # A vault under a key a rotation retired (or from before the v3 upgrade gave it its id).
                return _RollbackMark("ok", retired_generation, own=False)
        raise ValueError
    except (ValueError, TypeError, RecursionError, VaultError):
        return _RollbackMark("foreign")


def _rollback_mark_refusal() -> str:
    """The refusal when a mark is newer than the vault: unlike the anchor's message, it names the way back to an
    older state on purpose (a vault folder put back by hand, for example from File History, is refused)."""
    return t("vault.err.rollbackMarkOlder", restore=t("command.backup-restore.title"))


def _check_rollback_marks(path: Path, generation: int, anchor_key: bytes | bytearray, vault_id: str, *,
                          live: bool) -> tuple[bool, bool]:
    """Refuse a vault older than an authenticated mark (rules above); nothing is written.

    Returns (the path mark authenticated, flag the unlock: an older second copy of a vault that is still live).
    """
    path_mark = _read_rollback_mark(outside_marks.name_for(_ROLLBACK_MARK_PURPOSE, path), "path", anchor_key,
                                    vault_id, path)
    if path_mark.state == "ok":
        if path_mark.generation > generation:
            raise VaultError(_rollback_mark_refusal())
        return True, False
    if path_mark.state == "foreign":
        _LOG.warning("Rollback mark for %s does not belong to this vault; it is replaced.", path.name)
    if not live or not vault_id:
        return False, False
    id_mark = _read_rollback_mark(outside_marks.name_for_id(_ROLLBACK_ID_MARK_PURPOSE, vault_id), "id",
                                  anchor_key, vault_id, path)
    if id_mark.state != "ok" or id_mark.generation <= generation:
        return False, False
    place = id_mark.place
    if place is not None and (place == _mark_place(path) or _vault.header_vault_id(Path(place)) != vault_id):
        raise VaultError(_rollback_mark_refusal())
    # Another copy still holds this vault id (or the mark is from a key a rotation retired, so where it was
    # raised cannot be read): flag it instead of locking this copy out.
    _LOG.warning("A newer copy of the vault at %s may still be on this PC.", path.name)
    return False, True


def _raise_rollback_marks(path: Path, generation: int, anchor_key: bytes | bytearray, vault_id: str, *,
                          exact: bool = False, previous_key: bytes | bytearray | None = None,
                          retired_key: bytes | bytearray | None = None,
                          retired_vault_id: str | None = None, strict: bool = False) -> None:
    """Best effort: raise both marks to ``generation`` (never lower an authenticated one), or with ``exact`` set
    them to it (a confirmed restore, a data-key rotation).  ``previous_key`` / ``retired_key``: a rotation's
    old key (``_rollback_mark_value``, ``_retired_mark``); ``retired_vault_id`` the retired vault's id when it
    differs (the v3 upgrade).  The retired-key records of a mark that authenticates under this key (or
    ``previous_key``) are carried forward, newest first, at most ``_ROLLBACK_MARK_RETIRED_MAX``.  A failure never
    blocks an unlock or a save."""
    if strict and outside_marks.backend() is None:
        # On non-Windows systems the restore journal uses its private per-user token store instead.
        return
    try:
        for kind, name in _rollback_mark_names(path, vault_id):
            mark = _read_rollback_mark(name, kind, anchor_key, vault_id, path)
            if not exact:
                if mark.state == "unreadable":
                    continue
                if mark.state == "ok" and (
                        mark.generation > generation
                        or (mark.generation == generation and mark.settled
                            and (kind == "path" or mark.place == _mark_place(path)))):
                    continue
            elif not (mark.state == "ok" and mark.own) and previous_key is not None:
                mark = _read_rollback_mark(name, kind, previous_key, vault_id, path)  # mid-rotation: the old key
            retired = list(mark.retired or []) if mark.state == "ok" and mark.own else []
            if retired_key is not None:
                retired.insert(0, _retired_mark(retired_key, kind, generation,
                                                vault_id if retired_vault_id is None else retired_vault_id, path))
            value = _rollback_mark_value(anchor_key, kind, generation, vault_id, path,
                                         previous_key=previous_key,
                                         retired=retired[:_ROLLBACK_MARK_RETIRED_MAX])
            written = outside_marks.write(name, value)
            if not written and strict:
                raise VaultError("Could not persist restore rollback protection")
            if strict:
                verified = _read_rollback_mark(name, kind, anchor_key, vault_id, path)
                if (verified.state != "ok" or not verified.own or verified.generation != generation
                        or (kind == "id" and verified.place != _mark_place(path))):
                    raise VaultError("Could not verify restore rollback protection")
    except Exception as exc:  # noqa: BLE001 - regular mark updates are best effort
        if strict:
            if isinstance(exc, VaultError):
                raise
            raise VaultError("Could not verify restore rollback protection") from exc
        _LOG.warning("Could not update the rollback mark for %s.", Path(path).name)


def forget_rollback_marks(path: Path | str) -> None:
    """Best effort: delete the rollback marks of the vault at ``path`` (its path mark, and its vault-id mark when
    the file is still there to name it), for a vault being removed for good (the duress vault, an erased
    profile), so the store does not keep a value computed from its path.  Call it before the files go."""
    path = Path(path)
    names = [outside_marks.name_for(_ROLLBACK_MARK_PURPOSE, path)]
    vault_id = _vault.header_vault_id(path)
    if vault_id:
        names.append(outside_marks.name_for_id(_ROLLBACK_ID_MARK_PURPOSE, vault_id))
    for name in names:
        outside_marks.delete(name)
