"""Canonical sync form of vault entries and wrappers (re-exported by vault_bridge)."""
from __future__ import annotations

import copy
import hashlib
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from localvault.module_lookup import ModuleLookup

from ..item_schema import (
    ItemSchemaError,
    validate_collection_ids,
    validate_item,
    validate_web_urls,
)
from ..origin import OriginError
from ..totp import _DIGITS as TOTP_DIGITS
from ..totp import _PERIOD_RANGE as TOTP_PERIOD_RANGE
from ..totp import TotpError
from ..totp_lock import check_totp_dict
from ..updates import canonical_json
from ..vault import (
    LEGACY_FORMAT_VERSION,
    VaultError,
    VaultLockedError,
    _validate_legacy_payload,
    _validated_sha256,
    _validated_text,
)
from .engine import EngineError, bump
from .vault_bridge_types import (
    _DESKTOP_BINDING_MODES,
    _MAX_CUSTOM_FIELDS,
    _MAX_ENTRY_BYTES,
    _MAX_ENTRY_TAGS,
    _MAX_INT53,
    _MAX_INT63,
    _MAX_PASSWORD_HISTORY,
    _MAX_RECOVERY_CODES,
    _MAX_SCALAR_TEXT,
    _MAX_SMALL_DICT_KEYS,
    FIELDS_WRAPPER_SCHEMA,
    ITEM_WRAPPER_SCHEMA,
    LOCAL_ONLY_ENTRY_FIELDS,
    LOCAL_ONLY_ENTRY_POLICY_FIELDS,
    LOCAL_ONLY_ENTRY_SCOPE_FIELDS,
    LOCAL_ONLY_ITEM_FIELDS,
    LOCAL_ONLY_ITEM_PAYLOAD_FIELDS,
    SHARE_LOCAL_ONLY_ITEM_FIELDS,
    BridgeError,
)

if TYPE_CHECKING:
    from . import vault_bridge as _bridge
else:  # looked up on vault_bridge when used, so a monkeypatched vault_bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.sync.vault_bridge")


# --- helpers -----------------------------------------------------------------------------


def _check_lease(session: Any, lease: Any) -> None:
    """Raise unless the vault is unlocked and *lease* is still valid.

    *lease* is an object with a ``check()`` method, or a zero-argument
    callable, that raises when the unlock session it was issued for has ended.
    """
    if not getattr(session, "is_unlocked", False):
        raise VaultLockedError("Vault is locked")
    check: Callable[[], Any] | None = getattr(lease, "check", None)
    if check is None and callable(lease):
        check = lease
    if check is None:
        raise BridgeError("A sync lease is required")
    check()


def _check_now(now: Any) -> int:
    if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= _MAX_INT53:
        raise BridgeError("Sync clock value is malformed")
    return now


def _check_device(device_id: Any) -> str:
    try:
        bump({}, device_id)
    except EngineError as exc:
        raise BridgeError(f"Sync device id is malformed: {exc}") from None
    return cast(str, device_id)


def wrapper_digest(wrapper: Mapping[str, Any]) -> str:
    """sha256 hex of the canonical JSON of a synced wrapper."""
    return hashlib.sha256(canonical_json(wrapper)).hexdigest()


def _int_field(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_INT63:
        raise VaultError(f"Credential {name} is malformed")
    return value


def _scalar(value: Any, name: str) -> None:
    """A JSON scalar within bounds (what set_entry_extras can store)."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -_MAX_INT63 <= value <= _MAX_INT63:
            raise VaultError(f"{name} is out of range")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise VaultError(f"{name} is malformed")
        return
    if isinstance(value, str):
        _validated_text(value, name, _MAX_SCALAR_TEXT, allow_empty=True)
        return
    raise VaultError(f"{name} is malformed")


def _scalar_dict(value: Any, name: str) -> None:
    if not isinstance(value, dict) or len(value) > _MAX_SMALL_DICT_KEYS:
        raise VaultError(f"{name} is malformed")
    for key, item in value.items():
        _validated_text(key, f"{name} key", 100, allow_empty=False)
        _scalar(item, name)


def _check_totp_fields(totp: Mapping[str, Any]) -> None:
    """Type the TOTP keys the app reads (as set_details writes them); extra scalar keys pass.

    Export and the login editor call ``int()`` on digits/period, so a text or
    None value there would crash them.
    """
    for name in ("secret", "algorithm", "sealed"):
        if name in totp and not isinstance(totp[name], str):
            raise VaultError(f"TOTP {name} must be text")
    if "digits" in totp and (type(totp["digits"]) is not int or totp["digits"] not in TOTP_DIGITS):
        raise VaultError("TOTP digits are unsupported")
    if "period" in totp and (type(totp["period"]) is not int
                             or not TOTP_PERIOD_RANGE[0] <= totp["period"] <= TOTP_PERIOD_RANGE[1]):
        raise VaultError("TOTP period is unsupported")
    # 2FA lock (docs/superpowers/specs/2026-12-02-totp-lock.md section 6): ``sealed`` + ``lock`` instead of
    # ``secret``; both ``secret`` and ``sealed`` is rejected.
    check_totp_dict(totp)


def _check_totp_record(totp: Any) -> None:
    """A record-level ``totp``: a small dict of scalars (its ``lock`` a dict of scalars) with typed keys."""
    if not isinstance(totp, dict):
        raise VaultError("TOTP is malformed")
    _scalar_dict({key: value for key, value in totp.items() if key != "lock"}, "TOTP")
    if "lock" in totp:
        _scalar_dict(totp["lock"], "TOTP lock")
    _check_totp_fields(totp)


def _canonical_scope(kind: str, scope: dict[str, Any]) -> None:
    """Validate a credential scope in place with the vault's binding validators.

    Keys beyond the ones checked here are kept (the vault's writers preserve
    other scope keys); their size is covered by the record bound.
    """
    for key in scope:
        if not isinstance(key, str):
            raise VaultError("Credential scope keys must be text")
    if kind == "web":
        if "urls" in scope:
            scope["urls"] = validate_web_urls(scope["urls"])
        return
    _validated_text(scope.get("exe_path"), "exe_path", 32768, allow_empty=False)
    scope["exe_sha256"] = _validated_sha256(cast(str, scope.get("exe_sha256")))
    _validated_text(scope.get("window_title"), "window_title", 1024, allow_empty=False)
    fingerprint = scope.get("control_fingerprint")
    if not isinstance(fingerprint, list) or not fingerprint or not all(isinstance(v, dict) for v in fingerprint):
        raise VaultError("control_fingerprint is malformed")
    for name in ("username_selector", "password_selector", "signer"):
        if scope.get(name) is not None and not isinstance(scope[name], dict):
            raise VaultError(f"{name} is malformed")
    if scope.get("binding_mode", "strict") not in _DESKTOP_BINDING_MODES:
        raise VaultError("Unsupported desktop binding mode")
    if "embedded_web_fill_approved" in scope and type(scope["embedded_web_fill_approved"]) is not bool:
        raise VaultError("embedded_web_fill_approved is malformed")


def _canonical_entry(record: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one credential strictly and return its canonical stored form.

    Runs the vault's credential validator (text bounds, canonical origin,
    normalized policy) plus the bounds the vault's own setters enforce, and
    rejects fields no setter writes.  Raises VaultError, ItemSchemaError or
    TotpError.
    """
    rec = copy.deepcopy(dict(record))
    unknown = set(rec) - _bridge.ENTRY_FIELDS
    if unknown:
        raise VaultError(f"Credential contains unsupported fields: {sorted(unknown)}")
    # Strict: a stored origin the current rules refuse is tolerated only inside
    # its own vault (never filled); it is not synced to other devices.
    _validate_legacy_payload({"version": LEGACY_FORMAT_VERSION, "entries": [rec], "trash": []},
                             strict_origins=True)
    for name in ("created_at", "updated_at"):
        if name in rec:
            _int_field(rec[name], name)
    if "favorite" in rec and type(rec["favorite"]) is not bool:
        raise VaultError("Credential favorite is malformed")
    tags = rec.get("tags", [])
    if not isinstance(tags, list) or len(tags) > _MAX_ENTRY_TAGS:
        raise VaultError("Credential tags are malformed")
    for tag in tags:
        _validated_text(tag, "tag", 40, allow_empty=False)
    if "notes" in rec:
        _validated_text(rec["notes"], "notes", 20000, allow_empty=True)
    codes = rec.get("recovery_codes", [])
    if not isinstance(codes, list) or len(codes) > _MAX_RECOVERY_CODES:
        raise VaultError("Credential recovery codes are malformed")
    for code in codes:
        _validated_text(code, "recovery code", 512, allow_empty=False)
    fields = rec.get("custom_fields", [])
    if not isinstance(fields, list) or len(fields) > _MAX_CUSTOM_FIELDS:
        raise VaultError("Custom fields are malformed")
    for row in fields:
        _scalar_dict(row, "custom field")
    totp = rec.get("totp")
    if totp is not None:
        _check_totp_record(totp)
    history = rec.get("password_history", [])
    if not isinstance(history, list) or len(history) > _MAX_PASSWORD_HISTORY:
        raise VaultError("Password history is malformed")
    canonical_history = []
    for row in history:
        if not isinstance(row, dict) or set(row) - {"password", "changed_at", "replaced_at"}:
            raise VaultError("Password history is malformed")
        changed = row.get("changed_at", row.get("replaced_at"))  # older builds wrote replaced_at
        canonical_history.append({
            "password": _validated_text(row.get("password"), "password", 4096, allow_empty=True),
            "changed_at": _int_field(changed, "password history time"),
        })
    if "password_history" in rec:
        rec["password_history"] = canonical_history
    if "site_icon" in rec and not isinstance(rec["site_icon"], str):
        raise VaultError("Credential icon is malformed")
    if "collection_ids" in rec:
        rec["collection_ids"] = validate_collection_ids(rec["collection_ids"])  # local only: stripped from views
    _canonical_scope(rec["kind"], rec["scope"])
    try:
        size = len(canonical_json(rec))
    except (TypeError, ValueError, RecursionError):
        raise VaultError("Credential holds unsupported values") from None
    if size > _MAX_ENTRY_BYTES:
        raise VaultError("Credential is too large")
    return rec


@dataclass(frozen=True)
class _Scope:
    """A share group's view of the vault: only items tagged with *collection_id*."""

    collection_id: str
    read_only: bool  # this device may not publish local changes (member of a read-only share)


def _scope_for(session: Any, collection_id: Any) -> _Scope | None:
    """The share scope of *collection_id* (None: the personal group); ``not-shared`` unless shared here."""
    if collection_id is None:
        return None
    payload = session._require_typed_catalog()
    rows = payload.get("collections", [])
    row = None
    if isinstance(rows, list) and isinstance(collection_id, str):
        row = next((r for r in rows if isinstance(r, dict) and r.get("id") == collection_id), None)
    if row is None or not row.get("shared_group_id"):
        raise BridgeError("That collection is not shared", reason="not-shared")
    from .share_group import read_only_collection_ids

    return _Scope(collection_id, collection_id in read_only_collection_ids(session))


def _tagged(record: Any, scope: _Scope) -> bool:
    ids = record.get("collection_ids") if isinstance(record, dict) else None
    return isinstance(ids, list) and scope.collection_id in ids


def _in_share(current: tuple[str, Mapping[str, Any]], scope: _Scope) -> bool:
    """Whether the live record *current* (``(ns, record)``) is in the share: a typed item tagged with it.

    A login the user put into the shared collection stays personal: never published, replaced or deleted
    through the share.
    """
    return current[0] == "item" and _tagged(current[1], scope)


def _strip_entry_local(rec: dict[str, Any]) -> None:
    for name in LOCAL_ONLY_ENTRY_FIELDS:
        rec.pop(name, None)
    for container, names in (("scope", LOCAL_ONLY_ENTRY_SCOPE_FIELDS),
                             ("policy", LOCAL_ONLY_ENTRY_POLICY_FIELDS)):
        value = rec.get(container)
        if isinstance(value, dict):
            for name in names:
                value.pop(name, None)


def _rank_updated_at(record: Mapping[str, Any]) -> int:
    """The engine's newest-edit rank value: the record's updated_at, else 0."""
    value = record.get("updated_at", 0)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_INT53:
        return 0
    return value


def normal_form(ns: str, record: Mapping[str, Any], scope: _Scope | None = None) -> dict[str, Any]:
    """Normalized record minus local-only fields (in a share: tagged with only its collection)."""
    if ns == "entry":
        if scope is not None:
            raise VaultError("Logins are not shared through a collection")
        rec = _canonical_entry(record)
        _strip_entry_local(rec)
        return rec
    rec = validate_item(copy.deepcopy(dict(record)))
    for name in (LOCAL_ONLY_ITEM_FIELDS if scope is None else SHARE_LOCAL_ONLY_ITEM_FIELDS):
        rec.pop(name, None)
    for name in LOCAL_ONLY_ITEM_PAYLOAD_FIELDS:
        rec["payload"].pop(name, None)
    if scope is not None:
        rec["collection_ids"] = [scope.collection_id]
    return rec


def wrapper_schema(ns: str, record: Mapping[str, Any]) -> int:
    """The wrapper schema of *record* under *ns* (contract 2026-11-18 F2).

    ``FIELDS_WRAPPER_SCHEMA`` for an ``item`` whose kind is not ``note`` and whose payload holds a non-empty
    ``fields`` list, else ``ITEM_WRAPPER_SCHEMA``.  It depends only on the record, so every device writes the
    same wrapper for the same record (live states, conflict copies and shared-collection views alike).
    """
    if ns != "item" or not isinstance(record, Mapping) or record.get("kind") == "note":
        return ITEM_WRAPPER_SCHEMA
    payload = record.get("payload")
    rows = payload.get("fields") if isinstance(payload, Mapping) else None
    return FIELDS_WRAPPER_SCHEMA if isinstance(rows, list) and rows else ITEM_WRAPPER_SCHEMA


def _wrapper(ns: str, record: Mapping[str, Any], scope: _Scope | None = None) -> dict[str, Any]:
    try:
        rec = normal_form(ns, record, scope)
    except (VaultError, ItemSchemaError, TotpError, OriginError) as exc:
        raise BridgeError(f"Vault record {record.get('id')!r} is malformed: {exc}") from None
    out = {"ns": ns, "schema": wrapper_schema(ns, rec), "updated_at": _rank_updated_at(rec), "record": rec}
    if ns == "item" and rec.get("kind") == _bridge.DOCUMENT_KIND:
        out["attachment"] = _bridge._document_ref(rec)
    return out
