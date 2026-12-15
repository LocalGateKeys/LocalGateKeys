"""Licence records in sync (re-exported by vault_bridge)."""
from __future__ import annotations

import copy
import json
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from .. import licensing
from ..updates import canonical_json
from .engine import ItemState
from .vault_bridge_types import (
    ITEM_WRAPPER_SCHEMA,
    LICENSE_ID_PREFIX,
    LICENSE_NS,
    MAX_SYNC_LICENSES,
    BridgeError,
)

if TYPE_CHECKING:
    from . import vault_bridge as _bridge
else:  # looked up on vault_bridge when used, so a monkeypatched vault_bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.sync.vault_bridge")


# --- licence states ----------------------------------------------------------------------


def _is_license_id(item_id: Any) -> bool:
    return isinstance(item_id, str) and item_id.startswith(LICENSE_ID_PREFIX)


def _license_wrapper(bundle: Mapping[str, Any]) -> dict[str, Any]:
    return {"ns": LICENSE_NS, "schema": ITEM_WRAPPER_SCHEMA, "updated_at": 0,
            "record": copy.deepcopy(dict(bundle))}


def _verified_license(bundle: Any) -> licensing.License | None:
    """The licence a stored bundle carries when it verifies and is not revoked, else None."""
    try:
        lic = licensing.verify_bundle(bundle)
    except licensing.LicenseError:
        return None
    return None if lic.license_id in licensing._cached_revoked_ids() else lic


def _stored_licenses(payload: Mapping[str, Any]) -> dict[str, Any]:
    stored = payload.get("sync_licenses")
    return stored if isinstance(stored, dict) else {}


def _published_licenses(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """state id -> wrapper of every licence this device publishes.

    The vault's own licence copy and the licences received by sync
    (``payload["sync_licenses"]``), each only while it verifies and is not
    revoked.  The vault copy wins over a received licence at the same id.
    Nothing while ``licensing.removal_pending()``.
    """
    if not licensing.LICENSE_KEYS or licensing.removal_pending():
        # While a removal is pending this PC publishes no licence at all, received ones included.
        return {}
    out: dict[str, dict[str, Any]] = {}
    candidates: list[tuple[str | None, Any]] = []
    copy_bundle = payload.get("license")
    if isinstance(copy_bundle, dict):
        candidates.append((None, copy_bundle))
    candidates.extend((sid, bundle) for sid, bundle in _stored_licenses(payload).items())
    for key, bundle in candidates:
        lic = _verified_license(bundle)
        if lic is None:
            continue
        sid = licensing.sync_state_id(lic.license_id)
        if key is not None and key != sid:
            continue
        try:
            out.setdefault(sid, _license_wrapper(_json_copy(bundle)))
        except (TypeError, ValueError):
            continue
    return out


def published_licenses(session: Any) -> tuple[dict[str, Any], ...]:
    """The licence bundles this vault publishes (vault copy and received ones), sorted by state id."""
    published = _published_licenses(session._require_typed_catalog())
    return tuple(published[sid]["record"] for sid in sorted(published))


def licenses_in_views(views: Iterable[Any]) -> tuple[dict[str, Any], ...]:
    """The verified, unrevoked licence bundles peer *views* carry; touches no vault.

    For licence-only sync on a free PC (``SyncService(licence_only=True)``):
    only live states in the ``license`` namespace whose bundle verifies and
    hashes to its state id count; every other state is ignored.  At most
    ``MAX_SYNC_LICENSES`` per view.
    """
    out: list[dict[str, Any]] = []
    for view in views:
        found = 0
        for state in getattr(view, "states", ()) or ():
            if found >= MAX_SYNC_LICENSES:
                break
            if not isinstance(state, ItemState) or state.deleted or not _is_license_id(state.item_id):
                continue
            item = state.item
            if not isinstance(item, dict) or item.get("ns") != LICENSE_NS or "updated_at" not in item:
                continue
            if _bridge._quiet_license(state):
                continue  # revoked, or no licence keys in this build
            try:
                out.append(_bridge._unwrap_license(state, item, is_copy=False))
            except BridgeError:
                continue
            found += 1
    return tuple(out)


def _json_copy(value: Any) -> Any:
    """A plain-JSON deep copy of *value* (canonical round trip)."""
    return json.loads(canonical_json(value))
