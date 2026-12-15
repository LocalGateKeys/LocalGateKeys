"""Sync bridge limits, record namespaces, errors and result types (re-exported by vault_bridge)."""
from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..transfer import LOCAL_TRUST_SCOPE_KEYS
from ..vault import (
    VaultError,
)
from .engine import ItemState

_log = logging.getLogger("localvault.sync.vault_bridge")

MAX_SYNC_RECORDS = 20_000
#: Format number carried by every synced wrapper but a typed item with custom fields; the only one
#: ``entry``, ``collection``, licence and emergency plan states take (a larger one needs a newer app).
ITEM_WRAPPER_SCHEMA = 1
#: Custom fields on every item kind (contract 2026-11-18 F2): the wrapper schema of an ``item`` whose kind is
#: not ``note`` and whose normal-form payload holds a non-empty ``fields`` list.  Older builds answer
#: ``update-needed`` for that item alone instead of ``bad-remote``.
FIELDS_WRAPPER_SCHEMA = 2
#: The newest schema an ``item`` state may carry; above it is ``update-needed``.
ITEM_SCHEMA_MAX = FIELDS_WRAPPER_SCHEMA
TOMBSTONE_MAX_AGE_DAYS = 365
CONFLICT_SUFFIX = " (sync conflict)"
LOCAL_ONLY_ITEM_FIELDS = ("revision", "collection_ids")
LOCAL_ONLY_ITEM_PAYLOAD_FIELDS = ("document_ids",)
LOCAL_ONLY_ENTRY_FIELDS = ("site_icon", "collection_ids")
LOCAL_ONLY_ENTRY_SCOPE_FIELDS = LOCAL_TRUST_SCOPE_KEYS
LOCAL_ONLY_ENTRY_POLICY_FIELDS = ("sign_in",)
ENTRY_FIELDS = frozenset({
    "id", "kind", "label", "username", "password", "scope", "created_at", "updated_at",
    "favorite", "tags", "notes", "totp", "recovery_codes", "custom_fields", "policy",
    "password_history", "site_icon", "collection_ids",
})
_DESKTOP_BINDING_MODES = frozenset({"strict", "embedded_web_volatile", "dynamic_layout", "discord_stable"})
# Bounds of the vault's own credential writers: set_details (tags 20 x 40,
# recovery codes 100 x 512, custom fields 50, notes 20000), set_entry_extras
# (totp and custom-field dicts stored as given, custom fields cut to 50) and
# upsert_web/_apply_entry_fields (password history written cut to 5, read up to 10:
# vault.PASSWORD_HISTORY_READ_LIMIT, so a newer peer writing 10 rows still syncs).
_MAX_ENTRY_TAGS = 20
_MAX_RECOVERY_CODES = 100
_MAX_CUSTOM_FIELDS = 50
_MAX_PASSWORD_HISTORY = 10
_MAX_SMALL_DICT_KEYS = 16
_MAX_SCALAR_TEXT = 4096
_MAX_ENTRY_BYTES = 512 * 1024
# vault._validate_next_release_state rejects a catalog with more history rows.
_MAX_SAVED_HISTORY_ROWS = 20_000
UNSYNCED_ITEM_KINDS = frozenset({"document"})
ENTRY_KINDS = frozenset({"web", "desktop"})
# The credential validator's label bound (vault._validate_legacy_payload).
_MAX_ENTRY_LABEL = 512
_MAX_INT53 = 2**53 - 1
_MAX_INT63 = 2**63 - 1
_META_KEYS = frozenset({"digest", "body", "updated_at", "vv", "deleted", "deleted_at"})
#: Namespace and id prefix of licence states; no entry or item may use the prefix.
LICENSE_NS = "license"
LICENSE_ID_PREFIX = "lic:"
#: Most licences ``payload["sync_licenses"]`` keeps.
MAX_SYNC_LICENSES = 16
#: ``payload`` key of the share groups' change bookkeeping: ``{collection_id: <sync_meta shape>}``.
SHARE_META_KEY = "share_sync_meta"
#: Field merge (contract 2026-12-01 F3): ``payload`` keys of the device-local sync base stores, the personal
#: group's ``{"version": 1, "items": {id: [entry, ...]}}`` and ``{collection_id: <that shape>}`` for the share
#: groups.  Never synced, never exported; a malformed store only means "no base" (today's merge).
SYNC_BASES_KEY = "sync_bases"
SHARE_BASES_KEY = "share_sync_bases"
# Device-local exact conflict provenance (never synced or exported).
SYNC_SIBLINGS_KEY = "sync_siblings"
SHARE_SIBLINGS_KEY = "share_sync_siblings"
BASE_MAX_ENTRIES = 4
BASE_MAX_VVS = 4
BASE_MAX_AGE_DAYS = 90
BASE_MAX_BYTES = 4 * 1024 * 1024
#: Item fields that stay local in a share group (the collection tag is published as ``[collection_id]``):
#: each person keeps their own tags and favourites.
SHARE_LOCAL_ONLY_ITEM_FIELDS = ("revision", "tags", "favorite")
#: Personal collections (sub-plan 07 Task 4): the namespace of the collection states and their id
#: prefixes (catalog rows, item memberships, share links).  No entry or item may use a prefix.
COLLECTION_NS = "collection"
CATALOG_ID_PREFIX = "col:"
MEMBERSHIP_ID_PREFIX = "cm:"
LINK_ID_PREFIX = "csl:"
COLLECTION_ID_PREFIXES = (CATALOG_ID_PREFIX, MEMBERSHIP_ID_PREFIX, LINK_ID_PREFIX)
#: ``payload`` key of the share links learned from this person's other devices:
#: ``{collection_id: {"mode": "read"|"edit", "role": "owner"|"member"}}``.
LINKS_KEY = "collection_links"
_CATALOG_FIELDS = ("id", "name", "description", "created_at", "updated_at")
_LINK_MODES = frozenset({"read", "edit"})
_LINK_ROLES = frozenset({"owner", "member"})
#: Emergency access (sub-plan 08): namespace and the one state id of the owner's plan record.
HEIR_NS = "heir"
HEIR_STATE_ID = "heir:plan"
_HEIR_PREF = "heir_plan"
#: Custom item icons (contract 2026-11-30): namespace and id prefix of the per-item icon states.  No entry or
#: item may use the prefix.
ICON_NS = "icon"
ICON_ID_PREFIX = "ic:"
#: A synced picture: at most this many decoded PNG bytes, each side 1..ICON_MAX_SIDE pixels.
ICON_PNG_MAX_BYTES = 32 * 1024
ICON_MAX_SIDE = 256
#: Most picture icons one vault may choose (apply does not enforce it).
MAX_PICTURE_ICONS = 300


class BridgeError(VaultError):
    """Sync data could not be read from or applied to the vault.

    ``reason`` is a stable code, else None: ``"trash-full"`` and
    ``"history-quota"`` (the user can fix them), ``"history-error"``,
    ``"vault-changed"`` (``apply``
    refused because a record changed locally after the view was taken; take a
    fresh view and retry) and ``"bad-remote"`` (``apply`` rejected the remote
    state named by ``item_id``).
    """

    def __init__(self, message: str, *, reason: str | None = None, item_id: str | None = None) -> None:
        super().__init__(f"{reason}: {message}" if reason else message)
        self.reason = reason
        self.item_id = item_id


@dataclass(frozen=True)
class ApplyReport:
    """``skipped``: (id, reason) of local records that cannot be read for sync;
    outcome entries for them were dropped instead of overwriting them."""

    applied: int
    deleted: int
    conflicts: int
    skipped: tuple[tuple[str, str], ...] = ()
    #: Licence bundles received in this apply that verified (stored or already known).
    licenses: tuple[dict[str, Any], ...] = ()
    #: Entries and items of this apply that combined two concurrent versions with no conflict copy
    #: (``MergeOutcome.merged``, contract 2026-12-01).
    merged: int = 0


class LocalView(dict[str, Any]):
    """``local_view`` result: id -> ItemState, plus ``skipped`` {id: reason}.

    A skipped record is a live local record that fails validation.  It gets
    no state (so it is never published as deleted) and its meta is untouched.
    """

    def __init__(self, states: Mapping[str, ItemState] | tuple[()] = (), skipped: Mapping[str, str] | None = None) -> None:
        super().__init__(states)
        self.skipped: dict[str, str] = dict(skipped or {})
