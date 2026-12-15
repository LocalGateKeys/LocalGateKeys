"""Bridge between the vault payload and the pure version-vector merge engine.

``local_view`` turns the unlocked vault into engine ``ItemState`` values and
``apply`` writes a ``MergeOutcome`` back.  Both refuse to run unless the
caller's lease is still valid, and every write happens in one
``session.transaction()`` so a failure leaves the vault untouched.

What syncs
----------
* Website and desktop logins (``payload["entries"]``) as namespace ``"entry"``
  and typed items (``payload["items"]``) as namespace ``"item"``.  The engine
  sees ``{"ns": ..., "updated_at": int, "record": <record minus local-only
  fields>}``; ``updated_at`` mirrors the record's (int in 0..2**53-1, else 0)
  so the engine's newest-edit rule ranks concurrent edits.  The state id is
  the record id, and the same id in both lists (live or trashed) is an error.
* Credentials are validated against what the vault's own writers can
  produce: an allowlist of top-level fields, the vault's credential
  validator, and the writers' types and bounds (tags 20 x 40, notes 20000,
  recovery codes 100 x 512, password history 10 rows read, custom fields 50 and
  TOTP as small dicts of JSON scalars, the desktop binding's typed keys;
  other scope keys are kept).  A remote record that fails is rejected with
  ``BridgeError``.  A local record that fails is skipped
  (``LocalView.skipped`` / ``ApplyReport.skipped``): no state, meta untouched,
  never overwritten, and every other record still syncs.
* Wrapper schema (custom fields on every kind, 2026-11-18): a typed item of a kind other than ``note``
  whose normal-form payload has a non-empty ``fields`` list is published with ``"schema": 2``
  (``wrapper_schema``); every other state keeps ``"schema": 1``, byte for byte.  An ``item`` state is
  accepted at schema 1 or 2 (3 and above are ``update-needed``); ``entry``, ``collection``, licence and
  emergency plan states take schema 1 only and answer ``update-needed`` to 2.
* Typed ``document`` items sync (2026-10-29): inside ``local_view`` / ``apply`` their
  wrapper carries one more key, ``attachment`` (``attachment_sync.AttachmentRef``),
  and a received one is applied only once its file was imported
  (``attachment-missing`` otherwise).  Transports leave them out of views for
  older readers (``publishable``).  Outside those two calls they stay invisible.
* The Pro licence as namespace ``"license"``: ``{"ns": "license", "schema": 1,
  "updated_at": 0, "record": <signed bundle>}`` under the state id
  ``licensing.sync_state_id(license_id)``.  Published: the vault's licence copy
  and ``payload["sync_licenses"]`` (state id -> bundle, received licences,
  at most ``MAX_SYNC_LICENSES``), each only while it verifies and is not
  revoked, and none at all while ``licensing.removal_pending()``.  A received licence must verify and hash to its state id (else
  ``bad-remote``); it is stored in ``sync_licenses``, never in entries or
  items, and listed in ``ApplyReport.licenses``.  Licences are only added: a
  tombstone never deletes one (a published one is republished above it), the
  same id with other bytes is ``bad-remote`` (the vault copy wins at publish;
  an engine conflict copy of a licence is dropped without a word), an
  unpublished one is never tombstoned, and a revoked licence (or any licence in
  a build without licence keys) is dropped without a write.  A licence signed
  with a well-formed but unknown key id or an unknown algorithm, or correctly
  signed in a newer format, is ``update-needed``; a malformed key id is ``bad-remote``.
* The emergency access plan (sub-plan 08) as namespace ``"heir"`` under the one state id
  ``"heir:plan"``: ``{"ns": "heir", "schema": 1, "updated_at": <the plan's created>, "record": <the plan
  record without its local-only keys>}`` (``heir.synced_record``: the plan's signing key, holder keys,
  backup public key, check and refused request ids, ``stale`` and ``denied`` always present).  It lives in
  ``payload["preferences"]["heir_plan"]``, so any of the owner's devices can deny or grant.  The engine's
  newest-``updated_at`` rule makes the newest plan win; on apply the same plan merges with the local one
  (``heir.merge_synced``: ``denied`` is the union, ``stale`` either side's) and a merged result that differs
  from the remote is a local edit, so it travels back.  A conflict copy of the plan is never stored: its
  refused ids are merged into the local plan the same way.  ``folder`` (this device's path) and ``home``
  (made here) never sync.  ``heir.remove_plan`` publishes a tombstone, and a remote tombstone removes the plan.
  Transports publish the ``heir:plan`` state only to peers that advertise the ``heir`` feature
  (``publishable(heir=...)``: a signed ``attachments/<device>.lgkheircap`` in a folder, ``heir_peers`` on
  Wi-Fi), so older desktops and the phone apps never see a namespace they would refuse.
* Both lists share the vault's trash (``payload["trash"]``, records
  ``{"entry": record, "deleted_at": int}``).  A trashed or purged record is a
  local delete; remote deletes move records to that trash and never purge.

Local-only fields (never synced, kept per device)
-------------------------------------------------
* Items: ``revision`` (a per-device edit counter used for optimistic edit
  checks and history snapshots), ``collection_ids`` (membership syncs as its own
  ``cm:`` state, "Personal collections") and ``payload.document_ids`` (links to document items, which do not
  sync; syncing them would leave dangling links that block later edits).
* Entries: ``site_icon`` - display metadata written in the background by the
  icon fetcher/browser capture without touching ``updated_at``.  Syncing it
  would turn every icon fetch into an edit that conflicts with real password
  edits on other devices.
* Entries: ``collection_ids`` (2026-11-18: every kind may be in collections) - a login's membership
  syncs as its own ``cm:`` state, exactly as an item's does.  It is never part of the entry record, so a
  peer never sees a new field on a login, and a membership change (which leaves ``updated_at`` alone)
  never changes the entry's digest.  An incoming entry keeps this device's collections.
* Entries, per-device trust (the same keys ``transfer`` never exports,
  ``transfer.LOCAL_TRUST_SCOPE_KEYS``): ``scope.sign_in_selector``,
  ``scope.embedded_web_fill_approved``, ``scope.browser_approval(s)``,
  ``scope.sync_pairing``, ``scope.pairing_secret``, ``scope.pairing_state``
  and ``policy.sign_in``.  An approval given on one PC never applies on
  another.  On apply each device keeps its own values from the live or
  trashed record; new records get ``embedded_web_fill_approved = False``
  (desktop) and ``sign_in = "never"``.
* ``payload["preferences"]["item_icons"]`` (custom item icons: picture, logo or glyph) is outside every
  record, so an icon never changes an item's digest; the choice syncs as its own ``ic:`` state
  ("Custom item icons" below).
* Every other entry field is user-authored and syncs: the rest of ``scope``
  (the desktop binding), ``policy`` fill/master-password/save-prompt choices,
  ``tags``, ``notes``, ``totp``, ``recovery_codes``, ``custom_fields`` and
  ``password_history``.  Entries carry no usage counters or last-used stamps.
* A local-only change that also moves ``updated_at`` (a collection move, a
  trust approval) is not a sync edit: when nothing else in the synced content
  changed, the view keeps the last synced ``updated_at`` (meta ``body`` /
  ``updated_at``).

Change detection
----------------
``payload["sync_meta"] = {"device_id": str, "items": {id: {"digest", "body",
"updated_at", "vv", "deleted", "deleted_at"}}}`` records, per id, the sha256 of
the canonical JSON of the synced wrapper (``body``: the same without
``updated_at``; ``updated_at``: the published stamp) and its version vector.
Remote tombstones store ``min(deleted_at, now)``; tombstones older than
``TOMBSTONE_MAX_AGE_DAYS`` come from stale devices and are ignored.  A full
trash or history raises ``BridgeError`` with ``reason`` ``"trash-full"`` or
``"history-quota"``.  A live record whose digest
differs from its meta (or that has no meta) is a local edit: ``vv =
engine.bump(vv, device_id)``.  A record in meta that is no longer live becomes
a tombstone with a bumped vector.  After ``apply`` each touched id's meta holds
the digest of the stored content and the merged vector, so the next
``local_view`` does not re-attribute the change to this device.  Stored content
is always the vault-normalized form; if normalization changes an incoming
record, the result is recorded as a local edit (bumped vector) so the
normalized form wins everywhere instead of flapping between devices.

Every commit also feeds the device-local sync base stores (field merge, below): the published wrapper a
commit replaces is remembered with the vector it was published at, before the record changes.

Field merge (contract 2026-12-01)
---------------------------------
``engine.merge`` combines two concurrent live versions of an entry or item field by field over their common
ancestor, the one wrapper this device held at exactly ``meet(local.vv, remote.vv)``; a conflict copy remains
only when the same field (or field group) changed to different values on both devices.  The ancestors live in
``payload["sync_bases"]`` (personal group) and ``payload["share_sync_bases"][collection_id]`` (share groups),
format and rules in ``vault_bridge_bases``: fed by ``Vault._save_locked`` at every commit (R1, R2) and by
``apply`` for both sides of every merged or conflicting pair (R3); pruned after 90 days, when the record is not
live any more (trash, purge, untag) and above 4 MiB; dropped by Reset sync and by leaving a share; never synced
or exported (backups keep ``sync_bases`` like ``sync_meta``, never ``share_sync_bases``).  A missing, malformed
or ambiguous base only means today's rule.  ``merge_inputs`` gives the runner a scope's candidates and
``accept_merged``, which takes a merged wrapper only when ``apply`` would store it byte for byte (a fixed point
of the normal form and the wrapper rule; documents keep a matching ``attachment``).  ``ApplyReport.merged``
counts the ids merged without a copy.

``payload["sync_group"]`` holds the device's sync group membership
(``SyncGroupState``): group key and epoch, the device identity's private keys,
last-seen counters per peer, folder path, LAN peers and install id.

``payload["sync_rejoin"]`` (``KeptIdentity``, 2026-11-17) holds the identity this device had in the
group it last left: Leave keeps it so a later join of the same group reuses the device id instead of
showing up as a second device elsewhere.  It is device-local (bound to the install id, stripped from
every backup, never synced) and dropped by Reset sync, by the join that reuses it and by anything that
says the device was removed (``docs/superpowers/specs/2026-11-17-keep-device-id-on-rejoin-design.md``).

Personal collections (sub-plan 07 Task 4)
-----------------------------------------
Collections and item membership sync between one person's devices as states of namespace
``"collection"`` in the personal group, only in runs whose peers all read them (``collections=True``:
a folder member's signed ``.lgkcol`` capability file, a Wi-Fi peer's ``features`` answer).  Item
records keep their v1 shape (``collection_ids`` stays a local-only item field), so an older peer
never sees a new field: it gets v1 views, its edits keep the newer device's collections, and a run
without collections neither builds nor tombstones collection states (their meta is left alone).

* ``col:<collection id>``: ``{"kind": "collection", "collection_id", "name", "description",
  "created_at", "updated_at"}`` (never ``revision``, ``starter`` or ``shared_group_id``).  Two
  rows of one name merge into the smaller id (its items gain the other's), or, when either is
  shared, the larger id gets " (n)"; the same on every device.  A tombstone deletes the row (items
  stay, their membership goes) unless the collection is shared on this device (republished).
* ``cm:<item id>``: ``{"kind": "membership", "item_id", "collection_ids"}`` (sorted, non-empty; no
  collection is a tombstone).  The item may be of any kind: a typed item or a login (entry).  It waits (no meta) until the item and every named collection are
  here.  Two devices changing one membership at once keep the union (the engine's conflict copy of
  a collection state is never stored).
* ``csl:<collection id>``: ``{"kind": "share-link", "collection_id", "mode", "role"}``, published by
  a device that holds the share (owner or member) and relayed unchanged by the others, stored in
  ``payload["collection_links"]``.  Never the group id, keys, keyring, members, folder or owner key:
  a second device is not in the share and gains no share authority.  A ``read``/``member`` link
  makes the item service refuse edits there (``VaultSession.read_only_collection_ids``).
* Read-only stays read-only across a member's own devices: on a device that holds a read-only share,
  a personal-group edit, delete or membership change of that collection's items, and a rename or
  description change of its catalog row, is refused and this device's version is republished above it
  (with or without collections in the run); nothing reaches the share (its own view publishes no local
  change).  Edit shares: the member's other devices'
  edits flow into the share through the member device, as the member's own edits.
* At most ``MAX_SYNC_RECORDS`` states in all: past that, collection states wait.

Custom item icons (contract 2026-11-30, ``docs/superpowers/specs/2026-11-30-custom-item-icons.md``)
-----------------------------------------------------------------------------------------------
An item's custom icon syncs between one person's devices as ``ic:<item id>`` in namespace ``"icon"``
(``vault_bridge_icons``): ``{"kind": "icon", "item_id", "updated_at"}`` plus exactly one of ``png`` (canonical
base64 of a PNG of at most 32768 bytes, each side 1..256 px, checked on the raw bytes), ``logo`` (a slug, known
here or not) or ``glyph``; the wrapper's ``updated_at`` is the record's.  The automatic icon is a tombstone.
It is stored in ``payload["preferences"]["item_icons"]`` as ``{choice: value, "updated_at": int}``; a local
choice writes ``max(now, previous + 1)``, so the engine's newest-``updated_at`` rule keeps the latest choice,
and a conflict copy is dropped on apply without a word.  Like collections, icon states are built, merged and
published only in runs whose peers all read them (``icons=True``: a folder member's signed ``.lgkicon`` file,
a Wi-Fi peer in ``icon_peers``); a run without icons neither builds nor tombstones them and drops incoming
ones unreported.  Never in a share view, a phone backup restore or an export.

* An icon belongs to a live item: one of an item in Recently deleted or gone is absent (a tombstone; moving
  an item to Recently deleted, the next icon write and every apply drop it), so a restored item is automatic.
* An incoming icon whose item is not live here waits (no meta) and is received again next round.
* An icon of an item that is in the vault but not synced now (unreadable, an unconfirmed passkey) and a
  malformed stored icon are left alone (no state, meta untouched).
* At most ``MAX_PICTURE_ICONS`` pictures may be chosen on this device (apply does not enforce it); past
  ``MAX_SYNC_RECORDS`` states in all, icon states wait.

Shared collections (sub-plan 07)
--------------------------------
``local_view`` and ``apply`` with ``collection_id`` run for a share group (``share_group.py``)
instead of the personal group.  The collection must be shared in this vault (``not-shared``
otherwise).  The personal path is unchanged.  In a share:

* Only typed items whose ``collection_ids`` hold the collection are in the view.  Logins,
  documents (and so every attachment file), licences, the trash, other items and vault settings
  never are, even when the user put a login or document into the shared collection: it stays on this
  person's own devices, and a share peer can neither replace nor delete a login.  A published record carries ``collection_ids == [collection_id]`` (the owner's other
  collections stay private); ``revision``, ``tags``, ``favorite`` and ``payload.document_ids`` stay
  local (each person keeps their own).  An item that
  leaves the collection (untagged, trashed or purged) becomes a tombstone in the share view only,
  so members lose it (to their trash) while the device that untagged it keeps it.  A member's
  edit of an item this device untagged meanwhile is skipped quietly here (the tombstone stays
  published), never refused as ``bad-remote``.
* Incoming records must be typed items claiming exactly ``[collection_id]`` (``bad-remote``
  otherwise) and are stored with this device's own collections plus that one.  A record may only
  replace or restore a local record that is tagged with the collection, or that this share last
  saw as live (its meta): an id of a personal item (live or trashed) is ``bad-remote``, and a
  tombstone for one is recorded in the share's meta without touching the vault.
* Read-only (this device is a member of a ``"read"`` share, ``share_group.read_only_collection_ids``):
  a local change (edit, new tagged item, untag, delete) is never published, its meta is left
  alone, and the owner's version replaces it on the next apply (no ``vault-changed`` refusal).
  The item service refuses such edits up front (``ReadOnlyCollection``); bridge writes run inside
  ``item_service.sync_writes``.
* Bookkeeping lives in ``payload["share_sync_meta"][collection_id]`` (same shape as
  ``sync_meta``), separate from the personal group's.
"""
from __future__ import annotations

from .vault_bridge_applier import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _Applier as _Applier,
)
from .vault_bridge_applier import (
    _Collections as _Collections,
)
from .vault_bridge_applier import (
    _unique_name as _unique_name,
)
from .vault_bridge_apply import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _apply as _apply,
)
from .vault_bridge_apply import (
    _blame as _blame,
)
from .vault_bridge_apply import (
    _is_collection_state as _is_collection_state,
)
from .vault_bridge_apply import (
    _quiet_license as _quiet_license,
)
from .vault_bridge_apply import (
    _unreadable as _unreadable,
)
from .vault_bridge_apply import (
    apply as apply,
)
from .vault_bridge_bases import (
    accept_merged as accept_merged,
)
from .vault_bridge_bases import (
    merge_inputs as merge_inputs,
)
from .vault_bridge_collections import (
    _canonical_uuid as _canonical_uuid,
)
from .vault_bridge_collections import (
    _catalog_record as _catalog_record,
)
from .vault_bridge_collections import (
    _check_collection_record as _check_collection_record,
)
from .vault_bridge_collections import (
    _collection_row_of as _collection_row_of,
)
from .vault_bridge_collections import (
    _collection_rows as _collection_rows,
)
from .vault_bridge_collections import (
    _collection_view as _collection_view,
)
from .vault_bridge_collections import (
    _collection_wrapper as _collection_wrapper,
)
from .vault_bridge_collections import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _CollectionView as _CollectionView,
)
from .vault_bridge_collections import (
    _is_reserved_id as _is_reserved_id,
)
from .vault_bridge_collections import (
    _link_beats as _link_beats,
)
from .vault_bridge_collections import (
    _link_record as _link_record,
)
from .vault_bridge_collections import (
    _membership_record as _membership_record,
)
from .vault_bridge_collections import (
    _own_links as _own_links,
)
from .vault_bridge_collections import (
    _stored_links as _stored_links,
)
from .vault_bridge_collections import (
    is_collection_state_id as is_collection_state_id,
)
from .vault_bridge_documents import (
    _BLOB_IDS as _BLOB_IDS,
)
from .vault_bridge_documents import (
    _DOC_SESSION as _DOC_SESSION,
)
from .vault_bridge_documents import (
    _MAX_BLOB_IDS as _MAX_BLOB_IDS,
)
from .vault_bridge_documents import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    DOCUMENT_KIND as DOCUMENT_KIND,
)
from .vault_bridge_documents import (
    _blob_cache_key as _blob_cache_key,
)
from .vault_bridge_documents import (
    _body_digest as _body_digest,
)
from .vault_bridge_documents import (
    _catalog_row as _catalog_row,
)
from .vault_bridge_documents import (
    _check_remote_document as _check_remote_document,
)
from .vault_bridge_documents import (
    _document_ref as _document_ref,
)
from .vault_bridge_documents import (
    _documents as _documents,
)
from .vault_bridge_documents import (
    _documents_on as _documents_on,
)
from .vault_bridge_documents import (
    _live_meta as _live_meta,
)
from .vault_bridge_documents import (
    _live_records as _live_records,
)
from .vault_bridge_documents import (
    _load_meta as _load_meta,
)
from .vault_bridge_documents import (
    _ns_of as _ns_of,
)
from .vault_bridge_documents import (
    _raw_meta as _raw_meta,
)
from .vault_bridge_documents import (
    _require_attachment as _require_attachment,
)
from .vault_bridge_documents import (
    _store_meta as _store_meta,
)
from .vault_bridge_documents import (
    _tomb_meta as _tomb_meta,
)
from .vault_bridge_documents import (
    _trash_index as _trash_index,
)
from .vault_bridge_documents import (
    _unconfirmed_passkey as _unconfirmed_passkey,
)
from .vault_bridge_documents import (
    _view_wrapper as _view_wrapper,
)
from .vault_bridge_documents import (
    document_refs as document_refs,
)
from .vault_bridge_documents import (
    forget_share_meta as forget_share_meta,
)
from .vault_bridge_documents import (
    is_document_state as is_document_state,
)
from .vault_bridge_documents import (
    prune_tombstones as prune_tombstones,
)
from .vault_bridge_documents import (
    publishable as publishable,
)
from .vault_bridge_documents import (
    remember_blob as remember_blob,
)
from .vault_bridge_entries import (
    _canonical_entry as _canonical_entry,
)
from .vault_bridge_entries import (
    _canonical_scope as _canonical_scope,
)
from .vault_bridge_entries import (
    _check_device as _check_device,
)
from .vault_bridge_entries import (
    _check_lease as _check_lease,
)
from .vault_bridge_entries import (
    _check_now as _check_now,
)
from .vault_bridge_entries import (
    _check_totp_fields as _check_totp_fields,
)
from .vault_bridge_entries import (  # noqa: F401 (re-exported)
    _check_totp_record as _check_totp_record,
)
from .vault_bridge_entries import (
    _in_share as _in_share,
)
from .vault_bridge_entries import (
    _int_field as _int_field,
)
from .vault_bridge_entries import (
    _rank_updated_at as _rank_updated_at,
)
from .vault_bridge_entries import (
    _scalar as _scalar,
)
from .vault_bridge_entries import (
    _scalar_dict as _scalar_dict,
)
from .vault_bridge_entries import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _Scope as _Scope,
)
from .vault_bridge_entries import (
    _scope_for as _scope_for,
)
from .vault_bridge_entries import (
    _strip_entry_local as _strip_entry_local,
)
from .vault_bridge_entries import (
    _tagged as _tagged,
)
from .vault_bridge_entries import (
    _wrapper as _wrapper,
)
from .vault_bridge_entries import (
    normal_form as normal_form,
)
from .vault_bridge_entries import (
    wrapper_digest as wrapper_digest,
)
from .vault_bridge_entries import (
    wrapper_schema as wrapper_schema,
)
from .vault_bridge_heir import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _heir_record as _heir_record,
)
from .vault_bridge_heir import (
    _heir_wrapper as _heir_wrapper,
)
from .vault_bridge_heir import (
    _is_heir_id as _is_heir_id,
)
from .vault_bridge_heir import (
    _local_heir_wrapper as _local_heir_wrapper,
)
from .vault_bridge_heir import (
    _store_heir as _store_heir,
)
from .vault_bridge_heir import (
    _unwrap_heir as _unwrap_heir,
)
from .vault_bridge_icons import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    check_icon_record as check_icon_record,
)
from .vault_bridge_icons import (
    icon_record as icon_record,
)
from .vault_bridge_icons import (
    icon_wrapper as icon_wrapper,
)
from .vault_bridge_icons import (
    is_icon_state_id as is_icon_state_id,
)
from .vault_bridge_icons import (
    png_bytes_ok as png_bytes_ok,
)
from .vault_bridge_icons import (
    png_text_ok as png_text_ok,
)
from .vault_bridge_kept import (
    _KEPT_KEYS as _KEPT_KEYS,
)
from .vault_bridge_kept import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    KEPT_IDENTITY_KEY as KEPT_IDENTITY_KEY,
)
from .vault_bridge_kept import (
    KEPT_IDENTITY_VERSION as KEPT_IDENTITY_VERSION,
)
from .vault_bridge_kept import (
    KeptIdentity as KeptIdentity,
)
from .vault_bridge_kept import (
    drop_kept_identity as drop_kept_identity,
)
from .vault_bridge_kept import (
    kept_identity_for as kept_identity_for,
)
from .vault_bridge_kept import (
    load_kept_identity as load_kept_identity,
)
from .vault_bridge_kept import (
    save_rejoined_state as save_rejoined_state,
)
from .vault_bridge_licences import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _is_license_id as _is_license_id,
)
from .vault_bridge_licences import (
    _json_copy as _json_copy,
)
from .vault_bridge_licences import (
    _license_wrapper as _license_wrapper,
)
from .vault_bridge_licences import (
    _published_licenses as _published_licenses,
)
from .vault_bridge_licences import (
    _stored_licenses as _stored_licenses,
)
from .vault_bridge_licences import (
    _verified_license as _verified_license,
)
from .vault_bridge_licences import (
    licenses_in_views as licenses_in_views,
)
from .vault_bridge_licences import (
    published_licenses as published_licenses,
)
from .vault_bridge_state import (
    _IDENTITY_KEYS as _IDENTITY_KEYS,
)
from .vault_bridge_state import (
    _OPTIONAL_GROUP_KEYS as _OPTIONAL_GROUP_KEYS,
)
from .vault_bridge_state import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    MAX_FOLDER_PATH as MAX_FOLDER_PATH,
)
from .vault_bridge_state import (
    MAX_GROUP_ID as MAX_GROUP_ID,
)
from .vault_bridge_state import (
    MAX_INSTALL_ID as MAX_INSTALL_ID,
)
from .vault_bridge_state import (
    MAX_LAN_PEER_BYTES as MAX_LAN_PEER_BYTES,
)
from .vault_bridge_state import (
    MAX_LAN_PEERS as MAX_LAN_PEERS,
)
from .vault_bridge_state import (
    MAX_MEMBERS_SEEN as MAX_MEMBERS_SEEN,
)
from .vault_bridge_state import (
    MAX_PEERS_SEEN as MAX_PEERS_SEEN,
)
from .vault_bridge_state import (
    MAX_STORED_KEYRING_BYTES as MAX_STORED_KEYRING_BYTES,
)
from .vault_bridge_state import (
    SYNC_GROUP_VERSION as SYNC_GROUP_VERSION,
)
from .vault_bridge_state import (
    SyncGroupState as SyncGroupState,
)
from .vault_bridge_state import (
    _is_public_key_b64 as _is_public_key_b64,
)
from .vault_bridge_state import (
    _json_safe as _json_safe,
)
from .vault_bridge_state import (
    _text as _text,
)
from .vault_bridge_state import (
    acknowledge_vault_rollback as acknowledge_vault_rollback,
)
from .vault_bridge_state import (
    clear_sync_state as clear_sync_state,
)
from .vault_bridge_state import (
    epoch_reset_fields as epoch_reset_fields,
)
from .vault_bridge_state import (
    forget_peer_generation as forget_peer_generation,
)
from .vault_bridge_state import (
    load_sync_state as load_sync_state,
)
from .vault_bridge_state import (
    save_sync_state as save_sync_state,
)
from .vault_bridge_state import (
    sync_only_save as sync_only_save,
)
from .vault_bridge_types import (
    _CATALOG_FIELDS as _CATALOG_FIELDS,
)
from .vault_bridge_types import (
    _DESKTOP_BINDING_MODES as _DESKTOP_BINDING_MODES,
)
from .vault_bridge_types import (
    _HEIR_PREF as _HEIR_PREF,
)
from .vault_bridge_types import (
    _LINK_MODES as _LINK_MODES,
)
from .vault_bridge_types import (
    _LINK_ROLES as _LINK_ROLES,
)
from .vault_bridge_types import (
    _MAX_CUSTOM_FIELDS as _MAX_CUSTOM_FIELDS,
)
from .vault_bridge_types import (
    _MAX_ENTRY_BYTES as _MAX_ENTRY_BYTES,
)
from .vault_bridge_types import (
    _MAX_ENTRY_LABEL as _MAX_ENTRY_LABEL,
)
from .vault_bridge_types import (
    _MAX_ENTRY_TAGS as _MAX_ENTRY_TAGS,
)
from .vault_bridge_types import (
    _MAX_INT53 as _MAX_INT53,
)
from .vault_bridge_types import (
    _MAX_INT63 as _MAX_INT63,
)
from .vault_bridge_types import (
    _MAX_PASSWORD_HISTORY as _MAX_PASSWORD_HISTORY,
)
from .vault_bridge_types import (
    _MAX_RECOVERY_CODES as _MAX_RECOVERY_CODES,
)
from .vault_bridge_types import (
    _MAX_SAVED_HISTORY_ROWS as _MAX_SAVED_HISTORY_ROWS,
)
from .vault_bridge_types import (
    _MAX_SCALAR_TEXT as _MAX_SCALAR_TEXT,
)
from .vault_bridge_types import (
    _MAX_SMALL_DICT_KEYS as _MAX_SMALL_DICT_KEYS,
)
from .vault_bridge_types import (
    _META_KEYS as _META_KEYS,
)
from .vault_bridge_types import (
    CATALOG_ID_PREFIX as CATALOG_ID_PREFIX,
)
from .vault_bridge_types import (
    COLLECTION_ID_PREFIXES as COLLECTION_ID_PREFIXES,
)
from .vault_bridge_types import (
    COLLECTION_NS as COLLECTION_NS,
)
from .vault_bridge_types import (
    CONFLICT_SUFFIX as CONFLICT_SUFFIX,
)
from .vault_bridge_types import (
    ENTRY_FIELDS as ENTRY_FIELDS,
)
from .vault_bridge_types import (
    ENTRY_KINDS as ENTRY_KINDS,
)
from .vault_bridge_types import (
    FIELDS_WRAPPER_SCHEMA as FIELDS_WRAPPER_SCHEMA,
)
from .vault_bridge_types import (
    HEIR_NS as HEIR_NS,
)
from .vault_bridge_types import (
    HEIR_STATE_ID as HEIR_STATE_ID,
)
from .vault_bridge_types import (
    ICON_ID_PREFIX as ICON_ID_PREFIX,
)
from .vault_bridge_types import (
    ICON_MAX_SIDE as ICON_MAX_SIDE,
)
from .vault_bridge_types import (
    ICON_NS as ICON_NS,
)
from .vault_bridge_types import (
    ICON_PNG_MAX_BYTES as ICON_PNG_MAX_BYTES,
)
from .vault_bridge_types import (
    ITEM_SCHEMA_MAX as ITEM_SCHEMA_MAX,
)
from .vault_bridge_types import (
    ITEM_WRAPPER_SCHEMA as ITEM_WRAPPER_SCHEMA,
)
from .vault_bridge_types import (
    LICENSE_ID_PREFIX as LICENSE_ID_PREFIX,
)
from .vault_bridge_types import (
    LICENSE_NS as LICENSE_NS,
)
from .vault_bridge_types import (
    LINK_ID_PREFIX as LINK_ID_PREFIX,
)
from .vault_bridge_types import (
    LINKS_KEY as LINKS_KEY,
)
from .vault_bridge_types import (
    LOCAL_ONLY_ENTRY_FIELDS as LOCAL_ONLY_ENTRY_FIELDS,
)
from .vault_bridge_types import (
    LOCAL_ONLY_ENTRY_POLICY_FIELDS as LOCAL_ONLY_ENTRY_POLICY_FIELDS,
)
from .vault_bridge_types import (
    LOCAL_ONLY_ENTRY_SCOPE_FIELDS as LOCAL_ONLY_ENTRY_SCOPE_FIELDS,
)
from .vault_bridge_types import (
    LOCAL_ONLY_ITEM_FIELDS as LOCAL_ONLY_ITEM_FIELDS,
)
from .vault_bridge_types import (
    LOCAL_ONLY_ITEM_PAYLOAD_FIELDS as LOCAL_ONLY_ITEM_PAYLOAD_FIELDS,
)
from .vault_bridge_types import (
    MAX_PICTURE_ICONS as MAX_PICTURE_ICONS,
)
from .vault_bridge_types import (
    MAX_SYNC_LICENSES as MAX_SYNC_LICENSES,
)
from .vault_bridge_types import (
    MAX_SYNC_RECORDS as MAX_SYNC_RECORDS,
)
from .vault_bridge_types import (
    MEMBERSHIP_ID_PREFIX as MEMBERSHIP_ID_PREFIX,
)
from .vault_bridge_types import (
    SHARE_LOCAL_ONLY_ITEM_FIELDS as SHARE_LOCAL_ONLY_ITEM_FIELDS,
)
from .vault_bridge_types import (
    SHARE_META_KEY as SHARE_META_KEY,
)
from .vault_bridge_types import (
    TOMBSTONE_MAX_AGE_DAYS as TOMBSTONE_MAX_AGE_DAYS,
)
from .vault_bridge_types import (
    UNSYNCED_ITEM_KINDS as UNSYNCED_ITEM_KINDS,
)
from .vault_bridge_types import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    ApplyReport as ApplyReport,
)
from .vault_bridge_types import (
    BridgeError as BridgeError,
)
from .vault_bridge_types import (
    LocalView as LocalView,
)
from .vault_bridge_types import (
    _log as _log,
)
from .vault_bridge_unwrap import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    _check_share_record as _check_share_record,
)
from .vault_bridge_unwrap import (
    _history_error as _history_error,
)
from .vault_bridge_unwrap import (
    _remote_wrapper as _remote_wrapper,
)
from .vault_bridge_unwrap import (
    _unwrap as _unwrap,
)
from .vault_bridge_unwrap import (
    _unwrap_collection as _unwrap_collection,
)
from .vault_bridge_unwrap import (
    _unwrap_license as _unwrap_license,
)
from .vault_bridge_unwrap import (
    _unwrap_remote as _unwrap_remote,
)
from .vault_bridge_unwrap import (
    _with_suffix as _with_suffix,
)
from .vault_bridge_unwrap import (
    _without_local_fields as _without_local_fields,
)
from .vault_bridge_unwrap import (
    check_remote_state as check_remote_state,
)
from .vault_bridge_view import (  # noqa: F401 (re-exported: callers and tests use vault_bridge.<name>)
    COUNTER_OVERFLOW as COUNTER_OVERFLOW,
)
from .vault_bridge_view import (
    _bumped as _bumped,
)
from .vault_bridge_view import (
    _collection_states as _collection_states,
)
from .vault_bridge_view import (
    _heir_state as _heir_state,
)
from .vault_bridge_view import (
    _local_view as _local_view,
)
from .vault_bridge_view import (
    _shared_records as _shared_records,
)
from .vault_bridge_view import (
    local_view as local_view,
)

__all__ = [
    "CONFLICT_SUFFIX", "COUNTER_OVERFLOW", "FIELDS_WRAPPER_SCHEMA", "ITEM_SCHEMA_MAX", "ITEM_WRAPPER_SCHEMA",
    "LOCAL_ONLY_ENTRY_FIELDS", "LOCAL_ONLY_ITEM_FIELDS",
    "LOCAL_ONLY_ITEM_PAYLOAD_FIELDS", "MAX_SYNC_RECORDS", "TOMBSTONE_MAX_AGE_DAYS", "UNSYNCED_ITEM_KINDS",
    "ApplyReport", "BridgeError", "LocalView", "SyncGroupState",
    "acknowledge_vault_rollback", "apply", "forget_peer_generation",
    "check_remote_state", "clear_sync_state", "epoch_reset_fields",
    "SHARE_META_KEY", "forget_share_meta", "licenses_in_views", "load_sync_state", "local_view", "normal_form", "prune_tombstones", "published_licenses", "save_sync_state",
    "sync_only_save", "wrapper_digest", "wrapper_schema", "accept_merged", "merge_inputs",
]
