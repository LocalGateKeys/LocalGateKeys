"""Cloud-folder sync transport: encrypted device files in a user-chosen folder.

Layout (inside the folder the user picks: OneDrive, Dropbox, iCloud Drive...)::

    <root>/LocalGateKeys Sync/
      keyring.lgkkeys              group keyring (``keyring.py``), atomic writes
      devices/<device_id>.lgksync  one sealed view per device (``group.py``)
      signatures/<device_id>.lgksig  the writer's Ed25519 signature of that view
      witness/<device_id>.lgksync  witness file (format 2, no records) next to a format-1 view
      witness/<device_id>.lgksig   the writer's signature of that witness file
      removed/<device_id>.lgkremoved  signed removal notice of a removed device (``removal.py``)

Each device writes only its own file and reads everyone else's.  The cloud
provider sees ciphertext, file names (device ids), sizes and timestamps.

One run (``FolderSync.run_once``)
---------------------------------
1. The vault must be unlocked (lease), joined (``SyncGroupState``) and bound to
   this installation: a stored ``install_id`` different from the caller's
   (vault copied or restored onto another PC) gives ``rejoin-required`` and
   nothing is read or written.  ``install_id`` must be a non-empty string of at
   most ``MAX_INSTALL_ID`` characters everywhere (``bad-install-id``).
2. Missing folder -> ``folder-missing``; the vault is not touched.
3. Keyring trust: ``accept_keyring`` against the stored ``(group_id, epoch,
   G)`` on every run.  Epoch + 1 is adopted and persisted at once, and the
   bytes of every accepted keyring are kept in ``SyncGroupState.keyring``.
   When the folder's keyring is ``rollback`` or ``tampered`` (same group;
   including an unopenable device wrap or a member key that differs from ours),
   the stored keyring is verified again and written back atomically
   (``keyring-restored``) and the run continues with the trusted key.  This
   undoes a join that raced a rotation (the joiner wrote the old epoch over the
   new one) and an attacker replaying an old keyring.  Without a stored
   keyring, or if writing it back fails, the run stops with the original kind.
   A keyring of ANOTHER group is never overwritten: the run stops with
   ``folder-has-other-group`` and writes nothing (neither keyring nor own
   file), because two groups sharing one folder (e.g. the folder was emptied
   and a new group created while this device was offline) would otherwise
   overwrite each other's keyring forever; the user leaves or re-joins.
   A keyring at the trusted epoch whose MAC fails under the stored key but
   that opens with this device's own wrap and verifies under that wrapped key
   is a competing rotation (two members rotated from the same epoch): the run
   stops with ``rotation-conflict``, restores nothing and writes nothing, and
   the user re-joins with the newest sync password (``join_folder_group``
   allows it).  Restoring there would make the two rotators overwrite each
   other on every run and split the group.  The same keyring that does not
   list this device (or lacks its wrap) stops with ``removed-or-conflict`` and
   writes nothing: a rotation that removed this device may have overlapped
   another rotation, and restoring would undo the removal.  A keyring is never
   restored over a newer epoch: at the trusted epoch + 1, a keyring that does
   not chain from the stored key (or whose wrap fails) stops with
   ``rotation-conflict`` (``removed-or-conflict`` if this device is not
   listed), so the winner of an earlier conflict rotating again cannot start a
   ping-pong.  Keyring temp files older than an hour (a writer that crashed)
   are deleted.
   ``missed-rotation`` and ``not-member`` stop with
   ``rejoin-required``; any other malformed keyring is ``keyring-corrupt``
   (``keyring-missing`` if absent).
4. Member tracking: member ids seen at the current epoch are kept in the vault;
   one that disappears without a rotation (anyone holding ``G`` can rewrite the
   keyring at the same epoch) gives ``member-dropped`` on every run until the
   next rotation, including when this device itself was dropped.  A member
   whose id is not a safe file name (``is_safe_device_id``: no ``:``, no
   reserved DOS name, no leading dot, no trailing dot or space) gives
   ``unsafe-member`` and its file is never read.  A member of the accepted
   keyring whose encrypted name does not decrypt under the group key gives
   ``bad-name`` (detail: its device id) on every run; the run continues and
   the screen shows it as "Unnamed device".
   Additions (audit M10): a member of the accepted keyring that this device did
   not know at its last run (``state.members``) and is not this device was added
   elsewhere (at the same epoch: anyone holding ``G`` can add one).  Its id is
   kept in ``SyncGroupState.unacked_members`` and reported as ``member-added``
   on every run until the user acknowledges it (``acknowledge_members``), it
   leaves the keyring, or this device rotates (``rotate_folder_group`` wraps the
   new key only to the confirmed keep-list).  ``old-key-known`` is reported while
   ``SyncGroupState.lan_removed`` is set (a removed Wi-Fi peer still holds ``G``).
5. Peer files (``read_peers``): only ``<id>.lgksync`` where ``id`` is a safe
   member id seen at this epoch.  Everything else (provider conflict copies
   such as ``<id> (1).lgksync`` or ``<id>-DESKTOP-ABC.lgksync``, unknown files,
   files of non-members) is counted in one ``ignored-file`` issue that lists at
   most 20 names; emergency access files (``heir_flow.is_heir_file``) are skipped
   silently; hidden ``.*.tmp`` files (in-flight atomic writes) are skipped
   silently, and this device's own leftover temp files are deleted.  Every file
   is decoded with ``expected_device_id``.  Per-file issues never stop the run:
   ``epoch-mismatch`` (written under another epoch; ignored until that device
   rewrites), ``device-mismatch`` (a file under another device's name),
   ``corrupt`` (truncated, garbage, failed authentication, over the bounds of
   ``group.py``), ``unreadable`` (I/O error), ``rollback`` (counter lower than
   the last one accepted from that device), ``suspicious-rewrite`` (same
   counter, different bytes; the sha256 of the last accepted file is kept per
   device) and ``stale-device``.
   Counter bounds (audit M-7): a first file of a device (no last-seen counter,
   e.g. after a rotation) above ``MAX_FILE_COUNTER`` (2**40), or a counter more
   than ``MAX_COUNTER_JUMP`` (2**24) above the last one accepted, is
   ``implausible-counter`` and skipped: the device's own next write could
   otherwise never get past it.
   Signatures (audit M-7, R-4): every view written by this version carries a
   signature file (``group.sign_view``).  The key a peer's signature must carry
   is, in this order: the ``signing_public`` of its entry in the accepted
   keyring (format 2, covered by the keyring MAC and by the member's own proof;
   ``keyring.member_signing_keys``), else its LAN-paired key (pinned by its QR
   pairing), else the key pinned on first use (``SyncGroupState.view_signers``).
   A peer with a keyring key or a pin needs a valid signature by that key, else
   its view is skipped as ``view-unsigned`` (no signature for this write: in
   flight, or written by someone else) or ``view-forged`` (a signature for this
   counter that does not match the file, or another key).  Every keyring key is
   pinned at once, and a pin changes only through the keyring: a keyring key
   that replaces a different pin is reported as ``signer-changed``.  First-use
   pinning remains only for members whose keyring entry has no key (a keyring
   or member from before format 2); views of devices that never signed (older
   apps) are accepted unsigned, as before.
6. Stale files: a peer file whose header ``written_at`` is more than
   ``TOMBSTONE_MAX_AGE_DAYS`` (365) days before ``now`` is skipped ENTIRELY
   (live states and tombstones).  Its owner has not written for a year, so
   everything it holds was merged long ago; skipping it avoids resurrecting
   items whose tombstones expired.  A running device rewrites its own file at
   least every ``OWN_REFRESH_DAYS`` (30) days even without changes, so only a
   device that has not run for a year goes stale.  Such a device reports
   ``stale-self`` as a warning and runs normally (merges, then republishes,
   which makes it fresh again), so a group whose devices all went stale
   recovers on its next runs.  Documented v1 limitation: its file can bring
   back items deleted more than 365 days ago (their tombstones expired).
7. ``runner.run_merge`` merges the accepted views and applies them once.
8. The own file is written when it is missing, unreadable, at another epoch,
   not the last counter this device reserved, older than the refresh interval,
   or different from the post-apply view.  The counter is ``max(reserved, own
   file's authenticated counter) + 1`` and is persisted in the vault BEFORE the
   file is written (temp file in the same directory, flush, fsync,
   ``os.replace`` retried a few times on ``PermissionError`` because sync
   clients briefly lock files), so a crash can skip a counter but never reuse
   one.  Failure to write gives ``write-failed``.  An own file whose
   authenticated counter is above the reserved one (the vault was restored
   from an older backup) is reported once as ``counter-resynced``: the write
   in that run moves the reserved counter past it.  If that file is NOT signed
   by this device (or, once this device signs, an unsigned file at the
   reserved counter), someone else wrote it: ``own-file-rewritten`` (warning),
   the file is rewritten and signed, and its counter is moved past only when
   it is within ``MAX_COUNTER_JUMP`` of the reserved one (peers accepted it).
   An own file without a valid own signature is always rewritten.  A counter
   that cannot be incremented any more is ``counter-exhausted`` (nothing is
   written; never raises).
9. Rollback witnesses (2026-10-29, ``witness.py``): every accepted peer view
   that is format 2, or format 1 with a matching witness file (same device,
   epoch and counter, zero records, signed by the key that signed the view),
   is checked with ``witness.check`` against this vault's generation
   (``session.generation``); the issues (``peer-vault-rollback``,
   ``vault-rollback``) join the report and ``peer_generations``,
   ``rollback_suspected`` and ``witness_peers`` are saved with ``last_seen``.
   A missing, stale or bad witness file is skipped silently for one run (a
   cloud client may upload it after the view); ``witness_counters`` records the
   view counter of each peer's last witnessed view, and once a peer is in
   ``witness_peers`` or has been witnessed before, a newer signed format-1 view
   that still has no matching witness file on the next run is reported as
   ``witness-missing`` (detail: the peer id), so deleting witness files cannot
   switch detection off unnoticed.  Gating: the own view is written as format 2
   only when every other member of the accepted keyring is in
   ``witness_peers``; otherwise it is format 1 and a witness file (and its
   signature) is written right after it, so older apps keep reading the
   folder.  A format-1 own file without a matching witness file, or a file in
   the other format than the gate asks for, is rewritten once; when the own
   view is current and only its witness file is missing or bad, just the
   witness file is written again (same counter, no state save).  A change of
   generation alone never rewrites the own file (each write saves the vault,
   which raises the generation again).
10. Removal notices (2026-10-30, ``removal.py``): every run writes the removal watch file next to
   the vault from the trusted state (deleted when the state is gone).  A run that stops without a
   trusted keyring adds ``removal-notice`` (detail: the signer) when a notice for this device verifies
   against the trusted keyring's member signing keys and the folder keyring no longer lists it; the
   app decides about erasing (``app.device_removal``).  ``rotate_folder_group`` writes a notice for
   each member in ``remove`` (never for the unconfirmed members it also drops).
11. Adopting a new epoch (here or by ``rotate_folder_group``) clears every
   peer's last-seen counter, digest and signing key: only members of the new
   epoch can write files for it, so a counter or key forged under the old key
   by a removed member stops mattering.

Joining, creating, rotating, leaving
------------------------------------
``create_folder_group``, ``join_folder_group``, ``rotate_folder_group`` and
``leave_folder_group`` are the UI entry points; they raise ``FolderSyncError``
with a stable ``reason`` (a ``KeyringError`` keeps its reason, a weak password
is ``weak-password``, an I/O error is ``folder-error``; the original exception
is the ``__cause__``).  Create makes a fresh device identity; so does join, except
that a vault that left this same group on this installation reuses its kept identity
(``vault_bridge.KeptIdentity``) when the keyring still lists it with the same keys and no
removal notice names it: its member entry is rewritten in place
(``keyring.rejoin_with_password``) and its view and hello counters continue, so the other
members see the same device again instead of a second one.
Join and rotate re-read the keyring bytes immediately before writing and abort
with ``keyring-changed`` if another device wrote it meanwhile; a write that
still slips through that window is undone by the restore rule above.

A Wi-Fi-only group (``folder_path`` None, no keyring) gets a folder with
``add_folder_to_group`` (a first keyring for the stored group key, under a new
sync password) on one device and ``attach_folder`` (the folder's sync password)
on the others.  Both keep this device's identity, LAN peers, last-seen counters
and hello counter, and set ``folder_path``, ``members``, ``members_epoch`` and
``keyring``.  ``add_folder_to_group`` on a folder that already holds the same
group attaches instead; a folder of another group is ``folder-has-other-group``
and is never written.  Other refusals: ``not-joined``, ``rejoin-required`` (the
vault was joined on another installation), ``already-has-folder``, ``no-group``
(attach to a folder without a keyring) and the keyring reasons of
``attach_with_password`` (``different-group-key``, ``epoch-mismatch``,
``password``, ``tampered``, ``already-member``).  Both re-read the keyring
bytes immediately before writing and abort with ``keyring-changed``.  If the
vault cannot be saved after the keyring was written (it locked meanwhile, or the
save failed), the earlier keyring is put back (none, for a new one) as long as
the folder still holds exactly the bytes written.  If even that fails, a retry
still works: an attach of a device that the keyring already lists with its own
key and a wrap of the stored group key succeeds without rewriting the keyring.
``leave_folder_group`` clears this device's sync state (keeping its identity and counters as
the kept identity) and keeps its own file
in the folder: the file may hold edits the other members have not merged yet
(the leaving device synced, then left before they ran), and deleting it would
lose those edits for the group.  It does NOT rotate (it cannot: rotating needs
a new password, and the leaving device should not hold the new key).  Its
keyring entry and its file stay until a remaining member rotates with
``remove=[that device]``, which deletes the file and stops it reading later
epochs.

Sync is not Pro-gated (licensing revision 2); this module has no licensing
dependency.

Share groups (sub-plan 07)
--------------------------
``FolderSync(root, install_id=..., share=<ShareGroup or group id>)`` runs a share group in its
own folder (same layout) instead of the personal group (``share_group.py`` holds its state):

* Pro only.  Without Pro only the keyring step below runs (a repair, an adoption, the owner's removal of
  this device: security actions, like removing a member), then the run stops with ``pro-required``: no
  view is read or written.  Never a licence (``licence_round`` is empty).
* Keyring: the folder's keyring is adopted with ``share_group.adopt_keyring`` (owner signature,
  pinned owner/collection/mode, growth-only within an epoch).  On the owner's device, a folder
  keyring that others grew while the owner's own approvals waited to be written is merged
  (``share_group.reconcile_owner_keyring``: approvals re-signed over the grown roster, the new
  joiners pending) and written (``keyring-merged``).  A missing keyring, or one this
  device's trusted keyring grows from (an older epoch, or fewer members/approvals), is replaced by
  the trusted one (``keyring-restored``).  Anyone who can write to the folder could otherwise stop
  the share for everyone (``share_group.restores_over``): the owner's device writes its trusted
  keyring back over any folder keyring it cannot adopt or reconcile, bytes that do not parse and a
  keyring naming another group included (only a later epoch signed by the pinned owner key is
  left alone; another group's keyring is reported as ``other-group-replaced``, so two owners writing
  over each other in one folder show up); a member's device writes back over a keyring of its trusted epoch that does not
  authenticate (MAC or owner signature).  An authenticated keyring of that epoch that does not grow
  (a concurrent join) still stops a member's run, and a member never writes over another group's
  keyring (``folder-has-other-group``).  A rotation that dropped this device: the owner's removal notice
  for it (``removed/``) is verified (pinned owner key only) and ``share_group.apply_share_removal``
  moves the collection's items to the trash and leaves the group (``share-removed``, detail: the
  collection id), or, when this vault's personal sync group lists another device that may still hold
  the share, only leaves the group and keeps the items (``share-removed-kept``, same detail; Rule A);
  without a valid notice the run stops with ``rejoin-required``.  A member whose
  pending join was lost to another join at the same moment (``share_group.superseded_join``)
  stops with ``superseded`` (join again).  Other refusals stop with their reason.
* Approval: a device the owner has not approved yet adopts the keyring and stops there
  (``awaiting-approval``): it merges no peer view and writes no own view.  Share v2 views are
  sealed with the content key (``share_group.view_key``) that only approved devices can open, so the
  share password alone opens no item; share v1 views are still sealed with the group key until the
  owner upgrades the share.  A keyring of a later format stops the run (``update-required``) and is
  never written over.
* Peers: only members the owner approved (and the owner), each view signed with its keyring
  key (the owner's with its pinned key).  Read-only shares: a member merges only the owner's view
  and the owner merges none, so only the owner's edits flow, whatever a member's file holds.
* ``run_merge`` with the share's ``collection_id`` (the vault bridge's namespace filter), then the
  own view (format 1, signed, no witness, documents never) under the reserved counter.
"""
from __future__ import annotations

import contextlib
import dataclasses
import os
import secrets
import types
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, cast

from ..secret_text import SecretText
from ..updates import (
    canonical_json as canonical_json,  # noqa: F401 (re-exported: moved code or tests use folder_transport.canonical_json)
)
from . import removal, removal_records, rotation_note
from .attachment_flow import (
    collections_capable as collections_capable,  # noqa: F401 (re-exported: moved code or tests use folder_transport.collections_capable)
)
from .attachment_flow import (
    folder_capable as folder_capable,  # noqa: F401 (re-exported: moved code or tests use folder_transport.folder_capable)
)
from .attachment_flow import remove_v2_capabilities
from .attachment_flow import (
    write_capability as write_capability,  # noqa: F401 (re-exported: moved code or tests use folder_transport.write_capability)
)
from .attachment_flow import (
    write_collections_capability as write_collections_capability,  # noqa: F401 (re-exported: moved code or tests use folder_transport.write_collections_capability)
)
from .engine import is_valid_id
from .folder_transport_common import (
    _NEXT_EPOCH_STOP_REASONS as _NEXT_EPOCH_STOP_REASONS,
)
from .folder_transport_common import (
    _REJOIN_REASONS as _REJOIN_REASONS,
)
from .folder_transport_common import (
    _REMOVED_OR_CONFLICT as _REMOVED_OR_CONFLICT,
)
from .folder_transport_common import (
    _REPLACE_BACKOFF as _REPLACE_BACKOFF,
)
from .folder_transport_common import (
    _RESERVED_NAMES as _RESERVED_NAMES,
)
from .folder_transport_common import (
    _RESTORE_KINDS as _RESTORE_KINDS,
)
from .folder_transport_common import (
    _ROTATION_CONFLICT as _ROTATION_CONFLICT,
)
from .folder_transport_common import (
    _TAMPER_REASONS as _TAMPER_REASONS,
)
from .folder_transport_common import (
    DEVICE_SUFFIX as DEVICE_SUFFIX,
)
from .folder_transport_common import (  # noqa: F401 (re-exported: callers and tests use folder_transport.<name>)
    DEVICES_DIR_NAME as DEVICES_DIR_NAME,
)
from .folder_transport_common import (
    KEYRING_NAME as KEYRING_NAME,
)
from .folder_transport_common import (
    KEYRING_TEMP_MAX_AGE as KEYRING_TEMP_MAX_AGE,
)
from .folder_transport_common import (
    MAX_COUNTER_JUMP as MAX_COUNTER_JUMP,
)
from .folder_transport_common import (
    MAX_FILE_COUNTER as MAX_FILE_COUNTER,
)
from .folder_transport_common import (
    MAX_IGNORED_NAMES as MAX_IGNORED_NAMES,
)
from .folder_transport_common import (
    MAX_RECORD_FILES as MAX_RECORD_FILES,
)
from .folder_transport_common import (
    MAX_WITNESS_BYTES as MAX_WITNESS_BYTES,
)
from .folder_transport_common import (
    OWN_REFRESH_DAYS as OWN_REFRESH_DAYS,
)
from .folder_transport_common import (
    OWN_REFRESH_SECONDS as OWN_REFRESH_SECONDS,
)
from .folder_transport_common import (
    SIGNATURE_SUFFIX as SIGNATURE_SUFFIX,
)
from .folder_transport_common import (
    SIGNATURES_DIR_NAME as SIGNATURES_DIR_NAME,
)
from .folder_transport_common import (
    STALE_AFTER_SECONDS as STALE_AFTER_SECONDS,
)
from .folder_transport_common import (
    SYNC_DIR_NAME as SYNC_DIR_NAME,
)
from .folder_transport_common import (
    WITNESS_DIR_NAME as WITNESS_DIR_NAME,
)
from .folder_transport_common import (
    FolderSyncError as FolderSyncError,
)
from .folder_transport_common import (
    OwnFile as OwnFile,
)
from .folder_transport_common import (
    PeerRead as PeerRead,
)
from .folder_transport_common import (
    _atomic_write as _atomic_write,
)
from .folder_transport_common import (
    _check_install as _check_install,
)
from .folder_transport_common import (
    _helper_errors as _helper_errors,
)
from .folder_transport_common import (
    _ignored_issue as _ignored_issue,
)
from .folder_transport_common import (
    _keyring_kind as _keyring_kind,
)
from .folder_transport_common import (
    _member_ids as _member_ids,
)
from .folder_transport_common import (
    _now as _now,
)
from .folder_transport_common import (
    _read_bounded as _read_bounded,
)
from .folder_transport_common import (
    counter_verdict as counter_verdict,
)
from .folder_transport_common import (
    is_safe_device_id as is_safe_device_id,
)
from .folder_transport_sync import (  # noqa: F401 (re-exported: callers and tests use folder_transport.<name>)
    FolderSync as FolderSync,
)
from .group import (
    GroupKey,
)
from .group import (
    sign_view as sign_view,  # noqa: F401 (re-exported: moved code or tests use folder_transport.sign_view)
)
from .keyring import (
    KeyringError,
    _check_password,
    accept_keyring,
    attach_with_password,
    create_for_existing_group,
    create_group,
    drop_members,
    join_with_password,
    listed_with_key,
    parse_keyring,
    rejoin_with_password,
    rotate,
)
from .keyring import (
    renamed as keyring_renamed,
)
from .pairing import DeviceIdentity
from .runner import RunReport, SyncIssue
from .runner import (
    run_merge as run_merge,  # noqa: F401 (re-exported: moved code or tests use folder_transport.run_merge)
)
from .vault_bridge import (
    MAX_MEMBERS_SEEN,
    BridgeError,
    KeptIdentity,
    SyncGroupState,
    _check_lease,
    clear_sync_state,
    epoch_reset_fields,
    kept_identity_for,
    save_rejoined_state,
)
from .vault_bridge import (
    load_sync_state as load_sync_state,
)
from .vault_bridge import (
    save_sync_state as save_sync_state,
)


def _watch_path(session: Any) -> Path | None:
    """The removal watch file next to the session's vault (``removal.watch_path``), if it has one."""
    path = getattr(session, "path", None)
    return removal.watch_path(path) if isinstance(path, (str, os.PathLike)) else None


_epoch_reset = epoch_reset_fields  # moved to vault_bridge (shared with share groups)


def _paired_keys(state: SyncGroupState) -> dict[str, str]:
    """device id -> base64 signing key of every LAN-paired peer (authenticated by its QR pairing)."""
    out: dict[str, str] = {}
    for peer in state.lan_peers:
        dev, key = peer.get("device_id"), peer.get("signing_public")
        if isinstance(dev, str) and isinstance(key, str) and dev != state.device_id:
            out[dev] = key
    return out


def _unacked_members(state: SyncGroupState, current: set[str]) -> tuple[str, ...]:
    """Members to report as ``member-added``: unacknowledged ones still listed, plus new arrivals.

    A new arrival is a member of *current* (the accepted keyring) that this device did not
    know at its last run (``state.members``) and that is not this device.  This device never
    adds another member itself (joiners add themselves; its own rotation acknowledges every
    member it keeps), so every arrival was added elsewhere.  A legacy state without a
    recorded member list reports nothing.  A device named by a kept removal record is never
    reported (a key file not yet downloaded may still list it).  At most ``MAX_MEMBERS_SEEN`` ids
    are kept.
    """
    unacked = set(state.unacked_members) & current
    if state.members_epoch is not None:
        unacked |= current - set(state.members) - {state.device_id}
    unacked -= removal_records.removed_device_ids(state)
    return tuple(sorted(unacked)[:MAX_MEMBERS_SEEN])


def _note_removed(state: SyncGroupState, dropped: Iterable[str], kept: Iterable[str]) -> list[str]:
    """The ``removed`` list of the rotation note of a rotation from *state* that drops *dropped*: every id
    this device knows as removed (kept records, revoked Wi-Fi peers) and *dropped*, without this device and
    without the members of the new key file *kept* (a note listing one has no authority, security
    re-review R6-M1: e.g. a folder member revoked only over Wi-Fi, which the key change keeps).

    At most ``MAX_RECORDS`` record ids + ``MAX_LAN_PEERS`` Wi-Fi peers + the dropped key-file members and
    peers: always within ``MAX_NOTE_REMOVED`` (re-review N3).  The ``removal-records-full`` check below
    only guards a state no build writes (before any write).
    """
    ids = removal_records.removed_device_ids(state) | set(dropped)
    ids |= {p["device_id"] for p in state.lan_peers
            if p.get("revoked") is True and isinstance(p.get("device_id"), str) and is_valid_id(p["device_id"])}
    ids.discard(state.device_id)
    ids -= set(kept)
    if len(ids) > rotation_note.MAX_NOTE_REMOVED:
        raise FolderSyncError("removal-records-full", "too many removed devices for one key change")
    return sorted(ids)


def _write_note(fs: FolderSync, gk: GroupKey, removed: Iterable[str], identity: DeviceIdentity) -> bytes:
    """Write the rotation note for *gk*, signed by *identity* (before its key file); ``write-failed`` if it
    cannot be written."""
    note = rotation_note.make_note(gk, removed, identity)
    if not fs.write_rotation_note(gk.epoch, note):
        raise FolderSyncError("write-failed", "rotation note")
    return note


def _records_full(issues: Iterable[SyncIssue], signer: str, devices: Iterable[str]) -> tuple[SyncIssue, ...]:
    """*issues* and ``removal-records-full`` "<signer>: <device>" for each of *devices* (as ``removal_records.apply``)."""
    return (*issues, *(SyncIssue("removal-records-full", f"{signer}: {dev}") for dev in sorted(devices)))


# --- group operations for the UI ------------------------------------------------------------


def _may_rejoin(fs: FolderSync, ring: Mapping[str, Any], kept: KeptIdentity) -> bool:
    """Whether a join may reuse *kept*: the keyring still lists it with its keys and no removal notice
    or removal record names it.

    A keyring that does not list it (a rotation or a plain removal dropped it), lists it with another
    key, or a removal notice or record for it in the folder (checked by name only: a planted one can
    only cost the old id) all mean the kept identity is not used again (rule 6).
    """
    identity = kept.identity()
    if not listed_with_key(ring, identity) or not is_safe_device_id(kept.device_id):
        return False
    folder = fs.sync_dir / removal.REMOVED_DIR_NAME
    names = (removal.notice_name(kept.device_id), f"{kept.device_id}{removal_records.RECORD_SUFFIX}")
    try:
        return not any((folder / name).exists() for name in names)
    except OSError:
        return False


def _healthy_member(ring: dict[str, Any], state: SyncGroupState, kdf: tuple[int, int, int] | None) -> bool:
    """True if this device already trusts *ring* (same epoch or the next) and is a member of it."""
    trusted = GroupKey(state.group_id, state.epoch, state.key)
    try:
        accept_keyring(ring, trusted, state.identity(), _kdf_override=kdf)
    except KeyringError:
        return False
    return state.device_id in _member_ids(ring)


UiRelease = Callable[[], AbstractContextManager[None]]


def create_folder_group(root: Path | str, session: Any, lease: Any, password: str | SecretText, device_name: str, *,
                        install_id: str, now: int | None = None, ui_released: UiRelease | None = None,
                        run: bool = True, _kdf_override: tuple[int, int, int] | None = None) -> RunReport:
    """Start a new group in *root* with this vault as its first member, then run once.

    *ui_released* (``SyncGate.ui_released`` in the app) wraps the Argon2id
    derivation and every folder access, so the UI is not parked during them;
    vault reads and writes stay outside it.  ``run=False`` skips the first run
    (the app asks the sync service for one instead) and returns an empty report.
    """
    free = ui_released or contextlib.nullcontext
    fs = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
    _check_lease(session, lease)
    with _helper_errors():
        if load_sync_state(session) is not None:
            raise FolderSyncError("already-joined", "leave the current sync group first")
        with free():
            if not fs.root.is_dir():
                raise FolderSyncError("folder-missing", str(fs.root))
            if fs.keyring_path.exists():
                raise FolderSyncError("folder-in-use", "this folder already holds a sync group; join it instead")
            identity = DeviceIdentity.generate()
            ring, gk = create_group(password, identity, device_name, _kdf_override=_kdf_override)
            fs.devices_dir.mkdir(parents=True, exist_ok=True)
            written = fs.write_keyring(ring, expected=None)
        state = SyncGroupState(gk.group_id, gk.epoch, gk.key, identity.protected_dict(),
                               folder_path=str(fs.root), install_id=install_id,
                               members_epoch=gk.epoch, members=(identity.device_id,), keyring=written)
        try:
            _check_lease(session, lease)
            save_sync_state(session, state)
        except BaseException:
            with free():
                _undo_keyring_write(fs, written, None)  # only if the folder still holds this call's keyring
            raise
    if not run:
        return RunReport()
    return fs.run_once(session, lease, now=_now(now))


def join_folder_group(root: Path | str, session: Any, lease: Any, password: str | SecretText, device_name: str, *,
                      install_id: str, now: int | None = None, ui_released: UiRelease | None = None,
                      run: bool = True, _kdf_override: tuple[int, int, int] | None = None) -> RunReport:
    """Join the group in *root* with the sync password, then run once.

    The device identity is fresh, or the kept one when this vault left this same group on this
    installation and the folder still lists that identity with its keys (``_may_rejoin``).  Any
    join of the kept group drops the kept identity.

    Refuses a folder of another group than the one this vault is in
    (``different-group``) and a healthy membership of the same group
    (``already-joined``: the folder keyring is one this device accepts and lists
    it).  Re-joining the same group (missed rotations, removed, a rotation
    conflict, or vault moved to another installation) is allowed.  Aborts with
    ``keyring-changed`` if the keyring changed while the password was checked.
    *ui_released* and *run* as for ``create_folder_group``.
    """
    free = ui_released or contextlib.nullcontext
    fs = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
    _check_lease(session, lease)
    with _helper_errors():
        with free():
            try:
                raw = fs.read_keyring_bytes()
            except FileNotFoundError:
                raise FolderSyncError("no-group", "no sync group in this folder") from None
            ring = parse_keyring(raw)
        if "metadata" in ring:
            # A shared collection's keyring (sub-plan 07): joining it as device sync would publish
            # every personal item to the people it is shared with.
            raise FolderSyncError("share-group", "this folder holds a shared collection, not device sync")
        state = load_sync_state(session)
        # The identity this vault had in this group before it left (rule 3); only when not joined.
        kept = kept_identity_for(session, ring.get("group_id"), install_id) if state is None else None
        with free():
            if state is not None:
                if state.group_id != ring.get("group_id"):
                    raise FolderSyncError("different-group", "this vault already syncs with another group")
                if state.install_id == install_id and _healthy_member(ring, state, _kdf_override):
                    raise FolderSyncError("already-joined", "this vault is already a member")
            reuse = kept is not None and _may_rejoin(fs, ring, kept)
            if reuse and kept is not None:  # reuse implies kept
                # Same id, same keys: the member entry is rewritten in place (rule 6).
                identity = kept.identity()
                new_ring, gk = rejoin_with_password(ring, password, identity, device_name,
                                                    _kdf_override=_kdf_override)
            else:
                identity = DeviceIdentity.generate()
                new_ring, gk = join_with_password(ring, password, identity, device_name,
                                                  _kdf_override=_kdf_override)
            written = fs.write_keyring(new_ring, expected=raw)
        # Counters seen at another epoch are dropped (see ``_epoch_reset``); the new identity signs afresh.
        same_epoch = state is not None and state.epoch == gk.epoch
        new_state = SyncGroupState(
            gk.group_id, gk.epoch, gk.key, identity.protected_dict(),
            last_seen=state.last_seen if state is not None and same_epoch else {},
            peer_digests=state.peer_digests if state is not None and same_epoch else {},
            folder_path=str(fs.root),
            lan_peers=state.lan_peers if state is not None else (),
            install_id=install_id,
            members_epoch=gk.epoch,
            members=tuple(sorted(_member_ids(new_ring))),
            keyring=written,
            # The same key (a re-join at the epoch this vault already had) is still known to a
            # removed Wi-Fi peer; a newer key is not.
            lan_removed=bool(state is not None and state.lan_removed and gk.key == state.key),
            # Removal records are of the group, not of this device's id: a re-join keeps them, and the
            # record-signing keys pinned for the members.
            removals=state.removals if state is not None else (),
            record_signers=state.record_signers if state is not None else {},
            # The nicknames given to the other devices are this device's own (local only).
            peer_nicknames=state.peer_nicknames if state is not None else {},
        )
        if reuse and kept is not None:  # reuse implies kept
            # Peers refuse a file of this id whose counter is not above the last one they accepted.
            new_state = kept.continue_counters(new_state)
        _check_lease(session, lease)
        # Joining the kept group drops the kept identity either way: it is live again, or this folder
        # says it can no longer be used (removed, another key) and the join made a new one.
        save_rejoined_state(session, new_state, drop_kept=kept is not None)
        if state is not None and state.install_id == install_id:
            # Our previous identity's file on this installation is obsolete.
            with free(), contextlib.suppress(OSError, ValueError):
                fs.device_file(state.device_id).unlink()
            with free(), contextlib.suppress(OSError, ValueError):
                fs.signature_file(state.device_id).unlink()
            for suffix in (DEVICE_SUFFIX, SIGNATURE_SUFFIX):
                with free(), contextlib.suppress(OSError, ValueError):
                    fs.witness_file(state.device_id, suffix).unlink()
    if not run:
        return RunReport()
    return fs.run_once(session, lease, now=_now(now))


def rotate_folder_group(root: Path | str, session: Any, lease: Any, new_password: str | SecretText,
                        remove: Iterable[str] = (), *, keep: Iterable[str] | None = None, install_id: str,
                        now: int | None = None, ui_released: UiRelease | None = None, run: bool = True,
                        _kdf_override: tuple[int, int, int] | None = None) -> RunReport:
    """New group key and sync password (epoch + 1), dropping *remove*; deletes their files.

    The new key is wrapped only to this device and to the members in *keep*: the
    members the user saw and confirmed (audit M10).  Every other member of the
    keyring (one added after the user looked, e.g. a sock puppet that a device
    about to be removed added at the same epoch) is dropped like *remove*.
    *keep* None means the members this device knows and that are acknowledged
    (``SyncGroupState.members`` without ``unacked_members``).  After the
    rotation no member is unacknowledged and ``lan_removed`` is cleared.

    Before rotating it runs one sync (``run_once``) under the current key, so the
    last files of the devices it drops are merged before they are deleted; if that
    run adopted another device's rotation it stops with ``stale-trust``.
    Members whose ids are not safe file names are removed from the keyring but
    nothing is unlinked for them.  Aborts with ``keyring-changed`` if the
    keyring changed during the rotation.  *ui_released* and *run* as for
    ``create_folder_group``.

    The rotation note for the new epoch (``removed/epoch-<N>.lgkrot``: every id this device knows as
    removed plus the dropped ones) is written BEFORE the key file; it cannot be written: ``write-failed``
    and the key file is not touched (``MAX_NOTE_REMOVED`` covers every id a state can name, so its bound
    never stops a rotation).  A ``lost`` record of this device that is not kept (over quota) does not stop the rotation (the
    new key already cuts the device off): the report carries ``removal-records-full`` for it.
    """
    free = ui_released or contextlib.nullcontext
    fs = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
    _check_lease(session, lease)
    with _helper_errors():
        state = load_sync_state(session)
        if state is None:
            raise FolderSyncError("not-joined")
        if state.install_id != install_id:
            raise FolderSyncError("rejoin-required", "this vault was joined on another installation")
        drop = list(remove)
        if not all(is_valid_id(d) for d in drop):
            raise FolderSyncError("not-member", "invalid device id")
        # Refusals the user can fix come before any folder I/O, so they change nothing (rotate checks them again).
        if state.device_id in drop:
            raise FolderSyncError("cannot-remove-self", "a device cannot remove itself")
        _check_password(new_password)
        # Merge every member's latest file under the current key first: the files of the devices this
        # rotation drops are deleted below and may hold the only copy of their last edits.
        before = state.epoch
        merge = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
        if ui_released is not None:  # folder I/O with the UI free, as in a service run
            from .service import _release_folder_io

            _release_folder_io(merge, cast(Any, types.SimpleNamespace(ui_released=ui_released)), lease)  # duck-typed gate
        merge.run_once(session, lease, now=_now(now))
        state = load_sync_state(session)
        if state is None:
            raise FolderSyncError("not-joined")
        if state.epoch != before:  # another device rotated meanwhile: the user confirmed another member list
            raise FolderSyncError("stale-trust", "adopt the current keyring before rotating")
        if keep is None:
            known = set(state.members) if state.members_epoch == state.epoch else set()
            kept = known - set(state.unacked_members)
        else:
            kept = set(keep)
            if not all(isinstance(k, str) and is_valid_id(k) for k in kept):
                raise FolderSyncError("not-member", "invalid device id")
        identity = state.identity()
        with free():
            raw = fs.read_keyring_bytes()
            ring = parse_keyring(raw)
            lan_ids = {p.get("device_id") for p in state.lan_peers}
            # A LAN-only peer (never in the keyring) is removed from the LAN list only.
            ring_drop = [d for d in drop if d in _member_ids(ring) or d not in lan_ids]
            # Only members the user chose get a signed removal notice (never the unconfirmed ones below).
            notify = sorted({d for d in drop if d in _member_ids(ring) and d != state.device_id})
            # Every device the user chose (members and Wi-Fi-only peers) gets a "lost" removal record,
            # unless a record already removed it.
            chosen = sorted(set(drop) - {state.device_id} - removal_records.removed_device_ids(state))
            # Members nobody confirmed never receive the new key.
            unconfirmed = sorted(_member_ids(ring) - kept - set(drop) - {state.device_id})
            ring_drop += unconfirmed
            drop += unconfirmed
            trusted = GroupKey(state.group_id, state.epoch, state.key)
            new_ring, gk = rotate(ring, trusted, identity, new_password, remove=ring_drop,
                                  _kdf_override=_kdf_override)
            removed_ids = _note_removed(state, drop, _member_ids(new_ring))  # still before any write
            note = _write_note(fs, gk, removed_ids, identity)  # before the key file: no handover without it
            written = fs.write_keyring(new_ring, expected=raw)
        gone = set(drop)
        new_state = dataclasses.replace(
            state, epoch=gk.epoch, key=gk.key, members_epoch=gk.epoch,
            members=tuple(sorted(_member_ids(new_ring))),
            lan_peers=tuple(p for p in state.lan_peers if p.get("device_id") not in gone),
            keyring=written, lan_removed=False, unacked_members=(), rotation_note=note, note_bound=True,
            cloud_lag_since=0, **_epoch_reset(state),
        )
        records = {dev: removal_records.make_record(identity.signing_key, kind="lost", group_id=state.group_id,
                                                    device_id=dev, epoch=gk.epoch, signer=identity.device_id,
                                                    now=_now(now))
                   for dev in chosen}
        # The own note came with the new key: it refuses the dropped devices' records and voids the known ones
        # naming a device the new key file keeps in (re-review rounds 3 and 4).
        applied = removal_records.apply(new_state, list(records.values()), self_id=state.device_id,
                                        note=rotation_note.verify_note(note, gk),
                                        members=_member_ids(new_ring))
        new_state = dataclasses.replace(applied.state, note_bound=applied.bound)  # own note: authority holds
        voided = tuple(SyncIssue(kind, detail) for kind, detail in applied.issues if kind == "removal-voided")
        not_kept = set(chosen) - removal_records.removed_device_ids(new_state)
        _check_lease(session, lease)
        save_sync_state(session, new_state)
        with free():
            for dev in sorted(gone):
                if not is_safe_device_id(dev):
                    continue
                with contextlib.suppress(FileNotFoundError):
                    fs.device_file(dev).unlink()
                with contextlib.suppress(FileNotFoundError):
                    fs.signature_file(dev).unlink()
                for suffix in (DEVICE_SUFFIX, SIGNATURE_SUFFIX):
                    with contextlib.suppress(FileNotFoundError):
                        fs.witness_file(dev, suffix).unlink()
                remove_v2_capabilities(fs.sync_dir, dev)
            for dev in notify:
                if is_safe_device_id(dev):
                    fs.write_removal_notice(identity, state.group_id, dev, gk.epoch, now=_now(now))
            for dev, record in records.items():
                if is_safe_device_id(dev) and dev not in not_kept:
                    fs.write_removal_record(dev, record)
    if not run:
        return RunReport(issues=_records_full(voided, state.device_id, not_kept))
    report = fs.run_once(session, lease, now=_now(now))
    if not not_kept and not voided:
        return report
    return dataclasses.replace(report, issues=_records_full((*voided, *report.issues), state.device_id, not_kept))


def drop_folder_members(root: Path | str, session: Any, lease: Any, remove: Iterable[str], *, install_id: str,
                        now: int | None = None, ui_released: UiRelease | None = None, run: bool = True,
                        _kdf_override: tuple[int, int, int] | None = None) -> RunReport:
    """Remove *remove* without a key change (plain removal): same epoch, same sync password.

    Runs one sync under the current key first (as ``rotate_folder_group`` does, so the last files of
    the removed devices are merged; ``stale-trust`` if that run adopted another device's rotation),
    rewrites the keyring without them (``keyring.drop_members``), deletes their device, signature and
    witness files and writes one signed ``drop`` removal record per device to
    ``removed/<id>.lgkrec`` (``removal_records``), which every other device accepts, so it gives no
    ``member-dropped``.  The records are applied to this device's state (``apply_records``): the
    devices leave its members and their Wi-Fi peer entries are revoked, without ``lan_removed``.
    Writes no removal notice: a plain removal never erases the removed device.  A Wi-Fi-only peer
    (in no keyring) only gets its record.  Refuses ``cannot-remove-self`` and ``not-member`` (an id in
    neither the keyring nor the Wi-Fi peers) before any folder I/O, and ``keyring-changed`` if the
    keyring changed meanwhile.  The records are written BEFORE the keyring: a record that cannot be
    written stops with ``write-failed`` and the keyring is not touched (a keyring change without its
    record would give every other device a false ``member-dropped``); ``FolderSync.run_once`` writes
    back any record of this device missing from the folder.  A record this device would not keep
    itself (``MAX_PER_SIGNER`` or ``MAX_RECORDS`` reached) stops with ``removal-records-full`` before any
    write.  A device a kept record already removed gets no new record.  When the key file write is
    refused (``keyring-changed``) after the records were written, the removal took effect anyway (every
    device accepts the records): it is applied here and no error is raised; the key file still lists
    the device until the next removal or rotation.
    *ui_released* and *run* as for ``create_folder_group``.
    """
    free = ui_released or contextlib.nullcontext
    fs = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
    _check_lease(session, lease)
    with _helper_errors():
        state = load_sync_state(session)
        if state is None:
            raise FolderSyncError("not-joined")
        if state.install_id != install_id:
            raise FolderSyncError("rejoin-required", "this vault was joined on another installation")
        drop = sorted(set(remove))
        if not drop or not all(isinstance(d, str) and is_valid_id(d) for d in drop):
            raise FolderSyncError("not-member", "invalid device id")
        if state.device_id in drop:
            raise FolderSyncError("cannot-remove-self", "a device cannot remove itself")
        known = {p.get("device_id") for p in state.lan_peers}
        if state.keyring is not None:
            with contextlib.suppress(KeyringError):
                known |= _member_ids(parse_keyring(state.keyring))
        if not set(drop) <= known:
            raise FolderSyncError("not-member", "device to remove is not in this group")
        before = state.epoch
        merge = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
        if ui_released is not None:  # folder I/O with the UI free, as in a service run
            from .service import _release_folder_io

            _release_folder_io(merge, cast(Any, types.SimpleNamespace(ui_released=ui_released)), lease)  # duck-typed gate
        merge.run_once(session, lease, now=_now(now))
        state = load_sync_state(session)
        if state is None:
            raise FolderSyncError("not-joined")
        if state.epoch != before:  # another device rotated meanwhile
            raise FolderSyncError("stale-trust", "adopt the current keyring before removing a device")
        identity = state.identity()
        already = removal_records.removed_device_ids(state)
        records = {dev: removal_records.make_record(identity.signing_key, kind="drop", group_id=state.group_id,
                                                    device_id=dev, epoch=state.epoch, signer=identity.device_id,
                                                    now=_now(now))
                   for dev in drop if dev not in already}
        trial, _accepted = removal_records.apply_records(state, list(records.values()), self_id=state.device_id)
        if not set(records) <= removal_records.removed_device_ids(trial):  # before any write (review M1)
            raise FolderSyncError("removal-records-full", "this device cannot remove more devices")
        with free():
            raw = fs.read_keyring_bytes()
            ring = parse_keyring(raw)
            ring_drop = [d for d in drop if d in _member_ids(ring)]
            new_ring = ring
            if ring_drop:  # every refusal of drop_members comes before any write
                trusted = GroupKey(state.group_id, state.epoch, state.key)
                new_ring = drop_members(ring, trusted, identity, ring_drop, _kdf_override=_kdf_override)
            # Records first: a record that arrives before the keyring change is harmless (a removed id
            # is no member any more), a keyring change without its record is a false member-dropped.
            for dev, record in records.items():
                if is_safe_device_id(dev) and not fs.write_removal_record(dev, record):
                    raise FolderSyncError("write-failed", f"removal record: {dev}")
            ring_written = True
            try:
                written = fs.write_keyring(new_ring, expected=raw) if ring_drop else raw
            except FolderSyncError as exc:
                if exc.reason != "keyring-changed" or not records:
                    raise
                ring_written = False  # the records are out: the removal took effect (review M4)
        new_state, _accepted = removal_records.apply_records(state, list(records.values()), self_id=state.device_id)
        gone = set(drop)
        if ring_written:
            new_state = dataclasses.replace(
                new_state, keyring=written, members_epoch=state.epoch,
                members=tuple(sorted(_member_ids(new_ring) - gone)),
                unacked_members=tuple(d for d in new_state.unacked_members if d not in gone),
            )
        _check_lease(session, lease)
        save_sync_state(session, new_state)
        with free():
            for dev in drop:
                if not is_safe_device_id(dev):
                    continue
                with contextlib.suppress(FileNotFoundError):
                    fs.device_file(dev).unlink()
                with contextlib.suppress(FileNotFoundError):
                    fs.signature_file(dev).unlink()
                for suffix in (DEVICE_SUFFIX, SIGNATURE_SUFFIX):
                    with contextlib.suppress(FileNotFoundError):
                        fs.witness_file(dev, suffix).unlink()
                remove_v2_capabilities(fs.sync_dir, dev)
    if not run:
        return RunReport()
    return fs.run_once(session, lease, now=_now(now))


def _wifi_group_state(session: Any, lease: Any, install_id: str) -> SyncGroupState:
    """The stored group of a vault that may get a folder: joined here, without a folder yet."""
    _check_lease(session, lease)
    state = load_sync_state(session)
    if state is None:
        raise FolderSyncError("not-joined")
    if state.install_id != install_id:
        raise FolderSyncError("rejoin-required", "this vault was joined on another installation")
    if state.folder_path is not None:
        raise FolderSyncError("already-has-folder", "this sync group already uses a cloud folder")
    return state


def _read_folder_keyring(fs: FolderSync, state: SyncGroupState) -> tuple[bytes, dict[str, Any]] | None:
    """(bytes, parsed) of the folder's keyring, None without one; another group's is refused."""
    try:
        raw = fs.read_keyring_bytes()
    except FileNotFoundError:
        return None
    ring = parse_keyring(raw)
    if ring.get("group_id") != state.group_id:
        raise FolderSyncError("folder-has-other-group", "this folder holds another sync group")
    return raw, ring


def _attach(fs: FolderSync, session: Any, lease: Any, state: SyncGroupState, raw: bytes, ring: dict[str, Any],
            password: str | SecretText, device_name: str, free: UiRelease,
            kdf: tuple[int, int, int] | None) -> None:
    """Add this device (with its own identity) to the folder keyring of its group; store the folder."""
    with free():
        stored = GroupKey(state.group_id, state.epoch, state.key)
        new_ring = attach_with_password(ring, password, state.identity(), device_name, stored, _kdf_override=kdf)
        # Unchanged: an earlier attach of this device wrote the keyring but did not finish.
        written = raw if new_ring is ring else fs.write_keyring(new_ring, expected=raw)
    new_state = dataclasses.replace(state, folder_path=str(fs.root), members_epoch=state.epoch,
                                    members=tuple(sorted(_member_ids(new_ring))), keyring=written)
    try:
        _check_lease(session, lease)
        save_sync_state(session, new_state)
    except BaseException:
        if written != raw:
            with free():
                _undo_keyring_write(fs, written, raw)
        raise


def _undo_keyring_write(fs: FolderSync, written: bytes, previous: bytes | None) -> None:
    """Best effort: put *previous* back (None: remove) if the folder still holds exactly *written*."""
    with contextlib.suppress(OSError):
        if fs.read_keyring_bytes() != written:
            return  # another device wrote since; leave its keyring alone
        if previous is None:
            fs.keyring_path.unlink()
        else:
            _atomic_write(fs.keyring_path, previous)


def rename_self(fs: FolderSync, session: Any, lease: Any, name: str, *, install_id: str,
                ui_released: UiRelease | None = None) -> bool:
    """Seal this device's keyring name again as *name* (port of Swift ``FolderSync.renameSelf``); whether it wrote.

    Best effort, before a folder run, only when the user stored a device name: the folder keyring must be of
    this group at the stored epoch with a MAC that verifies under the stored key, this device must be listed
    under another name, and only its own ``name_ct`` changes (``keyring.renamed``).  The write is
    compare-and-swap; when the vault state cannot be saved afterwards the keyring write is undone.
    """
    free = ui_released or contextlib.nullcontext
    try:
        _check_lease(session, lease)
        state = load_sync_state(session)
        if state is None or not state.folder_path or state.install_id != install_id:
            return False
        gk = GroupKey(state.group_id, state.epoch, state.key)
        with free():
            raw = fs.read_keyring_bytes()
        ring = parse_keyring(raw)
        if ring.get("group_id") != gk.group_id or ring.get("epoch") != gk.epoch:
            return False
        new_ring = keyring_renamed(ring, gk, state.device_id, name)
        if new_ring is None:
            return False
        with free():
            written = fs.write_keyring(new_ring, expected=raw)
    except (OSError, KeyringError, FolderSyncError, BridgeError, ValueError):
        return False
    try:
        _check_lease(session, lease)
        save_sync_state(session, dataclasses.replace(state, keyring=written))
    except Exception:  # noqa: BLE001 - best effort, as in Swift: undo and let the run go ahead
        with free():
            _undo_keyring_write(fs, written, raw)
        return False
    return True


def add_folder_to_group(root: Path | str, session: Any, lease: Any, password: str | SecretText, device_name: str,
                        *,
                        install_id: str, now: int | None = None, ui_released: UiRelease | None = None,
                        run: bool = True, fresh_key: bool = False,
                        _kdf_override: tuple[int, int, int] | None = None) -> RunReport:
    """Give this vault's Wi-Fi-only group a cloud folder in *root* with a new sync password, then run once.

    The keyring is built for the stored group key (``create_for_existing_group``), so
    the paired devices stay in the group and join the folder with ``attach_folder``.
    A folder that already holds this group is attached to with *password* instead.
    *ui_released* and *run* as for ``create_folder_group``.

    Audit M9: if a Wi-Fi peer was removed since the key last changed
    (``SyncGroupState.lan_removed``), that peer still holds the stored key, so a
    new folder must not be protected by it.  Without *fresh_key* the call is then
    refused with ``lan-peer-removed`` and nothing is written.  With *fresh_key*
    (the user confirmed) the keyring is made for a NEW random key at the stored
    epoch + 1 (same group id, ``prev_mac`` null like any first keyring) and this
    device moves to it.  LAN never delivers keys, so the remaining Wi-Fi peers
    stay at the old epoch: they keep their pairing entry, are answered
    ``epoch-behind`` ("pair it again") and exchange nothing with this device until
    they pair again by QR (or join the folder with its sync password).
    """
    free = ui_released or contextlib.nullcontext
    fs = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
    with _helper_errors():
        state = _wifi_group_state(session, lease, install_id)
        with free():
            if not fs.root.is_dir():
                raise FolderSyncError("folder-missing", str(fs.root))
            existing = _read_folder_keyring(fs, state)
        if existing is not None:
            _attach(fs, session, lease, state, *existing, password, device_name, free, _kdf_override)
        else:
            if state.lan_removed and not fresh_key:
                raise FolderSyncError("lan-peer-removed", "a removed Wi-Fi device still holds this group's key")
            identity = state.identity()
            gk = GroupKey(state.group_id, state.epoch, state.key)
            note = None
            if fresh_key:
                gk = GroupKey(state.group_id, state.epoch + 1, secrets.token_bytes(32))
                removed_ids = _note_removed(state, (), (identity.device_id,))
            with free():
                ring = create_for_existing_group(gk, password, identity, device_name, _kdf_override=_kdf_override)
                fs.devices_dir.mkdir(parents=True, exist_ok=True)
                if fresh_key:  # a new key: its rotation note before the key file
                    note = _write_note(fs, gk, removed_ids, identity)
                written = fs.write_keyring(ring, expected=None)
            reset = _epoch_reset(state) if gk.epoch != state.epoch else {}
            new_state = dataclasses.replace(state, epoch=gk.epoch, key=gk.key, folder_path=str(fs.root),
                                            members_epoch=gk.epoch, members=(identity.device_id,), keyring=written,
                                            lan_removed=False, unacked_members=(),
                                            rotation_note=note if fresh_key else state.rotation_note,
                                            note_bound=True if fresh_key else state.note_bound, **reset)
            try:
                _check_lease(session, lease)
                save_sync_state(session, new_state)
            except BaseException:
                with free():
                    _undo_keyring_write(fs, written, None)
                raise
    if not run:
        return RunReport()
    return fs.run_once(session, lease, now=_now(now))


def attach_folder(root: Path | str, session: Any, lease: Any, password: str | SecretText, device_name: str, *,
                  install_id: str, now: int | None = None, ui_released: UiRelease | None = None,
                  run: bool = True, _kdf_override: tuple[int, int, int] | None = None) -> RunReport:
    """Use the cloud folder another device added to this vault's Wi-Fi-only group, then run once.

    This device keeps its identity and LAN peers; the sync password must open exactly
    the stored group key (``attach_with_password``).  *ui_released* and *run* as for
    ``create_folder_group``.
    """
    free = ui_released or contextlib.nullcontext
    fs = FolderSync(root, install_id=install_id, _kdf_override=_kdf_override)
    with _helper_errors():
        state = _wifi_group_state(session, lease, install_id)
        with free():
            existing = _read_folder_keyring(fs, state)
        if existing is None:
            raise FolderSyncError("no-group", "no sync group in this folder")
        _attach(fs, session, lease, state, *existing, password, device_name, free, _kdf_override)
    if not run:
        return RunReport()
    return fs.run_once(session, lease, now=_now(now))


def acknowledge_members(session: Any, lease: Any, device_ids: Iterable[str], *, install_id: str) -> int:
    """The user confirmed *device_ids* (reported as ``member-added``); stop reporting them.

    Only the ids passed are acknowledged, so a member that appeared after the user
    looked stays reported.  Their record-signing keys are pinned again to the ones in the stored
    keyring (a member reported after a key change).  Returns how many were acknowledged.
    """
    _check_install(install_id)
    _check_lease(session, lease)
    state = load_sync_state(session)
    if state is None:
        raise FolderSyncError("not-joined")
    if state.install_id != install_id:
        raise FolderSyncError("rejoin-required", "this vault was joined on another installation")
    chosen = {d for d in device_ids if isinstance(d, str)}
    left = tuple(d for d in state.unacked_members if d not in chosen)
    if len(left) == len(state.unacked_members):
        return 0
    confirmed = set(state.unacked_members) - set(left)
    _check_lease(session, lease)
    save_sync_state(session, removal_records.repin_signers(dataclasses.replace(state, unacked_members=left),
                                                           confirmed))
    return len(state.unacked_members) - len(left)


def leave_folder_group(session: Any, lease: Any, *, install_id: str) -> bool:
    """Clear this vault's sync state, keeping its identity for a rejoin; its own file stays in the folder.

    The identity and its counters are kept (``vault_bridge.KeptIdentity``) only for a state joined
    on this installation and never in the duress vault; a later Leave replaces it.

    Local items stay.  Returns whether there was a state to clear.  The own
    file is NOT deleted: the other members may not have merged its last edits
    yet, and they still read it until one of them rotates with
    ``remove=[this device]``, which deletes it.  Does not rotate (see the
    module docstring).
    """
    _check_install(install_id)
    _check_lease(session, lease)
    state = load_sync_state(session)
    if state is None:
        return False
    # Keep the identity so a later join of this same group comes back under the same device id
    # (rule 1).  Only an identity joined on this installation: a vault copied from another PC must
    # never reuse that PC's id.  The duress vault never keeps one.
    from ..duress import is_decoy

    keep = None
    if state.install_id == install_id and not is_decoy(session):
        keep = KeptIdentity.of(state)
    _check_lease(session, lease)
    clear_sync_state(session, keep=keep)
    return True


__all__ = [
    "DEVICE_SUFFIX", "KEYRING_NAME", "MAX_COUNTER_JUMP", "MAX_FILE_COUNTER", "OWN_REFRESH_DAYS", "SIGNATURE_SUFFIX",
    "SIGNATURES_DIR_NAME", "SYNC_DIR_NAME", "FolderSync", "FolderSyncError", "counter_verdict",
    "PeerRead", "RunReport", "SyncIssue", "acknowledge_members", "add_folder_to_group", "attach_folder", "create_folder_group", "drop_folder_members", "is_safe_device_id", "join_folder_group",
    "leave_folder_group", "rotate_folder_group",
]
