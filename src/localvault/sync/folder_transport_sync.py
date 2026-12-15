"""FolderSync: one device's view of a shared sync folder (re-exported by folder_transport)."""
from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import os
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from cryptography.hazmat.primitives.asymmetric import ed25519

from localvault.module_lookup import ModuleLookup

from ..heir_flow import is_heir_file
from ..updates import canonical_json
from . import capability_pins, removal, removal_records, rotation_note, seen, witness_memory
from .attachment_flow import (
    CAP_V2_FEATURES,
    RESERVED_COUNTER_MIN,
    folder_capable,
    group_capable,
    import_missing,
    publish_folder_blobs,
    referenced_blobs,
)
from .attachment_sync import BlobFolder
from .engine import ItemState, is_valid_id
from .folder_transport_common import (
    _NEXT_EPOCH_STOP_REASONS,
    _REJOIN_REASONS,
    _REMOVED_OR_CONFLICT,
    _RESTORE_KINDS,
    _ROTATION_CONFLICT,
    CLOUD_LAG_GRACE_SECONDS,
    DEVICE_SUFFIX,
    DEVICES_DIR_NAME,
    KEYRING_NAME,
    KEYRING_TEMP_MAX_AGE,
    MAX_COUNTER_JUMP,
    MAX_RECORD_FILES,
    MAX_WITNESS_BYTES,
    OWN_REFRESH_SECONDS,
    SIGNATURE_SUFFIX,
    SIGNATURES_DIR_NAME,
    STALE_AFTER_SECONDS,
    SYNC_DIR_NAME,
    WITNESS_DIR_NAME,
    FolderSyncError,
    OwnFile,
    PeerRead,
    _check_install,
    _ignored_issue,
    _keyring_kind,
    _member_ids,
    counter_verdict,
    is_safe_device_id,
)
from .group import (
    MAX_BYTES,
    MAX_SIG_BYTES,
    GroupKey,
    SyncFormatError,
    View,
    decode_view,
    encode_view,
    sign_view,
    verify_view_signature,
)
from .keyring import (
    MAX_KEYRING_BYTES,
    READ_FORMATS,
    KeyringError,
    accept_keyring,
    approved_members,
    member_names,
    member_signing_keys,
    open_with_device_wrap,
    parse_keyring,
)
from .keyring import _chain_ok as keyring_chains
from .pairing import DeviceIdentity
from .runner import RunReport, SyncIssue
from .vault_bridge import (
    MAX_MEMBERS_SEEN,
    MAX_PEERS_SEEN,
    SyncGroupState,
    _check_lease,
    licenses_in_views,
    publishable,
)
from .witness import Observation, observation, own_witness, prune, session_generation
from .witness import check as witness_check

if TYPE_CHECKING:
    from . import folder_transport as _ft
else:  # looked up on folder_transport when used, so a monkeypatched folder_transport.<name> reaches this code
    _ft = ModuleLookup("localvault.sync.folder_transport")

#: Internal marker of ``_trusted_keyring``: cloud lag, wait for the folder (never shown to the user).
_CLOUD_LAG = SyncIssue("cloud-lag")


class FolderSync:
    """The cloud-folder transport for one vault on one installation.

    *install_id* identifies this installation (the sync service reads it from
    the data directory); a vault whose stored install id differs refuses to
    sync.
    """

    def __init__(self, root: Path | str, *, install_id: str, share: Any = None,
                 _kdf_override: tuple[int, int, int] | None = None) -> None:
        self.root = Path(root)
        self.install_id = _check_install(install_id)
        self._kdf_override = _kdf_override
        #: The share group this folder syncs (``share_group.ShareGroup`` or its id), None: the personal group.
        self.share_group_id: str | None = None
        if share is not None:
            group_id = share if isinstance(share, str) else getattr(share, "group_id", None)
            if not is_valid_id(group_id):
                raise ValueError("share group id is malformed")
            self.share_group_id = group_id

    @property
    def sync_dir(self) -> Path:
        return self.root / SYNC_DIR_NAME

    @property
    def keyring_path(self) -> Path:
        return self.sync_dir / KEYRING_NAME

    @property
    def devices_dir(self) -> Path:
        return self.sync_dir / DEVICES_DIR_NAME

    @property
    def signatures_dir(self) -> Path:
        return self.sync_dir / SIGNATURES_DIR_NAME

    def signature_file(self, device_id: str) -> Path:
        """Path of *device_id*'s view signature; ValueError unless the id is a safe file name."""
        if not is_safe_device_id(device_id):
            raise ValueError("device id is not a safe file name")
        name = f"{device_id}{SIGNATURE_SUFFIX}"
        path = self.signatures_dir / name
        if path.parent != self.signatures_dir or path.name != name:
            raise ValueError("signature file escapes the signatures folder")
        return path

    def _read_signature(self, device_id: str) -> bytes | None:
        """The raw signature file of *device_id*, None when missing or unreadable."""
        try:
            path = self.signature_file(device_id)
            if path.is_symlink():
                return None
            return _ft._read_bounded(path, MAX_SIG_BYTES)
        except (OSError, ValueError):
            return None

    @property
    def witness_dir(self) -> Path:
        return self.sync_dir / WITNESS_DIR_NAME

    def witness_file(self, device_id: str, suffix: str = DEVICE_SUFFIX) -> Path:
        if not is_safe_device_id(device_id):
            raise ValueError("unsafe device id")
        name = f"{device_id}{suffix}"
        path = self.witness_dir / name
        if path.parent != self.witness_dir or path.name != name:
            raise ValueError("witness file escapes the witness folder")
        return path

    def _read_witness(self, gk: GroupKey, view: View, signer: str) -> Observation | None:
        """The observation of a format-1 *view* from its witness file, or None (missing, stale, bad)."""
        dev = view.header["device_id"]
        try:
            path, sig_path = self.witness_file(dev), self.witness_file(dev, SIGNATURE_SUFFIX)
            if path.is_symlink() or sig_path.is_symlink():
                return None
            raw = _ft._read_bounded(path, MAX_WITNESS_BYTES)
            sig = _ft._read_bounded(sig_path, MAX_SIG_BYTES)
            witness = decode_view(gk, raw, expected_device_id=dev, max_bytes=MAX_WITNESS_BYTES, max_records=0)
            public = base64.b64encode(verify_view_signature(sig, raw, witness.header)).decode("ascii")
        except (OSError, ValueError):  # SyncFormatError is a ValueError
            return None
        if public != signer:
            return None
        return observation(view, witness)

    def device_file(self, device_id: str) -> Path:
        """Path of *device_id*'s file; ValueError unless the id is a safe file name."""
        if not is_safe_device_id(device_id):
            raise ValueError("device id is not a safe file name")
        name = f"{device_id}{DEVICE_SUFFIX}"
        path = self.devices_dir / name
        if path.parent != self.devices_dir or path.name != name:
            raise ValueError("device file escapes the devices folder")
        return path

    # --- keyring -----------------------------------------------------------------------

    def read_keyring_bytes(self) -> bytes:
        """Raw keyring bytes (bounded); raises FileNotFoundError or OSError."""
        return _ft._read_bounded(self.keyring_path, MAX_KEYRING_BYTES)

    def read_keyring(self) -> dict[str, Any]:
        """Parsed keyring; raises FileNotFoundError, OSError or KeyringError."""
        return parse_keyring(self.read_keyring_bytes())

    def write_keyring(self, ring: Mapping[str, Any], *, expected: bytes | None) -> bytes:
        """Atomically write *ring* if the folder still holds *expected* (None: no keyring).

        Raises ``FolderSyncError("keyring-changed")`` otherwise; returns the bytes written.
        """
        data = canonical_json(dict(ring))
        self.sync_dir.mkdir(exist_ok=True)
        try:
            current: bytes | None = self.read_keyring_bytes()
        except FileNotFoundError:
            current = None
        if current != expected:
            raise FolderSyncError("keyring-changed", "another device changed the keyring; try again")
        _ft._atomic_write(self.keyring_path, data)
        return data

    def _restore_keyring(self, state: SyncGroupState, trusted: GroupKey) -> tuple[GroupKey, dict[str, Any]] | None:
        """Re-verify the stored keyring and write it back; None if that is impossible."""
        if state.keyring is None:
            return None
        try:
            ring = parse_keyring(state.keyring)
            gk = accept_keyring(ring, trusted, state.identity(), _kdf_override=self._kdf_override)
        except KeyringError:
            return None
        if gk.epoch != trusted.epoch:
            return None
        try:
            self.sync_dir.mkdir(exist_ok=True)
            _ft._atomic_write(self.keyring_path, state.keyring)
        except OSError:
            return None
        return gk, ring

    def _cloud_lag(self, ring: Mapping[str, Any], state: SyncGroupState, trusted: GroupKey) -> bool:
        """The folder's key file is the direct predecessor of the held one: cloud lag, not a rollback.

        A device can hold epoch N+1 before its cloud client downloaded the rotator's key file (the key
        came over Wi-Fi, ``lan_sync_removal``).  True only when the folder file is of epoch N, opens with
        this device's own wrap with ``mac`` under that key, and the held file's ``prev_mac`` chains from
        that key to the trusted one (so the folder file's key is the real epoch-N key).  The run then
        writes nothing (the held file may have come over Wi-Fi from a device that made it up: it is never
        published from here) until the folder catches up, or ``CLOUD_LAG_GRACE_SECONDS`` passed
        (``keyring-restored``, as for any rollback).
        """
        if state.keyring is None or ring.get("group_id") != trusted.group_id or ring.get("epoch") != trusted.epoch - 1:
            return False
        try:
            old = open_with_device_wrap(dict(ring), state.identity(), _kdf_override=self._kdf_override)
            held = parse_keyring(state.keyring)
        except KeyringError:
            return False
        return (old.group_id == trusted.group_id and old.epoch == trusted.epoch - 1
                and keyring_chains(held.get("prev_mac"), old, trusted))

    def _trusted_keyring(
        self, state: SyncGroupState, *, restore: bool = True, now: int | None = None
    ) -> tuple[list[SyncIssue], GroupKey | None, dict[str, Any] | None, bytes | None]:
        """(issues, key, ring, ring bytes); key None means the run must stop.

        *restore* False (licence-only runs) never writes the stored keyring back.  Cloud lag
        (``_cloud_lag``) within ``CLOUD_LAG_GRACE_SECONDS`` of ``state.cloud_lag_since`` (0: from *now*)
        stops with the single issue ``_CLOUD_LAG`` and writes nothing.
        """
        try:
            raw = self.read_keyring_bytes()
        except FileNotFoundError:
            return [SyncIssue("keyring-missing", KEYRING_NAME)], None, None, None
        except OSError as exc:
            return [SyncIssue("keyring-unreadable", str(exc))], None, None, None
        trusted = GroupKey(state.group_id, state.epoch, state.key)
        try:
            ring = parse_keyring(raw)
        except KeyringError as exc:
            return [SyncIssue("keyring-corrupt", str(exc))], None, None, None
        try:
            gk = accept_keyring(ring, trusted, state.identity(), _kdf_override=self._kdf_override)
        except KeyringError as exc:
            kind = _keyring_kind(exc.reason)
            detail = str(exc) if exc.reason == kind else f"{kind}: {exc}"
            same_group = ring.get("group_id") == trusted.group_id
            epoch = ring.get("epoch")
            if same_group and epoch == trusted.epoch + 1 and exc.reason in _NEXT_EPOCH_STOP_REASONS:
                # A rotation that does not chain from our key (e.g. the winner of an
                # earlier rotation conflict rotated again): never restore over it.
                if self._unlisted(ring, state):
                    return [_REMOVED_OR_CONFLICT], None, None, None
                return [_ROTATION_CONFLICT], None, None, None
            if same_group and epoch == trusted.epoch and exc.reason == "tampered" and self._unlisted(ring, state):
                return [_REMOVED_OR_CONFLICT], None, None, None
            if exc.reason == "tampered" and self._competing_rotation(ring, trusted, state):
                return [_ROTATION_CONFLICT], None, None, None
            if restore and kind in _RESTORE_KINDS and not (isinstance(epoch, int) and epoch > trusted.epoch):
                if now is not None and self._cloud_lag(ring, state, trusted) and (
                        state.cloud_lag_since == 0 or now - state.cloud_lag_since < CLOUD_LAG_GRACE_SECONDS):
                    return [_CLOUD_LAG], None, None, None  # wait for the folder: never publish the held file
                restored = self._restore_keyring(state, trusted)
                if restored is not None:
                    return [SyncIssue("keyring-restored", detail)], restored[0], restored[1], state.keyring
            return [SyncIssue(kind, detail)], None, None, None
        return [], gk, ring, raw

    def _removal_issues(self, state: SyncGroupState, watch: Path | None) -> tuple[SyncIssue, ...]:
        """``removal-notice`` when a member this device trusted signed that it was removed (never raises).

        Checked only when the run stops without a trusted keyring; the watch file is refreshed from
        the trusted state first, so the app's locked check sees the same thing.
        """
        fresh = removal.watch_from_state(state, self.root)
        if fresh is None:
            return ()
        notice = removal.check(removal.refresh_watch(watch, fresh), install_id=self.install_id)
        return () if notice is None else (SyncIssue("removal-notice", notice.signer),)

    @staticmethod
    def _unlisted(ring: Mapping[str, Any], state: SyncGroupState) -> bool:
        """True if *ring* does not list this device or lacks its wrap.

        A rotation that removed this device and overlapped another rotation looks
        exactly like this; restoring the stored keyring would undo the removal.
        """
        members = ring.get("members")
        wraps = ring.get("device_wraps")
        listed = isinstance(members, list) and any(
            isinstance(m, Mapping) and m.get("device_id") == state.device_id for m in members
        )
        wrapped = isinstance(wraps, Mapping) and state.device_id in wraps
        return not (listed and wrapped)

    def _competing_rotation(self, ring: Mapping[str, Any], trusted: GroupKey, state: SyncGroupState) -> bool:
        """True if *ring* is at the trusted epoch, opens with our own wrap and verifies under that key.

        Two members rotating from the same epoch each write a valid keyring with
        a different key; restoring would make them overwrite each other forever.
        """
        if ring.get("group_id") != trusted.group_id or ring.get("epoch") != trusted.epoch:
            return False
        try:
            other = open_with_device_wrap(dict(ring), state.identity(), _kdf_override=self._kdf_override)
        except KeyringError:
            return False
        return other.key != trusted.key

    def write_removal_notice(self, identity: DeviceIdentity, group_id: str, device_id: str, epoch: int, *,
                             now: int) -> bool:
        """Write the signed notice that *device_id* was removed at *epoch*; False if it could not be written.

        Best effort: the rotation already happened; without the notice the removed device only stops
        syncing (it is never erased).
        """
        try:
            data = removal.make_notice(identity.signing_key, group_id=group_id, device_id=device_id,
                                       epoch=epoch, signer=identity.device_id, now=now)
            folder = self.sync_dir / removal.REMOVED_DIR_NAME
            folder.mkdir(exist_ok=True)
            _ft._atomic_write(folder / removal.notice_name(device_id), data)
        except (OSError, removal.RemovalError):
            return False
        return True

    def write_removal_record(self, device_id: str, record: bytes) -> bool:
        """Write removal record *record* to ``removed/<device_id>.lgkrec``; False if it could not be written."""
        try:
            folder = self.sync_dir / removal.REMOVED_DIR_NAME
            folder.mkdir(exist_ok=True)
            _ft._atomic_write(folder / f"{device_id}{removal_records.RECORD_SUFFIX}", record)
        except (OSError, ValueError):
            return False
        return True

    def write_rotation_note(self, epoch: int, note: bytes) -> bool:
        """Write rotation note *note* to ``removed/epoch-<epoch>.lgkrot``; False if it could not be written."""
        try:
            folder = self.sync_dir / removal.REMOVED_DIR_NAME
            folder.mkdir(parents=True, exist_ok=True)
            _ft._atomic_write(folder / rotation_note.note_name(epoch), note)
        except (OSError, ValueError):
            return False
        return True

    def read_rotation_note(self, epoch: int) -> bytes | None:
        """The bytes of ``removed/epoch-<epoch>.lgkrot``, None if missing, unreadable or too big."""
        try:
            raw = _ft._read_bounded(self.sync_dir / removal.REMOVED_DIR_NAME / rotation_note.note_name(epoch),
                                    rotation_note.MAX_NOTE_BYTES)
        except (OSError, ValueError):
            return None
        return raw if len(raw) <= rotation_note.MAX_NOTE_BYTES else None

    def _sync_rotation_note(self, state: SyncGroupState, gk: GroupKey) -> bytes | None:
        """The verified note for *gk* this device keeps: the held one, else the folder's (never raises).

        The first valid note is kept.  A held note the folder lacks (missing or not valid under *gk*:
        a concurrent rotation's note may have overwritten it) is written back, best effort.
        """
        folder = self.read_rotation_note(gk.epoch)
        held = state.rotation_note
        if held is not None:
            try:
                rotation_note.verify_note(held, gk)
            except rotation_note.NoteError:
                held = None
        if held is not None:
            if folder != held:
                try:
                    rotation_note.verify_note(folder or b"", gk)
                except rotation_note.NoteError:
                    self.write_rotation_note(gk.epoch, held)
            return held
        if folder is None:
            return None
        try:
            return rotation_note.verify_note(folder, gk).raw
        except rotation_note.NoteError:
            return None

    def read_removal_records(self) -> tuple[list[bytes], int]:
        """(the parsable records of ``removed/*.lgkrec``, how many such files are unreadable); never raises.

        Every ``.lgkrec`` name is listed.  Only a file named ``<valid device id>.lgkrec`` is read, at
        most ``MAX_RECORD_FILES`` of them (in file-name order) and ``MAX_RECORD_BYTES`` each, and it is
        kept only when it parses and names the device of its file name (signatures are not checked
        here).  A file that is not kept counts as unreadable (``removal-records-unreadable``).
        """
        folder = self.sync_dir / removal.REMOVED_DIR_NAME
        try:
            names = sorted(p.name for p in folder.iterdir() if p.name.endswith(removal_records.RECORD_SUFFIX))
        except OSError:
            return [], 0
        out: list[bytes] = []
        unreadable = 0
        read = 0
        for name in names:
            dev = name[: -len(removal_records.RECORD_SUFFIX)]
            if not is_safe_device_id(dev) or read >= MAX_RECORD_FILES:
                unreadable += 1
                continue
            read += 1
            try:
                raw = _ft._read_bounded(folder / name, removal_records.MAX_RECORD_BYTES)
                if len(raw) > removal_records.MAX_RECORD_BYTES or removal_records.parse_record(raw).device_id != dev:
                    raise ValueError(name)
            except (OSError, ValueError, removal_records.RecordError):
                unreadable += 1
                continue
            out.append(raw)
        return out, unreadable

    def _apply_removal_records(self, session: Any, lease: Any, state: SyncGroupState, *,
                               note: rotation_note.Note | None = None, members: Iterable[str] | None = None,
                               ) -> tuple[SyncGroupState, str | None, list[SyncIssue], bool]:
        """(*state* with the folder's removal records applied and saved, the signer of a kept record
        naming this device or None, the issues of the merge, whether *note* had authority and was bound).

        Every folder record is verified (``removal_records.apply``); the result does not depend on the
        order of the files or on ``issued_at``.  *note* and *members*: the verified rotation note of the
        trusted key file's epoch and that key file's members (records signed by an id the note lists are
        refused; the known ones it overrides are voided), if the note has authority
        (``removal_records.note_authority``).
        """
        incoming, unreadable = self.read_removal_records()
        issues: list[SyncIssue] = []
        bound = False
        if unreadable:
            issues.append(SyncIssue("removal-records-unreadable", f"{unreadable} file(s)"))
        if incoming or note is not None:
            result = removal_records.apply(state, incoming, self_id=state.device_id, note=note,
                                           members=None if members is None else frozenset(members))
            issues += [SyncIssue(kind, detail) for kind, detail in result.issues]
            bound = result.bound
            if result.new or result.voided or result.dropped:  # dropped: the binding goes for good (R5-M1)
                _check_lease(session, lease)
                _ft.save_sync_state(session, result.state)
                state = result.state
        mine: list[removal_records.Record] = []
        for stored in state.removals:
            try:
                rec = removal_records.parse_record(base64.b64decode(stored))
            except (removal_records.RecordError, ValueError):
                continue
            if rec.group_id != state.group_id:
                continue
            if rec.device_id == state.device_id:
                return state, rec.signer, issues, bound
            if rec.signer == state.device_id:
                mine.append(rec)
        self._republish_own_records(state, mine)
        return state, None, issues, bound

    def _republish_own_records(self, state: SyncGroupState, records: Iterable[removal_records.Record]) -> None:
        """Write back each of this device's own *records* whose ``removed/`` file does not hold a record
        for that device by a trusted, not removed signer (best effort).

        A removal that stopped between its keyring write and its record, a record deleted from the
        folder, or a file overwritten with anything else (garbage, a record of a removed device) would
        otherwise leave every other device with a false ``member-dropped`` for good.  A file holding
        another trusted device's record for the same device is left alone: two devices that removed
        the same device would otherwise overwrite each other's file on every run.
        """
        folder = self.sync_dir / removal.REMOVED_DIR_NAME
        signers = removal_records.trusted_signers(state)
        for rec in records:
            if not is_safe_device_id(rec.device_id):
                continue
            try:
                current = _ft._read_bounded(folder / f"{rec.device_id}{removal_records.RECORD_SUFFIX}",
                                            removal_records.MAX_RECORD_BYTES)
            except FileNotFoundError:
                current = b""
            except (OSError, ValueError):
                current = b""
            if current == rec.raw:
                continue
            try:
                other = removal_records.verify_record(current, group_id=state.group_id, signers=signers)
                if other.device_id == rec.device_id:
                    continue
            except removal_records.RecordError:
                pass
            self.write_removal_record(rec.device_id, rec.raw)

    # --- device files ------------------------------------------------------------------

    def read_peers(self, gk: GroupKey, own_id: str, members: Iterable[str], last_seen: Mapping[str, int],
                   digests: Mapping[str, str], *, now: int, signers: Mapping[str, str] | None = None,
                   paired_keys: Mapping[str, str] | None = None,
                   keyring_keys: Mapping[str, str] | None = None,
                   held: Collection[str] = ()) -> PeerRead:
        """Read every peer file; never raises for a single bad file (see module docstring).

        *keyring_keys*: each member's key from the accepted keyring (its views must be signed by it);
        *paired_keys*: the key a LAN-paired device's signature must carry when the keyring lists none;
        *signers*: keys pinned on first use (views must be signed by them).  Precedence in that order.
        *held*: members whose files are not read at all (a signing key the user has not confirmed; the
        caller reports them).
        """
        keyring_keys = keyring_keys or {}
        signers = {**(signers or {}), **keyring_keys}
        paired_keys = {**(paired_keys or {}), **keyring_keys}
        issues: list[SyncIssue] = []
        allowed: set[str] = set()
        for member in sorted(set(members) - {own_id}):
            if is_safe_device_id(member):
                allowed.add(member)
            else:
                issues.append(SyncIssue("unsafe-member", member))
        ignored: list[str] = []
        views: list[View] = []
        seen: dict[str, int] = {}
        digs: dict[str, str] = {}
        signed: dict[str, str] = {}
        observed: list[Observation] = []
        witnessed: dict[str, int] = {}
        unwitnessed: dict[str, int] = {}
        try:
            names = sorted(entry.name for entry in os.scandir(self.devices_dir))
        except FileNotFoundError:
            return PeerRead(issues=tuple(issues))
        except OSError as exc:
            return PeerRead(issues=(*issues, SyncIssue("folder-unreadable", str(exc))))
        for name in names:
            if name.startswith(".") and name.endswith(".tmp"):
                continue  # an in-flight atomic write
            if is_heir_file(name):
                continue  # emergency access files (heir_flow), when its folder is this one: not a peer
            dev = name[: -len(DEVICE_SUFFIX)] if name.endswith(DEVICE_SUFFIX) else ""
            if dev == own_id or dev in held:
                continue
            if dev not in allowed:
                ignored.append(name)
                continue
            path = self.device_file(dev)
            if path.is_symlink() or not path.is_file():
                ignored.append(name)
                continue
            try:
                raw = _ft._read_bounded(path, MAX_BYTES)
            except OSError as exc:
                issues.append(SyncIssue("unreadable", f"{name}: {exc}"))
                continue
            try:
                view = decode_view(gk, raw, expected_device_id=dev)
            except SyncFormatError as exc:
                kind = exc.reason if exc.reason in ("epoch-mismatch", "device-mismatch") else "corrupt"
                issues.append(SyncIssue(kind, f"{name}: {exc.reason}"))
                continue
            counter = view.header["counter"]
            digest = hashlib.sha256(raw).hexdigest()
            last = last_seen.get(dev)
            if last is not None and counter < last:
                issues.append(SyncIssue("rollback", f"{name}: counter {counter} < {last}"))
                continue
            if last == counter and digests.get(dev, digest) != digest:
                issues.append(SyncIssue("suspicious-rewrite", f"{name}: counter {counter} reused"))
                continue
            signer = self._check_signature(dev, name, raw, view, signers, paired_keys, issues)
            if signer is False:
                continue
            if counter_verdict(counter, last) is not None:
                issues.append(SyncIssue("implausible-counter", f"{name}: counter {counter}"))
                continue
            seen[dev], digs[dev] = counter, digest
            if isinstance(signer, str):
                signed[dev] = signer
            if view.header["written_at"] < now - STALE_AFTER_SECONDS:
                issues.append(SyncIssue("stale-device", name))
                continue
            views.append(view)
            obs = observation(view)
            if obs is None and isinstance(signer, str):
                obs = self._read_witness(gk, view, signer)
            if obs is not None:
                observed.append(obs)
                witnessed[dev] = counter
            elif isinstance(signer, str):
                unwitnessed[dev] = counter
        if ignored:
            issues.append(_ignored_issue(ignored))
        return PeerRead(tuple(views), tuple(issues), seen, digs, signed, tuple(observed), witnessed, unwitnessed)

    def _check_signature(self, dev: str, name: str, raw: bytes, view: View, signers: Mapping[str, str],
                         paired_keys: Mapping[str, str], issues: list[SyncIssue]) -> str | bool | None:
        """The signing key (base64) of a validly signed view, None for an accepted unsigned one, False to skip.

        *paired_keys* already holds the keyring keys (which win), *signers* the pins and keyring keys.
        """
        expected = paired_keys.get(dev) or signers.get(dev)
        sig = self._read_signature(dev)
        why = "no signature file"
        if sig is not None:
            try:
                public = base64.b64encode(verify_view_signature(sig, raw, view.header)).decode("ascii")
            except SyncFormatError as exc:
                why = exc.reason
            else:
                if expected is not None and public != expected:
                    issues.append(SyncIssue("view-forged", f"{name}: signed by another key"))
                    return False
                return public
        if expected is None:
            return None  # a device with no known key that never signed (older app): accepted as before
        kind = "view-forged" if why == "sig-mismatch" else "view-unsigned"
        issues.append(SyncIssue(kind, f"{name}: {why}"))
        return False

    def write_own(self, gk: GroupKey, device_id: str, states: Iterable[ItemState], counter: int, *,
                  now: int, signing_key: ed25519.Ed25519PrivateKey | None = None,
                  vault_generation: int | None = None, witness: Mapping[str, int] | None = None,
                  inline: bool = False) -> None:
        """Encode and atomically write this device's own file, then its signature (if *signing_key*).

        With *vault_generation*: *inline* writes a format-2 view; otherwise the view stays format 1
        and a signed witness file follows it (``witness/``).  A counter in the range reserved for capability
        files (``RESERVED_COUNTER_MIN``) is refused (ValueError).
        """
        if counter >= RESERVED_COUNTER_MIN:
            raise ValueError("view counter is in the range reserved for capability files")
        path = self.device_file(device_id)
        if vault_generation is not None and inline:
            raw = encode_view(gk, device_id, counter, states, now, vault_generation=vault_generation,
                              witness=witness or {})
        else:
            raw = encode_view(gk, device_id, counter, states, now)
        sig = sign_view(raw, signing_key) if signing_key is not None else None
        side = None
        if vault_generation is not None and not inline and signing_key is not None:
            side_raw = encode_view(gk, device_id, counter, (), now, vault_generation=vault_generation,
                                   witness=witness or {})
            side = (side_raw, sign_view(side_raw, signing_key))
        self.devices_dir.mkdir(parents=True, exist_ok=True)
        _ft._atomic_write(path, raw)
        if sig is not None:
            self.signatures_dir.mkdir(parents=True, exist_ok=True)
            _ft._atomic_write(self.signature_file(device_id), sig)
        if side is not None:
            self._write_witness_pair(device_id, *side)

    def write_witness(self, gk: GroupKey, device_id: str, counter: int, *, now: int,
                      signing_key: ed25519.Ed25519PrivateKey, vault_generation: int,
                      witness: Mapping[str, int]) -> None:
        """Write only the signed witness file for the own view at *counter* (the view is unchanged)."""
        if counter >= RESERVED_COUNTER_MIN:
            raise ValueError("view counter is in the range reserved for capability files")
        raw = encode_view(gk, device_id, counter, (), now, vault_generation=vault_generation, witness=witness)
        self._write_witness_pair(device_id, raw, sign_view(raw, signing_key))

    def _write_witness_pair(self, device_id: str, raw: bytes, sig: bytes) -> None:
        self.witness_dir.mkdir(parents=True, exist_ok=True)
        _ft._atomic_write(self.witness_file(device_id), raw)
        _ft._atomic_write(self.witness_file(device_id, SIGNATURE_SUFFIX), sig)

    def _sweep_own_temp_files(self, device_id: str) -> None:
        """Delete this device's leftover temp files (an earlier crash between write and replace)."""
        prefix = f".{device_id}{DEVICE_SUFFIX}."
        try:
            names = [e.name for e in os.scandir(self.devices_dir)]
        except OSError:
            return
        for name in names:
            if name.startswith(prefix) and name.endswith(".tmp"):
                with contextlib.suppress(OSError):
                    (self.devices_dir / name).unlink()

    def _sweep_keyring_temp_files(self, now: int) -> None:
        """Delete keyring temp files older than an hour (a writer that crashed, on any device)."""
        prefix = f".{KEYRING_NAME}."
        try:
            entries = [e for e in os.scandir(self.sync_dir) if e.name.startswith(prefix) and e.name.endswith(".tmp")]
        except OSError:
            return
        for entry in entries:
            with contextlib.suppress(OSError):
                if entry.stat(follow_symlinks=False).st_mtime < now - KEYRING_TEMP_MAX_AGE:
                    os.unlink(entry.path)

    def _folder_exists(self) -> bool:
        return self.sync_dir.is_dir()

    def _own_file_status(self, gk: GroupKey, state: SyncGroupState, own_states: tuple[ItemState, ...] | None,
                         now: int) -> OwnFile:
        """What the own file holds; a file without a valid own signature always needs a write."""
        try:
            raw = _ft._read_bounded(self.device_file(state.device_id), MAX_BYTES)
            view = decode_view(gk, raw, expected_device_id=state.device_id)
        except (OSError, ValueError):  # SyncFormatError is a ValueError
            return OwnFile(own_states is not None)
        counter, written_at = view.header["counter"], view.header["written_at"]
        stale = written_at < now - STALE_AFTER_SECONDS
        self_signed = False
        sig = self._read_signature(state.device_id)
        if sig is not None:
            try:
                self_signed = verify_view_signature(sig, raw, view.header) == state.identity().signing_public_key
            except SyncFormatError:
                self_signed = False
        fmt = view.format
        witnessed = False
        if fmt == 1 and self_signed:
            own_key = base64.b64encode(state.identity().signing_public_key).decode("ascii")
            witnessed = self._read_witness(gk, view, own_key) is not None
        if own_states is None:
            return OwnFile(False, counter, stale, True, self_signed, fmt, witnessed)
        needs = (view.states != own_states or counter != state.own_counter or not self_signed
                 or written_at < now - OWN_REFRESH_SECONDS)
        return OwnFile(needs, counter, stale, True, self_signed, fmt, witnessed)

    # --- one run -----------------------------------------------------------------------

    def licence_round(self, session: Any, lease: Any, *, now: int) -> RunReport:
        """A licence-only run (free PC): read the peers' views, keep only the licences they carry.

        Writes nothing at all: no own view, witness, signature or capability
        file, no keyring restore, no document file import and no sync state;
        the vault is not touched.  The service offers ``licenses`` to
        ``licensing.adopt_synced_license``.  Because ``last_seen`` is never
        advanced, every round reads every peer view again.
        """
        _check_lease(session, lease)
        if self.share_group_id is not None:
            return RunReport()  # a share never carries a licence
        state = _ft.load_sync_state(session)
        if state is None:
            return RunReport(issues=(SyncIssue("not-joined"),))
        if state.install_id != self.install_id:
            return RunReport(issues=(SyncIssue("rejoin-required", "install-mismatch"),))
        if not self._folder_exists():
            return RunReport(issues=(SyncIssue("folder-missing", str(self.sync_dir)),))
        issues, gk, ring, _raw = self._trusted_keyring(state, restore=False)
        if gk is None or ring is None:
            return RunReport(issues=tuple(issues) or (SyncIssue("keyring-corrupt"),))
        current = _member_ids(ring)
        known = set(state.members) if state.members_epoch == gk.epoch else set()
        members = current if len(known | current) > MAX_MEMBERS_SEEN else known | current
        ring_keys = {d: k for d, k in member_signing_keys(ring).items() if d != state.device_id}
        rekeyed = removal_records.held_signers(removal_records.pin_signers(state), ring_keys)
        peers = self.read_peers(gk, state.device_id, members, state.last_seen, state.peer_digests, now=now,
                                signers={d: k for d, k in state.view_signers.items() if d != state.device_id},
                                paired_keys=_ft._paired_keys(state),
                                keyring_keys={d: k for d, k in ring_keys.items() if d not in rekeyed},
                                held=rekeyed)
        issues.extend(peers.issues)
        _check_lease(session, lease)
        return RunReport(issues=tuple(issues), licenses=licenses_in_views(peers.views))

    def run_once(self, session: Any, lease: Any, *, now: int) -> RunReport:
        """One full folder sync; see the module docstring."""
        _check_lease(session, lease)
        if self.share_group_id is not None:
            return self._share_run(session, lease, now=now)
        state = _ft.load_sync_state(session)
        watch = _ft._watch_path(session)
        if state is None:
            if watch is not None:
                removal.forget_watch(watch)  # left or reset: a later notice must not erase this vault
            return RunReport(issues=(SyncIssue("not-joined"),))
        if state.install_id != self.install_id:
            return RunReport(issues=(SyncIssue("rejoin-required", "install-mismatch"),))
        if not self._folder_exists():
            return RunReport(issues=(SyncIssue("folder-missing", str(self.sync_dir)),))

        issues, gk, ring, ring_bytes = self._trusted_keyring(state, now=int(now))
        if issues == [_CLOUD_LAG]:
            # The folder's key file is one epoch behind the held one: write nothing, merge nothing, until
            # the cloud client catches up (or the grace period ends: keyring-restored).
            if state.cloud_lag_since == 0:
                _check_lease(session, lease)
                _ft.save_sync_state(session, dataclasses.replace(state, cloud_lag_since=max(1, int(now))))
            return RunReport()
        if gk is None or ring is None or ring_bytes is None:
            return RunReport(issues=(*(issues or (SyncIssue("keyring-corrupt"),)),
                                     *self._removal_issues(state, watch)))
        # The first record-signing key seen per member, from the keyring this device accepted before.
        state = removal_records.pin_signers(state)

        # The rotation note of the trusted key file's epoch.  It has a say over records only when it comes in
        # the run that moves this device to that epoch (re-review R3-C1: anyone holding the current key can
        # write a note of the current epoch) and a trusted signer that no record removes signed it (R4-I1:
        # anyone holding the previous key can mint the key change itself): records signed by a device it
        # lists are refused from then on, and the known ones naming a device the new key file keeps in are
        # voided now.  A note listing this device is ignored.  Any other verified note (found later at the
        # epoch already held, or without authority) only gates the Wi-Fi handover.
        note_raw = self._sync_rotation_note(state, gk)
        note: rotation_note.Note | None = None
        if note_raw is not None:
            try:
                note = rotation_note.verify_note(note_raw, gk)
            except rotation_note.NoteError:
                note = None
            if note is None or state.device_id in note.removed:
                note_raw, note = None, None
        adopting = gk.epoch != state.epoch
        bind = adopting and note is not None
        # Removal records (``removed/*.lgkrec``): a removed device is no member any more, even while
        # the key file that still lists it has not been downloaded; one naming this device stops the run.
        state, remover, record_issues, bound = self._apply_removal_records(
            session, lease, state, note=note if bind else None, members=_member_ids(ring) if bind else None)
        # After the records: a trusted record naming the note's signer ends the binding (re-review R5-M1).
        kept_binding = (not adopting and state.note_bound and note_raw is not None
                        and note_raw == state.rotation_note)
        note_bound = bound or kept_binding
        issues.extend(record_issues)
        if remover is not None:
            return RunReport(issues=(*issues, SyncIssue("removed-by-device", remover)))
        current = _member_ids(ring) - removal_records.removed_device_ids(state)
        ring_keys = {d: k for d, k in member_signing_keys(ring).items() if d != state.device_id}
        # A member whose key differs from its pin (or that has no pin: the map is full) signs no record
        # until the user confirms it again.
        rekeyed = removal_records.held_signers(state, ring_keys) & current
        unacked = tuple(sorted(set(_ft._unacked_members(state, current)) | rekeyed))
        state = removal_records.pin_signers(state, ring_keys)
        # Nor are its views merged or its new key pinned for views: anyone holding the group key can rewrite
        # the keyring at the same epoch.  Confirming the member (acknowledge_members) re-pins it.
        view_keys = {d: k for d, k in ring_keys.items() if d not in rekeyed}
        if watch is not None:  # what the app checks for a removal notice, also while locked
            fresh_watch = removal.watch_from_state(dataclasses.replace(state, epoch=gk.epoch, keyring=ring_bytes,
                                                                       unacked_members=unacked), self.root)
            if fresh_watch is not None:
                removal.refresh_watch(watch, fresh_watch)
        if gk.epoch != state.epoch:
            # Members a rotation removed are dropped from the LAN peer list as well.  The key
            # changed, so a Wi-Fi peer removed earlier no longer holds it (lan_removed).
            removed = set(state.members) - current
            state = dataclasses.replace(state, epoch=gk.epoch, key=gk.key, members_epoch=gk.epoch,
                                        members=tuple(sorted(current)), keyring=ring_bytes,
                                        lan_peers=tuple(p for p in state.lan_peers
                                                        if p.get("device_id") not in removed),
                                        lan_removed=False, unacked_members=unacked,
                                        **_ft._epoch_reset(state))
            _check_lease(session, lease)
            _ft.save_sync_state(session, state)
        known = set(state.members) if state.members_epoch == gk.epoch else set()
        for dropped in sorted(known - current):
            issues.append(SyncIssue("member-dropped", dropped))
        if state.device_id not in current and state.device_id not in known:
            issues.append(SyncIssue("member-dropped", state.device_id))
        for added in unacked:
            issues.append(SyncIssue("member-added", added))
        if state.lan_removed:
            issues.append(SyncIssue("old-key-known", "a removed Wi-Fi device still holds the current key"))
        for device_id, name in member_names(ring, gk).items():  # ring is accepted under gk
            if name is None:
                issues.append(SyncIssue("bad-name", device_id))
        members = known | current
        if len(members) > MAX_MEMBERS_SEEN:
            members = current

        if is_safe_device_id(state.device_id):
            self._sweep_own_temp_files(state.device_id)
        self._sweep_keyring_temp_files(now)
        for device_id, key in sorted(ring_keys.items()):
            pinned = state.view_signers.get(device_id)
            if (pinned is not None and pinned != key) or (device_id in rekeyed
                                                          and device_id not in state.unacked_members):
                issues.append(SyncIssue("signer-changed", f"{device_id}: the keyring lists another signing key"))
        peers = self.read_peers(gk, state.device_id, members, state.last_seen, state.peer_digests, now=now,
                                signers={d: k for d, k in state.view_signers.items() if d != state.device_id},
                                paired_keys=_ft._paired_keys(state), keyring_keys=view_keys, held=rekeyed)
        issues.extend(peers.issues)
        blobs = BlobFolder(self.sync_dir)
        # Document files first: a document is applied only once its file was imported.
        issues.extend(import_missing(session, lease, [s for v in peers.views for s in v.states],
                                     lambda ref: blobs.read(ref.blob)))
        # Personal collections sync only when every other member wrote a valid signed collections
        # capability file: the view file is read by all of them (an older app would refuse the states).
        col_signers = {**state.view_signers, **peers.signers, **view_keys}
        # Capability files of either kind count until this device pinned the feature for the group
        # (attachment_flow.group_capable, capability_pins).
        cap_pins = capability_pins.load(state.group_id, state.device_id)
        collections, collections_v2 = group_capable(self.sync_dir, gk, current - {state.device_id}, col_signers,
                                                    "collections", cap_pins)
        # Custom item icons likewise, with the signed .lgkicon file (contract 2026-11-30 I4): without it on
        # every other member, icon states are neither merged nor published, and incoming ones are ignored.
        icons, icons_v2 = group_capable(self.sync_dir, gk, current - {state.device_id}, col_signers, "icons",
                                        cap_pins)
        report = _ft.run_merge(session, lease, device_id=state.device_id, views=peers.views, now=now,
                           collections=collections, icons=icons)
        issues.extend(report.issues)
        _check_lease(session, lease)
        own_generation = session_generation(session)
        # The session's LAN checks may be ahead of the stored generations (lan_sync saves them throttled).
        mem = witness_memory.memory(session, state.group_id, state.device_id)
        # own_generation is only read per observation, and there are none when it is None.
        checked = witness_check(state.device_id, cast(int, own_generation), peers.observations if own_generation is not None
                                else (), witness_memory.merged(state.peer_generations, mem),
                                state.rollback_suspected)
        issues.extend(checked.issues)
        witness_keep = cast("set[str]", (members | {p.get("device_id") for p in state.lan_peers}) - {state.device_id})
        peer_generations = prune(checked.peer_generations, witness_keep)
        if mem is not None:
            mem.generations = dict(peer_generations)
        witness_peers = tuple(prune(dict.fromkeys((*state.witness_peers, *checked.capable), 0), witness_keep))
        # A peer known to publish its generation (witness_peers, or a witness seen from it before)
        # whose newer view comes without one: the witness file was deleted, damaged or withheld.
        # One run of grace (the view was already there last run) covers a cloud client that
        # uploads the witness file after the view.
        known_witnessing = set(witness_peers) | set(state.witness_counters)
        for dev, ctr in sorted(peers.unwitnessed.items()):
            if (dev in known_witnessing and ctr > state.witness_counters.get(dev, -1)
                    and state.last_seen.get(dev) == ctr):
                issues.append(SyncIssue("witness-missing", dev))
        witness_counters = {**state.witness_counters, **peers.witnessed}
        witness_counters = {d: c for d, c in witness_counters.items() if d in witness_keep}
        if len(witness_counters) > MAX_PEERS_SEEN:
            witness_counters = dict(sorted(witness_counters.items())[:MAX_PEERS_SEEN])
        others = current - {state.device_id}
        inline = own_generation is not None and bool(others) and others <= set(witness_peers)

        identity = state.identity()
        own_key = base64.b64encode(identity.signing_public_key).decode("ascii")
        last_seen = {**state.last_seen, **peers.seen}
        digests = {**state.peer_digests, **peers.digests}
        # Keyring keys are pinned at once (re-pinning happens only here, from the accepted keyring).
        signers = {**state.view_signers, **peers.signers, **view_keys}
        if len(last_seen) > MAX_PEERS_SEEN or len(digests) > MAX_PEERS_SEEN or len(signers) > MAX_PEERS_SEEN:
            last_seen = {d: c for d, c in last_seen.items() if d in members}
            digests = {d: h for d, h in digests.items() if d in members}
            signers = {d: k for d, k in signers.items() if d in members}
        # Documents are published only when every other member wrote a valid signed capability file.
        documents, documents_v2 = group_capable(self.sync_dir, gk, others, signers, "documents", cap_pins)
        # The emergency access plan only when every other member advertised the heir feature (sub-plan 08).
        heir = all(folder_capable(self.sync_dir, gk, d, signers.get(d), feature="heir") for d in others)
        # Every other member wrote a second-kind file for a feature: from now on only that kind counts for it here.
        proven = {f for f, ok in (("collections", collections_v2), ("icons", icons_v2), ("documents", documents_v2))
                  if ok}
        if others and proven - cap_pins:
            capability_pins.add(state.group_id, state.device_id, proven - cap_pins)
        if report.own_states is not None:
            report = dataclasses.replace(report, own_states=publishable(report.own_states, documents=documents,
                                                                        heir=heir))
        new_state = dataclasses.replace(state, last_seen=last_seen, peer_digests=digests,
                                        members_epoch=gk.epoch, members=tuple(sorted(members)),
                                        keyring=ring_bytes, unacked_members=unacked, view_signers=signers,
                                        peer_generations=peer_generations,
                                        rollback_suspected=checked.rollback_suspected,
                                        witness_peers=witness_peers, witness_counters=witness_counters,
                                        rotation_note=note_raw, note_bound=note_bound, cloud_lag_since=0)
        # A peer whose newer view was accepted this run was synced with now (local only).
        accepted = [d for d, c in peers.seen.items() if d != state.device_id and c > state.last_seen.get(d, -1)]
        new_state = new_state.synced_with(accepted, int(now))
        own = self._own_file_status(gk, state, report.own_states, now)
        needs_write, file_counter = own.needs_write, own.counter
        witness_only = False
        if report.own_states is not None and own.present and (
                (own.format == 1 and own_generation is not None and (inline or not own.witnessed)) or (own.format == 2 and not inline)):
            if own.format == 1 and not inline and own.self_signed and own.counter == state.own_counter:
                witness_only = not needs_write  # only the witness file is missing or bad: rewrite just it
            else:
                needs_write = True  # publish the witness once, in the form every member can read
        if own.stale:
            issues.append(SyncIssue("stale-self", "this device had not synced for over a year"))
        signed_before = state.view_signers.get(state.device_id) == own_key
        if own.present and not own.self_signed and (
                file_counter > state.own_counter or (signed_before and file_counter == state.own_counter)):
            # Not written by this device: someone holding the group key wrote our file.
            issues.append(SyncIssue("own-file-rewritten", f"{state.device_id}{DEVICE_SUFFIX}: counter "
                                                          f"{file_counter}, reserved {state.own_counter}"))
            if file_counter - state.own_counter > MAX_COUNTER_JUMP:
                file_counter = state.own_counter  # peers refused it as implausible: do not follow it
        elif file_counter > state.own_counter:
            # The vault is older than this device's own file (restored from a
            # backup): continue above the file's counter instead of reusing one.
            issues.append(SyncIssue("counter-resynced", f"own file counter {file_counter} > reserved "
                                                        f"{state.own_counter}"))
        counter = max(state.own_counter, file_counter) + 1
        if counter >= RESERVED_COUNTER_MIN:
            # Only a counter stored before the bounds existed can get here; never fail the whole run.
            # The top of the range is reserved for capability files (attachment_flow.RESERVED_COUNTER_MIN).
            issues.append(SyncIssue("counter-exhausted", f"own counter {counter - 1}"))
            needs_write = False
        if needs_write:
            new_state = dataclasses.replace(new_state, own_counter=counter,
                                            view_signers={**new_state.view_signers, state.device_id: own_key})
        if new_state != state:
            _check_lease(session, lease)
            _ft.save_sync_state(session, new_state)  # reserve the counter before writing

        wrote = False
        try:
            _ft.write_capability(self.sync_dir, gk, state.device_id, identity.signing_key, own_key, now=now)
            _ft.write_collections_capability(self.sync_dir, gk, state.device_id, identity.signing_key, own_key,
                                         now=now)
            _ft.write_capability(self.sync_dir, gk, state.device_id, identity.signing_key, own_key, now=now,
                             feature="heir")
            _ft.write_capability(self.sync_dir, gk, state.device_id, identity.signing_key, own_key, now=now,
                             feature="icons")
            for feature in CAP_V2_FEATURES:
                _ft.write_capability(self.sync_dir, gk, state.device_id, identity.signing_key, own_key, now=now,
                                     feature=feature, v2=True)
        except (OSError, ValueError) as exc:
            issues.append(SyncIssue("write-failed", f"capability: {exc}"))
        # Heartbeats: when each device last ran here, even with no changes (shown on the sync status only).
        try:
            seen.write_heartbeat(self.sync_dir, gk, state.device_id, identity.signing_key, now=int(now))
        except (OSError, ValueError, SyncFormatError) as exc:
            issues.append(SyncIssue("write-failed", f"heartbeat: {exc}"))
        trusted = {**signers, **_ft._paired_keys(state), **view_keys}
        seen.read_peers(self.sync_dir, gk, state.group_id, sorted(d for d in others if is_safe_device_id(d)),
                        trusted, now=int(now))
        if needs_write and report.own_states is not None and documents:
            issues.extend(publish_folder_blobs(session, blobs, report.own_states, now=now))  # before the view
        if report.own_states is not None and others <= {v.header["device_id"] for v in peers.views}:
            # Every member's view was read: a blob none of them references can go (after 7 days).
            blobs.sweep(referenced_blobs([report.own_states, *(v.states for v in peers.views)]), now=now)
        if needs_write and report.own_states is not None:
            _check_lease(session, lease)
            try:
                self.write_own(gk, state.device_id, report.own_states, counter, now=now,
                               signing_key=identity.signing_key,
                               vault_generation=session_generation(session),
                               witness=own_witness(new_state.peer_generations, witness_keep, state.device_id),
                               inline=inline)
                wrote = True
            except SyncFormatError as exc:
                issues.append(SyncIssue("too-large", str(exc)))
            except (OSError, ValueError) as exc:
                issues.append(SyncIssue("write-failed", str(exc)))
        elif witness_only and own_generation is not None:
            # The view itself is current: write only its witness file (same counter), so a deleted
            # witness costs one small write per run and never a counter bump or a vault save.
            _check_lease(session, lease)
            try:
                self.write_witness(gk, state.device_id, file_counter, now=now, signing_key=identity.signing_key,
                                   vault_generation=own_generation,
                                   witness=own_witness(new_state.peer_generations, witness_keep, state.device_id))
            except (OSError, ValueError) as exc:
                issues.append(SyncIssue("write-failed", str(exc)))
        return dataclasses.replace(report, issues=tuple(issues), wrote=wrote)


    # --- share groups (module docstring "Share groups") -------------------------------

    def publish_share_notice(self, device_id: str, notice: bytes) -> bool:
        """Write the owner's removal *notice* for *device_id* (``share_group.remove_member``); False on failure."""
        try:
            folder = self.sync_dir / removal.REMOVED_DIR_NAME
            folder.mkdir(parents=True, exist_ok=True)
            _ft._atomic_write(folder / removal.notice_name(device_id), notice)
        except (OSError, removal.RemovalError):
            return False
        return True

    def _share_removed(self, session: Any, lease: Any, state: SyncGroupState, folder_raw: bytes,
                       reason: str) -> RunReport:
        """The folder's keyring no longer lets this device in: act on the owner's notice, if there is one."""
        from . import share_group as sg

        collection_id = sg.share_info(session, state.group_id)["collection_id"]
        notice = self._read_share_notice(state.device_id)
        if notice is None:
            return RunReport(issues=(SyncIssue("rejoin-required", reason),))
        _check_lease(session, lease)
        try:
            result = sg.apply_share_removal(session, state.group_id, notice, folder_raw)
        except removal.RemovalError as exc:
            return RunReport(issues=(SyncIssue("rejoin-required", f"{reason}; notice refused ({exc.reason})"),))
        except sg.ShareGroupError as exc:  # trash or history full: nothing changed, the next run retries
            return RunReport(issues=(SyncIssue(exc.reason, str(exc)),))
        kind = "share-removed-kept" if result.kept else "share-removed"
        return RunReport(issues=(SyncIssue(kind, collection_id),))

    def _read_share_notice(self, device_id: str) -> bytes | None:
        """The removal notice for *device_id* in the folder, None when missing or unreadable (folder I/O only)."""
        try:
            path = self.sync_dir / removal.REMOVED_DIR_NAME / removal.notice_name(device_id)
            return _ft._read_bounded(path, removal.MAX_NOTICE_BYTES)
        except (OSError, removal.RemovalError):
            return None

    def _share_keyring(self, session: Any, lease: Any, state: SyncGroupState,
                       issues: list[SyncIssue]) -> RunReport | None:
        """Bring the folder keyring and the trusted one together; a report means the run stops."""
        from . import share_group as sg

        stored = state.keyring
        if stored is None:
            return RunReport(issues=(SyncIssue("keyring-corrupt", "no trusted keyring"),))
        try:
            raw: bytes | None = self.read_keyring_bytes()
        except FileNotFoundError:
            raw = None
        except OSError as exc:
            return RunReport(issues=(SyncIssue("keyring-unreadable", str(exc)),))
        if raw == stored:
            return None
        kdf = self._kdf_override
        folder_ring: dict[str, Any] | None = None
        other_group = False
        if raw is not None:
            try:
                folder_ring = parse_keyring(raw)
                if type(folder_ring.get("format")) is int and folder_ring["format"] > max(READ_FORMATS):
                    # A later app version wrote it: never write an older keyring over it.
                    return RunReport(issues=(SyncIssue("update-required", KEYRING_NAME),))
            except KeyringError as exc:
                # Bytes that do not parse: the owner writes its keyring back; a member waits for it.
                if not sg.restores_over(session, state.group_id, raw, _kdf_override=kdf):
                    return RunReport(issues=(SyncIssue("keyring-corrupt", str(exc)),))
                folder_ring = None
            if folder_ring is not None and folder_ring.get("group_id") != state.group_id:
                if not sg.restores_over(session, state.group_id, raw, _kdf_override=kdf):
                    return RunReport(issues=(SyncIssue("folder-has-other-group", KEYRING_NAME),))
                other_group = isinstance(folder_ring.get("group_id"), str)
                folder_ring = None
        if raw is not None and folder_ring is not None:
            try:
                _check_lease(session, lease)
                sg.adopt_keyring(session, state.group_id, raw, _kdf_override=self._kdf_override)
                return None
            except sg.ShareGroupError as exc:
                if exc.reason == "removed":
                    return self._share_removed(session, lease, state, raw, exc.reason)
                return RunReport(issues=(SyncIssue(exc.reason, str(exc)),))
            except KeyringError as exc:
                _check_lease(session, lease)
                if sg.reconcile_owner_keyring(session, state.group_id, raw, _kdf_override=self._kdf_override):
                    # The owner's approvals, re-signed over the folder's grown roster: write that.
                    stored = sg.share_keyring(session, state.group_id)
                    issues.append(SyncIssue("keyring-merged", KEYRING_NAME))
                elif sg.grows_from(folder_ring, parse_keyring(stored)):
                    pass  # the folder is behind this device: the trusted keyring is written back below
                elif sg.superseded_join(session, state.group_id, raw, _kdf_override=self._kdf_override):
                    # Someone joined at the same moment and this device's join was lost: join again.
                    return RunReport(issues=(SyncIssue("superseded", state.group_id),))
                elif sg.restores_over(session, state.group_id, raw, _kdf_override=kdf):
                    pass  # the owner's keyring over anything else; a member's over a copy that fails to authenticate
                else:
                    if exc.reason in _REJOIN_REASONS:
                        return self._share_removed(session, lease, state, raw, exc.reason)
                    return RunReport(issues=(SyncIssue(_keyring_kind(exc.reason), str(exc)),))
        try:
            self.write_keyring(parse_keyring(stored), expected=raw)
        except FolderSyncError as exc:
            return RunReport(issues=(SyncIssue(exc.reason, str(exc)),))
        except OSError as exc:
            return RunReport(issues=(SyncIssue("write-failed", f"keyring: {exc}"),))
        if raw is not None and not any(i.kind == "keyring-merged" for i in issues):
            # Another share's keyring that the owner replaced is said apart (final review A1): two owners
            # of different groups in one folder would otherwise overwrite each other without a word.
            issues.append(SyncIssue("other-group-replaced" if other_group else "keyring-restored", KEYRING_NAME))
        return None

    def _share_run(self, session: Any, lease: Any, *, now: int) -> RunReport:
        """One run of a share group's folder (module docstring "Share groups")."""
        from . import share_group as sg

        group_id = self.share_group_id
        if group_id is None:
            return RunReport(issues=(SyncIssue("not-joined"),))
        try:
            info = sg.share_info(session, group_id)
            state = sg.share_state(session, group_id)
        except sg.ShareGroupError as exc:
            kind = "not-joined" if exc.reason == "not-joined" else "state-corrupt"
            return RunReport(issues=(SyncIssue(kind, group_id),))
        pro = sg.share_sync_allowed()
        if state.install_id != self.install_id:
            return RunReport(issues=(SyncIssue("rejoin-required", "install-mismatch"),))
        if not self.root.is_dir():
            return RunReport(issues=(SyncIssue("folder-missing", str(self.root)),))
        issues: list[SyncIssue] = []
        stop = self._share_keyring(session, lease, state, issues)
        if not pro:
            # Pro ended: the keyring step above still ran (a repair is a security action, like removing a
            # member, final review A2); no view is read or written.
            reported = stop.issues if stop is not None else tuple(issues)
            return RunReport(issues=(*reported, SyncIssue("pro-required", group_id)))
        if stop is not None:
            return stop
        _check_lease(session, lease)
        state = sg.share_state(session, group_id)
        ring = parse_keyring(state.keyring)  # trusted: written or adopted above
        own, owner = state.device_id, info["owner"]
        approved = set(approved_members(ring) or ()) | {owner}
        try:
            # Share v2: the content key only approved devices hold; share v1: the group key.
            gk = sg.view_key(session, group_id) if own in approved else None
        except KeyringError as exc:
            return RunReport(issues=(*issues, SyncIssue("tampered", str(exc))))
        if gk is None:
            # Not approved yet: the keyring was adopted above, but no peer view is merged and no own
            # view is written until the owner lets this device in (share v2: it cannot open them either).
            issues.append(SyncIssue("awaiting-approval", group_id))
            return RunReport(issues=tuple(issues))
        if info["shared_mode"] == "read":
            members = {owner} - {own}  # only the owner's edits flow; the owner reads nobody
        else:
            members = approved - {own}
        members = {d for d in members if is_safe_device_id(d)}
        ring_keys = {d: k for d, k in member_signing_keys(ring).items() if d in members}
        if owner in members:
            ring_keys[owner] = info["owner_key"]
        peers = self.read_peers(gk, own, members, state.last_seen, state.peer_digests, now=now,
                                signers={d: k for d, k in state.view_signers.items() if d in members},
                                keyring_keys=ring_keys)
        issues.extend(peers.issues)
        report = _ft.run_merge(session, lease, device_id=own, views=peers.views, now=now,
                           known_devices=approved | set(state.last_seen), collection_id=info["collection_id"])
        issues.extend(report.issues)
        _check_lease(session, lease)
        identity = state.identity()
        own_key = base64.b64encode(identity.signing_public_key).decode("ascii")
        keep = approved | {own}
        last_seen = {d: c for d, c in {**state.last_seen, **peers.seen}.items() if d in keep}
        digests = {d: h for d, h in {**state.peer_digests, **peers.digests}.items() if d in keep}
        signers = {d: k for d, k in {**state.view_signers, **peers.signers, **ring_keys}.items() if d in keep}
        new_state = dataclasses.replace(state, last_seen=last_seen, peer_digests=digests, view_signers=signers)
        accepted = [d for d, c in peers.seen.items() if c > state.last_seen.get(d, -1)]
        new_state = new_state.synced_with(accepted, int(now))
        own_file = self._own_file_status(gk, state, report.own_states, now)
        file_counter = own_file.counter
        if own_file.present and not own_file.self_signed and file_counter > state.own_counter:
            issues.append(SyncIssue("own-file-rewritten", f"{own}{DEVICE_SUFFIX}"))
            if file_counter - state.own_counter > MAX_COUNTER_JUMP:
                file_counter = state.own_counter
        counter = max(state.own_counter, file_counter) + 1
        needs_write = own_file.needs_write and report.own_states is not None
        if needs_write and counter >= RESERVED_COUNTER_MIN:
            issues.append(SyncIssue("counter-exhausted", f"own counter {counter - 1}"))
            needs_write = False
        if needs_write:
            new_state = dataclasses.replace(new_state, own_counter=counter,
                                            view_signers={**new_state.view_signers, own: own_key})
        if new_state != state:
            _check_lease(session, lease)
            sg.save_share_state(session, group_id, new_state)  # reserve the counter before writing
        wrote = False
        if needs_write and report.own_states is not None:
            _check_lease(session, lease)
            try:
                self.write_own(gk, own, report.own_states, counter, now=now, signing_key=identity.signing_key)
                wrote = True
            except SyncFormatError as exc:
                issues.append(SyncIssue("too-large", str(exc)))
            except (OSError, ValueError) as exc:
                issues.append(SyncIssue("write-failed", str(exc)))
        return dataclasses.replace(report, issues=tuple(issues), wrote=wrote)
