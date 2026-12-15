"""Moving document files during a sync run (folder and Wi-Fi); format in ``attachment_sync``.

* ``import_missing``: before ``run_merge``, every live document in the peer views whose file this
  vault lacks is fetched (``fetch(ref) -> blob | None``), verified and stored.  A document whose
  file is still missing is then set aside by ``apply`` (``attachment-missing``) and retried on the
  next run; a refused (tampered) blob gives ``attachment-refused`` and stores nothing.
* Folder capability (publish gating): ``attachments/<device_id>.lgkcap`` is a zero-record
  format-1 view of the current epoch, signed like a view (``attachments/<device_id>.lgkcap.lgksig``).
  It counts only when it decodes under the group key, names that device, and its signature
  verifies with the key this device trusts for it.  Anything else is "not capable".
* Personal collections (sub-plan 07 Task 4), same gating: ``attachments/<device_id>.lgkcol`` (+
  ``.lgkcol.lgksig``), the same zero-record signed view but with counter 1, so a document
  capability file copied under the collections name never counts.
* Emergency access (sub-plan 08): the same kind of file under ``attachments/<device_id>.lgkheircap`` advertises the ``heir``
  feature: that device reads the emergency access plan namespace (``feature="heir"``).
* Custom item icons (contract 2026-11-30 I4): ``attachments/<device_id>.lgkicon`` (+ ``.lgkicon.lgksig``), the
  same zero-record signed view with counter 2 (``feature="icons"``): icon states are merged and published in a
  folder only when every other member has a valid one.
* Second kind (documents, collections, icons): ``<device_id>.lgkcap2`` / ``.lgkcol2`` / ``.lgkicon2`` (+ ``.lgksig``),
  the same zero-record signed format-1 view with a reserved counter (``CAP_V2_COUNTERS``, at or above
  ``RESERVED_COUNTER_MIN``, which no other signed file is written with). Both kinds are written. A member counts as
  capable with a valid second-kind file, or with a valid first-kind one until this device pinned the feature for
  the group (``capability_pins``: every other member had a valid second-kind file); after that only the second
  kind counts there.
* ``publish_folder_blobs``: before the own view is written, the blob of every own document that
  is not in the folder yet is written (content addressed, never rewritten).
"""
from __future__ import annotations

import base64
import contextlib
import os
import secrets
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519

from ..attachments import AttachmentError, AttachmentStore
from .attachment_sync import BLOBS_DIR_NAME, MAX_ATTACHMENTS, AttachmentRef, BlobFolder
from .engine import ItemState
from .group import (
    MAX_SIG_BYTES,
    GroupKey,
    decode_view,
    encode_view,
    sign_view,
    verify_view_signature,
)
from .runner import SyncIssue
from .vault_bridge import _check_lease, document_refs, remember_blob, sync_only_save

CAP_SUFFIX = ".lgkcap"
CAP_SIG_SUFFIX = ".lgkcap.lgksig"
COLLECTIONS_CAP_SUFFIX = ".lgkcol"
COLLECTIONS_CAP_SIG_SUFFIX = ".lgkcol.lgksig"
#: Custom item icons (contract 2026-11-30 I4): same format as ``.lgkcol``, view counter 2.
ICONS_CAP_SUFFIX = ".lgkicon"
ICONS_CAP_SIG_SUFFIX = ".lgkicon.lgksig"
#: Feature -> (capability file suffix, its signature's suffix).
CAP_FEATURES = {"documents": (CAP_SUFFIX, CAP_SIG_SUFFIX),
                "collections": (COLLECTIONS_CAP_SUFFIX, COLLECTIONS_CAP_SIG_SUFFIX),
                "heir": (".lgkheircap", ".lgkheircap.lgksig"),
                "icons": (ICONS_CAP_SUFFIX, ICONS_CAP_SIG_SUFFIX)}
MAX_CAP_BYTES = 4096
#: The view ``counter`` a capability file carries, per feature (review M1), so a file copied under another
#: feature's name never counts. The heir file's is the largest view counter (2**53 - 1), which no real view,
#: heartbeat or documents capability ever carries (those start at 0 or 1 and count up), so a copy of another
#: signed file of the device does not pass as the heir capability.
CAP_COUNTERS = {"documents": 0, "collections": 1, "heir": 2**53 - 1, "icons": 2}
#: View counters at or above this are reserved for capability files: no view, witness or other signed file is ever
#: written with one, so none can pass as a capability file of the second kind below.
RESERVED_COUNTER_MIN = 2**53 - 16
#: Capability files, second kind: the same zero-record signed format-1 view under its own name, with a reserved
#: counter per feature (like heir's), so a copy of a heartbeat, a view, a first-kind file or another feature's file
#: never counts. Older apps look only for the exact first-kind names, so they never see these.
CAP_V2_FEATURES = {"documents": (".lgkcap2", ".lgkcap2.lgksig"),
                   "collections": (".lgkcol2", ".lgkcol2.lgksig"),
                   "icons": (".lgkicon2", ".lgkicon2.lgksig")}
CAP_V2_COUNTERS = {"documents": 2**53 - 2, "collections": 2**53 - 3, "icons": 2**53 - 4}


def _present(store: AttachmentStore) -> set[str]:
    out = set()
    for row in store._payload().get("attachments", []) or []:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            try:
                path = store._path(row["id"])
            except AttachmentError:
                continue
            if path.is_file() and not path.is_symlink():
                out.add(row["id"])
    return out


def unique_refs(refs: Iterable[AttachmentRef]) -> tuple[list[AttachmentRef], list[SyncIssue]]:
    """One reference per attachment id (a conflicting second one is dropped), at most ``MAX_ATTACHMENTS``."""
    seen: dict[str, AttachmentRef] = {}
    issues: list[SyncIssue] = []
    for ref in refs:
        known = seen.get(ref.attachment_id)
        if known is None:
            if len(seen) >= MAX_ATTACHMENTS:
                issues.append(SyncIssue("too-many-attachments", str(MAX_ATTACHMENTS)))
                break
            seen[ref.attachment_id] = ref
        elif known != ref:
            issues.append(SyncIssue("attachment-refused", f"{ref.attachment_id}: two different files"))
    return list(seen.values()), issues


def import_missing(session: Any, lease: Any, states: Iterable[ItemState],
                   fetch: Callable[[AttachmentRef], bytes | None]) -> list[SyncIssue]:
    refs, issues = unique_refs(document_refs(states))
    if not refs:
        return issues
    store = AttachmentStore(session)
    have = _present(store)
    for ref in sorted(refs, key=lambda r: r.blob):
        if ref.attachment_id in have:
            continue
        blob = fetch(ref)
        if blob is None:
            continue  # apply reports attachment-missing for the document
        _check_lease(session, lease)
        try:
            with sync_only_save(session):
                store.import_sync_blob(ref, blob)
        except AttachmentError as exc:
            issues.append(SyncIssue("attachment-refused", f"{ref.attachment_id}: {exc}"))
            continue
        remember_blob(ref.catalog_record(), ref.blob, ref.blob_size)
    return issues


def own_blob(session: Any, ref: AttachmentRef) -> bytes | None:
    """The blob of one of this vault's attachments when it matches *ref*, else None."""
    try:
        ref_dict, blob = AttachmentStore(session).export_sync_blob(ref.attachment_id)
    except AttachmentError:
        return None
    return blob if ref_dict["blob"] == ref.blob else None


# --- folder --------------------------------------------------------------------------------


def _cap_paths(sync_dir: Path, device_id: str, feature: str = "documents", *, v2: bool = False) -> tuple[Path, Path]:
    suffix, sig_suffix = (CAP_V2_FEATURES if v2 else CAP_FEATURES)[feature]
    folder = Path(sync_dir) / BLOBS_DIR_NAME
    cap, sig = folder / f"{device_id}{suffix}", folder / f"{device_id}{sig_suffix}"
    if cap.parent != folder or sig.parent != folder or cap.name != f"{device_id}{suffix}":
        raise ValueError("capability file escapes the attachments folder")
    return cap, sig


def _read_small(path: Path, limit: int) -> bytes | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_bytes()
    except OSError:
        return None


def folder_capable(sync_dir: Path, gk: GroupKey, device_id: str, signer: str | None, *,
                   feature: str = "documents", v2: bool = False) -> bool:
    """Whether *device_id* published a valid signed capability file for *feature* under *gk* (see the module
    docstring); *v2*: the second-kind file (``CAP_V2_FEATURES``), which must also be a format-1 view."""
    if signer is None:
        return False
    try:
        cap_path, sig_path = _cap_paths(sync_dir, device_id, feature, v2=v2)
    except ValueError:
        return False
    raw, sig = _read_small(cap_path, MAX_CAP_BYTES), _read_small(sig_path, MAX_SIG_BYTES)
    if raw is None or sig is None:
        return False
    try:
        view = decode_view(gk, raw, expected_device_id=device_id, max_bytes=MAX_CAP_BYTES, max_records=0)
        public = base64.b64encode(verify_view_signature(sig, raw, view.header)).decode("ascii")
    except ValueError:
        return False
    if v2:
        return (public == signer and view.header.get("format") == 1
                and view.header.get("counter") == CAP_V2_COUNTERS[feature])
    return public == signer and view.header.get("counter") == CAP_COUNTERS[feature]


def group_capable(sync_dir: Path, gk: GroupKey, members: Iterable[str], signers: Mapping[str, str],
                  feature: str, pinned: Iterable[str]) -> tuple[bool, bool]:
    """(every member in *members* is capable for *feature*, every one has a valid second-kind file for it).

    A member is capable with a valid second-kind file, or with a valid first-kind one while *feature* is not in
    *pinned* (``capability_pins``: once every other member had a second-kind file, a first-kind one no longer
    counts in that group).
    """
    v1_counts = feature not in set(pinned)
    capable = all_v2 = True
    for device_id in members:
        signer = signers_for(signers, device_id)
        v2 = folder_capable(sync_dir, gk, device_id, signer, feature=feature, v2=True)
        all_v2 = all_v2 and v2
        if not v2 and not (v1_counts and folder_capable(sync_dir, gk, device_id, signer, feature=feature)):
            capable = False
    return capable, all_v2


def remove_v2_capabilities(sync_dir: Path, device_id: str) -> None:
    """Delete *device_id*'s second-kind capability files (a removed member); best effort."""
    for feature in CAP_V2_FEATURES:
        try:
            paths = _cap_paths(sync_dir, device_id, feature, v2=True)
        except ValueError:
            return
        for path in paths:
            with contextlib.suppress(OSError):
                path.unlink()


def collections_capable(sync_dir: Path, gk: GroupKey, device_id: str, signer: str | None) -> bool:
    """Whether *device_id* reads personal collection states (its signed ``.lgkcol`` file)."""
    return folder_capable(sync_dir, gk, device_id, signer, feature="collections")


def icons_capable(sync_dir: Path, gk: GroupKey, device_id: str, signer: str | None) -> bool:
    """Whether *device_id* reads custom item icon states (its signed ``.lgkicon`` file)."""
    return folder_capable(sync_dir, gk, device_id, signer, feature="icons")


def _atomic(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def write_capability(sync_dir: Path, gk: GroupKey, device_id: str, signing_key: ed25519.Ed25519PrivateKey,
                     signer: str, *, now: int, feature: str = "documents", v2: bool = False) -> bool:
    """Write this device's capability file for *feature* (*v2*: the second-kind one) unless a valid one is there;
    whether it wrote."""
    if folder_capable(sync_dir, gk, device_id, signer, feature=feature, v2=v2):
        return False
    cap_path, sig_path = _cap_paths(sync_dir, device_id, feature, v2=v2)
    raw = encode_view(gk, device_id, (CAP_V2_COUNTERS if v2 else CAP_COUNTERS)[feature], (), now)
    cap_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic(cap_path, raw)
    _atomic(sig_path, sign_view(raw, signing_key))
    return True


def write_collections_capability(sync_dir: Path, gk: GroupKey, device_id: str,
                                 signing_key: ed25519.Ed25519PrivateKey, signer: str, *, now: int) -> bool:
    """Write this device's ``.lgkcol`` capability file unless a valid one is there; whether it wrote."""
    return write_capability(sync_dir, gk, device_id, signing_key, signer, now=now, feature="collections")


def publish_folder_blobs(session: Any, folder: BlobFolder, own_states: Iterable[ItemState], *,
                         now: float | None = None) -> list[SyncIssue]:
    """Write the blob of every own document missing from the folder (before the view is written).

    A blob already there is kept when its length is right (its time is refreshed so a concurrent
    sweep leaves it); a truncated or wrong-length one (a half-synced cloud copy) is rewritten.
    """
    issues: list[SyncIssue] = []
    now = time.time() if now is None else now
    present = folder.ids()
    done: set[str] = set()
    for ref in document_refs(own_states):
        if ref.blob in done:
            continue
        exists = ref.blob in present
        if exists and folder.keep(ref.blob, ref.blob_size, now=now):
            done.add(ref.blob)
            continue
        blob = own_blob(session, ref)
        if blob is None:
            issues.append(SyncIssue("attachment-missing", f"own:{ref.attachment_id}"))
            continue
        try:
            folder.write(blob, replace=exists)
        except (OSError, ValueError) as exc:
            issues.append(SyncIssue("write-failed", f"attachment: {exc}"))
            continue
        done.add(ref.blob)
    return issues


def referenced_blobs(state_sets: Iterable[Iterable[ItemState]]) -> set[str]:
    out: set[str] = set()
    for states in state_sets:
        out |= {ref.blob for ref in document_refs(states)}
    return out


def signers_for(mapping: Mapping[str, str], device_id: str) -> str | None:
    value = mapping.get(device_id)
    return value if isinstance(value, str) else None
