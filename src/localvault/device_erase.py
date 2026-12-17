"""Erase one profile from this PC after a verified sync removal (WP-A).

Unlike ``ProfileManager.delete_profile`` (which archives the folder under ``DeletedProfiles``) this
removes the profile for good: this app's Windows Hello key, then every file in the profile folder
(vault file, journals, Hello/camera sidecars, generation and throttle files, settings, attachments,
OCR cache, opened documents, pre-restore safety copies and rolling vault copies, the sync watch
file), each overwritten once with random bytes, flushed and deleted, then the folder, the profile's
row in ``profiles.json`` and its master-required marker.  The stored scheduled-backup password lives
only in the vault file's encrypted prefs, so it goes with the vault.

Kept when possible (owner decision 2026-10-31): this profile's scheduled backups (``Backups/Scheduled``,
the ``backup_schedule`` filename pattern for this profile, encrypted full-backup containers only) are
moved first to ``<data dir>/Kept backups/<profile name> <YYYY-MM-DD>/``.  They are locked with the
separate backup password and hold the vault under the master password, so the master password alone
opens nothing in them.  Everything that only the master password protects is erased.  Keeping is best
effort and never holds up the erase: a backup that cannot be moved in a few seconds is erased with the
rest, and the notice says how many were kept and how many were lost.

Overwriting is best effort: an SSD may keep old blocks, and copies outside the profile folder (a
backup mirror folder, the cloud folder, earlier exports) are not touched.  The vault is encrypted in
any case.  ``erased-notice.json`` in the data folder lets the next start say what happened and where
the kept backups are.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import stat
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import atomic_write_json, data_dir, rename_with_retry

NOTICE_NAME = "erased-notice.json"
KEPT_DIR_NAME = "Kept backups"
# Time spent keeping scheduled backups, in total: past it each file gets one plain try.
KEEP_BUDGET_SECONDS = 4.0
_MKDIR_TRIES = 3
_ERROR_NOT_SAME_DEVICE = 17  # Windows: a rename across volumes
# A started erase remembers its kept folder here, so a retry after a failed erase still reports it.
_PENDING_KEPT = "erase-kept-{profile_id}.json"
_CHUNK = 1024 * 1024
_UNSAFE_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_RESERVED_NAMES = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                             *(f"LPT{i}" for i in range(1, 10))})


def _overwrite_and_delete(path: Path) -> None:
    if path.is_symlink():
        path.unlink()
        return
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)  # a read-only file cannot be opened for writing
    try:
        size = path.stat().st_size
        with open(path, "r+b", buffering=0) as fh:
            left = size
            while left > 0:
                step = min(left, _CHUNK)
                fh.write(os.urandom(step))
                left -= step
            os.fsync(fh.fileno())
    except OSError:
        pass  # still delete it below
    path.unlink()


def _hello_record_id(profile_dir: Path) -> str | None:
    try:
        raw = json.loads((profile_dir / "vault.hello.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = raw.get("id") if isinstance(raw, dict) else None
    return value if isinstance(value, str) else None


def _delete_hello_key(record_id: str) -> None:
    if sys.platform != "win32":
        return
    from .windows_hello import WindowsHello, validate_record_id

    WindowsHello().delete(validate_record_id(record_id))


def erase_tree(folder: Path, *, last: Path | None = None) -> list[str]:
    """Overwrite and delete everything under *folder* and the folder itself; the paths that remain.

    *last* (a file directly in *folder*) goes only once everything else is gone; while anything
    remains it stays too, so a later attempt still finds it.
    """
    left: list[str] = []
    if not folder.exists():
        return left
    links: list[Path] = []
    visited: list[Path] = []
    for current, dirs, files in os.walk(folder, topdown=True, followlinks=False):
        base = Path(current)
        for name in list(dirs):
            # os.walk descends into a Windows directory junction: only the link itself goes, never what
            # it points to (files outside the profile folder).
            if (base / name).is_symlink() or os.path.isjunction(base / name):
                dirs.remove(name)
                links.append(base / name)
            else:
                visited.append(base / name)
        for name in files:
            if last is not None and base / name == last:
                continue
            try:
                _overwrite_and_delete(base / name)
            except OSError:
                left.append(str(base / name))
    for link in links:
        try:
            os.rmdir(link)  # removes a junction or directory link, not its target
        except OSError:
            try:
                os.unlink(link)
            except OSError:
                left.append(str(link))
    for target in reversed(visited):  # deepest first
        try:
            target.rmdir()
        except OSError:
            left.append(str(target))
    if left:
        return left
    if last is not None and last.exists():
        try:
            _overwrite_and_delete(last)
        except OSError:
            return [str(last)]
    try:
        folder.rmdir()
    except OSError:
        left.append(str(folder))
    return left


def erase_profile(profiles: Any, profile_id: str, *, reason: str = "sync-removal",
                  delete_hello_key: Callable[[str], None] = _delete_hello_key,
                  now: Callable[[], float] = time.time) -> list[str]:
    """Erase *profile_id* (a ``ProfileManager``'s profile) for good; returns the paths that could not go.

    The caller locks the vault first.  When a file cannot be removed (still open elsewhere), the
    profile row and the sync watch file stay, so the next check tries again.
    """
    folder = Path(profiles.root) / "Profiles" / profile_id
    if folder.resolve().parent != (Path(profiles.root) / "Profiles").resolve():
        raise ValueError("profile folder escapes the profiles folder")
    record = _hello_record_id(folder)
    if record is not None:
        with contextlib.suppress(Exception):  # noqa: BLE001 - the sidecar goes either way
            delete_hello_key(record)
    from .sync.removal import watch_path

    pending = _read_pending(profile_id)  # an earlier attempt that already moved some
    name = next((p.name for p in profiles.list_profiles() if p.id == profile_id), "")
    try:
        # A backup an earlier attempt already kept (a copy whose source could not go) is not kept twice.
        result = keep_scheduled_backups(folder, profile_id, name, when=now(), skip=frozenset(pending.kept or ()))
    except OSError:
        result = KeepResult()  # cannot even list them: they are erased with the rest (the safe direction)
    # A backup the last attempt could not keep and that is gone now went with that attempt's erase.
    found_now = {*result.kept, *result.not_kept}
    pending.lost += sum(1 for item in pending.unkept if item not in found_now)
    if pending.kept is not None:
        pending.kept.extend(result.kept)
    pending.unkept = list(result.not_kept)
    if result.folder is not None:
        pending.folders.append(str(result.folder))
    if pending.folders or pending.unkept or pending.lost or pending.kept:
        with contextlib.suppress(OSError):
            atomic_write_json(_pending_path(profile_id), pending.to_json())
    from . import duress, vault

    # Before the files go (a vault-id mark is named from the file's header): the marks kept outside the folder
    # for this vault and its second vault, so nothing left on this PC names them.
    for marked in (folder / "vault.json", duress.decoy_path(folder / "vault.json")):
        with contextlib.suppress(Exception):  # noqa: BLE001 - best effort, like the marks themselves
            vault.forget_rollback_marks(marked)
    left = erase_tree(folder, last=watch_path(folder / "vault.json"))
    if left:
        return left
    profiles.forget_erased_profile(profile_id)
    from .unlock_policy import clear_master_unlock_requirement

    clear_master_unlock_requirement(profile_id)
    pending.lost += len(pending.unkept)  # the folder is gone: what was not kept went with it
    notice: dict[str, Any] = {"version": 1, "reason": reason, "erased_at": int(now())}
    earlier = _read_notice()  # an unread earlier notice keeps its folders and counts
    folders = [*_notice_folders(earlier), *pending.folders]
    if folders:
        notice["kept_folders"] = folders
    kept_count, lost_count = _notice_counts(earlier)
    lost_count += pending.lost
    kept_count = None if kept_count is None or pending.kept is None else kept_count + len(pending.kept)
    if kept_count is not None and (kept_count or lost_count):
        notice["backups_kept"] = kept_count
    if lost_count or "backups_kept" in notice:
        notice["backups_lost"] = lost_count
    with contextlib.suppress(OSError):
        atomic_write_json(data_dir() / NOTICE_NAME, notice)
    with contextlib.suppress(OSError):
        _pending_path(profile_id).unlink()
    return left


def safe_folder_name(name: str, *, fallback: str = "Vault", limit: int = 60) -> str:
    """*name* as one Windows-safe path component: no separators, control or reserved names, trailing dots."""
    cleaned = _UNSAFE_NAME.sub("_", str(name or "")).strip()[:limit].rstrip(". ").strip()
    if not cleaned:
        return fallback
    if cleaned.split(".")[0].strip().upper() in _RESERVED_NAMES:
        cleaned = f"_{cleaned}"
    return cleaned


def _scheduled_backups(folder: Path, profile_id: str) -> list[Path]:
    """This profile's scheduled backups in its own folder: its filename pattern and an encrypted container."""
    from .backup_schedule import (
        SCHEDULED_DIR_NAME,
        ScheduleError,
        ensure_encrypted_container,
        owned_backups,
        profile_tag,
    )

    found: list[Path] = []
    for path in owned_backups(folder / "Backups" / SCHEDULED_DIR_NAME, profile_tag(profile_id)):
        try:
            ensure_encrypted_container(path)
        except ScheduleError:
            continue  # not a backup-password container: erased with the rest
        found.append(path)
    return found


def _kept_destination(name: str, when: float) -> Path:
    base = f"{safe_folder_name(name)} {datetime.fromtimestamp(when).strftime('%Y-%m-%d')}"
    parent = data_dir() / KEPT_DIR_NAME
    for counter in range(1, 1000):
        candidate = parent / (base if counter == 1 else f"{base} ({counter})")
        if not candidate.exists():
            return candidate
    raise OSError("too many kept backup folders share one name")


@dataclass
class KeepResult:
    """What ``keep_scheduled_backups`` did: the kept folder (None: nothing kept) and file names."""

    folder: Path | None = None
    kept: list[str] = field(default_factory=list)
    not_kept: list[str] = field(default_factory=list)


def _make_kept_folder(name: str, when: float, deadline: float) -> Path | None:
    """A new, empty kept folder: tried again, then under the next free name; None when none can be made."""
    for attempt in range(_MKDIR_TRIES):
        try:
            target = _kept_destination(name, when)
            target.mkdir(parents=True)  # never an existing folder: FileExistsError tries the next name
            return target
        except OSError:
            if attempt + 1 < _MKDIR_TRIES and time.monotonic() < deadline:
                time.sleep(0.05 * (attempt + 1))
    return None


def _cross_volume(exc: OSError) -> bool:
    return exc.errno == errno.EXDEV or getattr(exc, "winerror", None) == _ERROR_NOT_SAME_DEVICE


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_verify_delete(source: Path, target: Path) -> None:
    """Copy *source* to a new *target*, check size and hash, then delete *source*; raises when not kept."""
    try:
        with open(source, "rb") as src, open(target, "xb") as dst:  # "x": never replaces a file
            for chunk in iter(lambda: src.read(_CHUNK), b""):
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        if target.stat().st_size != source.stat().st_size or _sha256(target) != _sha256(source):
            raise OSError("the kept copy does not match its backup")
    except BaseException:
        with contextlib.suppress(OSError):
            target.unlink()
        raise
    with contextlib.suppress(OSError):
        source.unlink()  # the copy is kept either way; a source left behind is erased with the rest


def _move_one(source: Path, target: Path, *, retry: bool) -> None:
    if os.path.lexists(target):
        raise FileExistsError(str(target))  # never replace a file in the kept folder
    try:
        if retry:
            rename_with_retry(source, target)
        else:
            os.rename(source, target)
    except OSError as exc:
        if not _cross_volume(exc):
            raise
        _copy_verify_delete(source, target)


def keep_scheduled_backups(folder: Path, profile_id: str, profile_name: str, *, when: float,
                           budget: float = KEEP_BUDGET_SECONDS, skip: frozenset[str] = frozenset()) -> KeepResult:
    """Move this profile's scheduled backups out of *folder* before the erase, as far as possible.

    Only files that pass ``_scheduled_backups`` are moved.  A move refused for a moment (Windows
    sharing) is tried again, one across volumes is copied, checked and then deleted.  One that still
    cannot be moved stays, is listed in ``not_kept`` and is erased with the rest.  Takes about *budget*
    seconds at most (past it, each remaining file gets one plain try).  Names in *skip* (kept by an
    earlier attempt) are left to the erase.
    """
    result = KeepResult()
    sources = [path for path in _scheduled_backups(folder, profile_id) if path.name not in skip]
    if not sources:
        return result
    deadline = time.monotonic() + budget
    target = _make_kept_folder(profile_name, when, deadline)
    if target is None:
        result.not_kept = [source.name for source in sources]
        return result
    for source in sources:
        try:
            _move_one(source, target / source.name, retry=time.monotonic() < deadline)
            result.kept.append(source.name)
        except OSError:
            result.not_kept.append(source.name)
    if result.kept:
        result.folder = target
    else:
        with contextlib.suppress(OSError):
            target.rmdir()
    return result


def _pending_path(profile_id: str) -> Path:
    return data_dir() / _PENDING_KEPT.format(profile_id=profile_id)


def _string_list(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


@dataclass
class _Pending:
    """An erase that started: kept folders, the names of the backups kept so far (None: an older file
    that did not count them), backups already lost, and the names the last attempt could not keep."""

    folders: list[str] = field(default_factory=list)
    kept: list[str] | None = field(default_factory=list)
    lost: int = 0
    unkept: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"version": 2, "kept_folders": self.folders, "backups_lost": self.lost,
                               "unkept": self.unkept}
        if self.kept is not None:
            out["kept"] = self.kept
        return out


def _read_pending(profile_id: str) -> _Pending:
    try:
        raw = json.loads(_pending_path(profile_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _Pending()
    if not isinstance(raw, dict):
        return _Pending()
    folders = _string_list(raw.get("kept_folders"))
    kept: list[str] | None = _string_list(raw.get("kept")) if isinstance(raw.get("kept"), list) else None
    if kept is None and not folders:
        kept = []  # nothing was kept, so nothing is uncounted
    return _Pending(folders=folders, kept=kept, lost=_count(raw.get("backups_lost")) or 0,
                    unkept=_string_list(raw.get("unkept")))


def _notice_counts(raw: dict[str, Any] | None) -> tuple[int | None, int]:
    """Kept and lost counts of an earlier notice; kept is None when it lists folders but no count."""
    if not raw:
        return 0, 0
    kept = _count(raw.get("backups_kept"))
    if kept is None and not _notice_folders(raw):
        kept = 0
    return kept, _count(raw.get("backups_lost")) or 0


def _read_notice() -> dict[str, Any] | None:
    try:
        raw = json.loads((data_dir() / NOTICE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else {}


def _notice_folders(raw: dict[str, Any] | None) -> list[str]:
    return _string_list(raw.get("kept_folders")) if raw else []


def erased_notice() -> dict[str, Any] | None:
    """``{"erased_at": seconds}`` while the "this device was erased" notice waits to be read.

    Plus ``"kept_folders": [path, ...]`` when scheduled backups were moved out before the erase, and
    ``"backups_kept"`` / ``"backups_lost"`` (how many were kept, how many were erased because they
    could not be moved) when there were any.  A notice written before the counts has only the folders.
    """
    raw = _read_notice()
    if raw is None:
        return None
    when = raw.get("erased_at")
    notice: dict[str, Any] = {"erased_at": when if type(when) is int else 0}
    folders = _notice_folders(raw)
    if folders:
        notice["kept_folders"] = folders
    for key in ("backups_kept", "backups_lost"):
        value = _count(raw.get(key))
        if value is not None:
            notice[key] = value
    return notice


def dismiss_erased_notice() -> None:
    with contextlib.suppress(OSError):
        (data_dir() / NOTICE_NAME).unlink()
