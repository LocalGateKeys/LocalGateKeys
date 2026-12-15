"""Durable rollback journal for interrupted single- and full-profile restores."""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import shutil
import uuid
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any

from . import outside_marks
from .config import atomic_write_bytes, replace_with_retry
from .file_lock import exclusive_writer
from .vault_errors import VaultError

if TYPE_CHECKING:
    from . import vault as _vault
else:
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


_JOURNAL_VERSION = 1
_MAX_JOURNAL_BYTES = 256 * 1024
_MARK_PURPOSE = "vault-restore-transaction"
_ROLLBACK_PREFIX = ".lgk-restore-rollback-"


def vault_restore_journal_path(path: Path) -> Path:
    path = Path(path)
    return path.with_name(path.name + ".restore.json")


def restore_rollback_dir(path: Path) -> Path:
    path = Path(path)
    return path.parent / f"{_ROLLBACK_PREFIX}{uuid.uuid4().hex}"


def _token_name(path: Path) -> str:
    return outside_marks.name_for(_MARK_PURPOSE, Path(path))


def _fallback_token_path(path: Path) -> Path:
    """Persistent per-user token store for platforms without the Windows outside-marks backend."""
    if os.name == "nt":
        raise VaultError("Could not persist restore recovery state")
    root = Path.home() / ".local" / "share" / "LocalGateKeys" / "restore-transactions"
    if _is_reparse(root):
        raise VaultError("Restore recovery state directory is unsafe")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    key = hashlib.sha256(str(Path(path).resolve()).encode("utf-8")).hexdigest()
    return root / f"{key}.token"


def _read_token(path: Path) -> str | None:
    if outside_marks.backend() is not None:
        return outside_marks.read(_token_name(path))
    token_path = _fallback_token_path(path)
    try:
        if _is_reparse(token_path) or token_path.stat().st_size > 256:
            raise VaultError("Restore recovery token is unsafe")
        return token_path.read_text(encoding="ascii")
    except FileNotFoundError:
        return None


def _write_token(path: Path, value: str) -> None:
    if outside_marks.backend() is not None:
        if not outside_marks.write(_token_name(path), value):
            raise VaultError("Could not persist restore recovery state")
        return
    token_path = _fallback_token_path(path)
    atomic_write_bytes(token_path, value.encode("ascii"))


def _delete_token(path: Path) -> None:
    if outside_marks.backend() is not None:
        if not outside_marks.delete(_token_name(path)):
            raise VaultError("Could not clear restore recovery state")
        return
    _fallback_token_path(path).unlink(missing_ok=True)


def _is_reparse(path: Path) -> bool:
    try:
        return path.is_symlink() or path.is_junction()
    except (AttributeError, OSError):
        return path.is_symlink()


def _journal_bytes(record: dict[str, Any]) -> bytes:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def restore_component_digest(path: Path) -> str:
    """Hash a regular file or directory tree without following reparse points."""
    path = Path(path)
    digest = hashlib.sha256()

    def update_path(kind: bytes, relative: str) -> None:
        encoded = relative.encode("utf-8", "surrogatepass")
        digest.update(kind + len(encoded).to_bytes(4, "big") + encoded)

    def update_file(file_path: Path, relative: str) -> None:
        if _is_reparse(file_path):
            raise VaultError("A profile component is a reparse point")
        file_digest = hashlib.sha256()
        size = 0
        try:
            with file_path.open("rb") as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    file_digest.update(chunk)
                    size += len(chunk)
        except OSError as exc:
            raise VaultError("A profile component could not be read for verification") from exc
        update_path(b"F", relative)
        digest.update(size.to_bytes(8, "big") + file_digest.digest())

    def walk(directory: Path, relative: str) -> None:
        try:
            children = sorted(directory.iterdir(), key=lambda item: item.name)
            for child in children:
                name = f"{relative}/{child.name}" if relative else child.name
                if _is_reparse(child):
                    raise VaultError("A profile component contains a reparse point")
                if child.is_dir():
                    update_path(b"D", name)
                    walk(child, name)
                elif child.is_file():
                    update_file(child, name)
                else:
                    raise VaultError("A profile component contains an unsupported file")
        except OSError as exc:
            raise VaultError("A profile component could not be enumerated for verification") from exc

    if _is_reparse(path):
        raise VaultError("A profile component is a reparse point")
    if path.is_file():
        # A component backup has a different leaf name than its original; digest the root content
        # independently of that transaction-local name so snapshots compare against their targets.
        update_file(path, ".")
    elif path.is_dir():
        update_path(b"D", ".")
        walk(path, "")
    else:
        raise VaultError("A profile component is not a regular file or directory")
    return digest.hexdigest()


def _mark_names(path: Path, vault_ids: list[str]) -> list[str]:
    if not isinstance(vault_ids, list) or len(vault_ids) > 2:
        raise VaultError("Restore transaction has an invalid vault identity")
    names = {outside_marks.name_for("rollback-mark", path)}
    for vault_id in vault_ids:
        if not isinstance(vault_id, str) or not vault_id or len(vault_id) > 256:
            raise VaultError("Restore transaction has an invalid vault identity")
        names.add(outside_marks.name_for_id("rollback-mark-id", vault_id))
    return sorted(names)


def restore_vault_ids(*headers: Any) -> list[str]:
    """Extract identities from validated headers, accepting legacy headers without an identity."""
    ids: list[str] = []
    for header in headers:
        if not isinstance(header, dict):
            raise VaultError("Restore vault header is malformed")
        if "vault_id" not in header:
            continue
        vault_id = header["vault_id"]
        if not isinstance(vault_id, str) or re.fullmatch(r"[0-9a-f]{32}", vault_id) is None:
            raise VaultError("Restore vault identity is malformed")
        if vault_id not in ids:
            ids.append(vault_id)
    if len(ids) > 2:
        raise VaultError("Restore vault identities are malformed")
    return ids


def _is_reserved_name(name: str) -> bool:
    check = getattr(ntpath, "isreserved", None)
    if check is not None:
        return bool(check(name))
    return PureWindowsPath(name).is_reserved()


def _safe_leaf(name: Any) -> bool:
    return (isinstance(name, str) and bool(name) and name not in {".", ".."}
            and not any(char in '/\\\\:*?<>|"' or ord(char) < 32 for char in name)
            and not name.endswith((" ", ".")) and not _is_reserved_name(name))


def validate_restore_targets(path: Path, targets: list[Path]) -> None:
    """Reject aliases and control files before any restore writes or snapshots."""
    path = Path(path)
    if not _safe_leaf(path.name) or not targets or _is_reparse(path.parent):
        raise VaultError("Restore profile paths are unsafe")
    base = path.parent.resolve()
    reserved = [vault_restore_journal_path(path), path.with_name(path.name + ".lock"),
                path.with_name(path.name + ".migration.json")]
    if any(_is_reparse(item) for item in reserved):
        raise VaultError("Restore control paths are unsafe")
    reserved_names = {item.name.casefold() for item in reserved}
    seen: set[str] = set()
    checked: list[Path] = []
    for target in targets:
        target = Path(target)
        name = target.name.casefold()
        if (not _safe_leaf(target.name) or target.parent.resolve() != base or name in seen
                or name in reserved_names or name.startswith(_ROLLBACK_PREFIX) or _is_reparse(target)):
            raise VaultError("Restore profile paths are unsafe or overlap")
        for other in [*checked, *reserved]:
            try:
                if target.exists() and other.exists() and target.samefile(other):
                    raise VaultError("Restore profile paths are unsafe or overlap")
            except OSError as exc:
                raise VaultError("Restore profile paths could not be verified") from exc
        seen.add(name)
        checked.append(target)
    if Path(targets[0]).name.casefold() != path.name.casefold():
        raise VaultError("Restore transaction does not include its vault")


def _validate_components(path: Path, components: Any) -> None:
    if not isinstance(components, list) or not 1 <= len(components) <= 1024:
        raise VaultError("Restore transaction components are unsafe")
    backups: set[str] = set()
    targets: list[Path] = []
    for item in components:
        if not isinstance(item, dict):
            raise VaultError("Restore transaction components are unsafe")
        target, backup, existed, digest = (item.get(key) for key in ("target", "backup", "existed", "old_sha256"))
        if (not isinstance(target, str) or not isinstance(backup, str)
                or not _safe_leaf(target) or not _safe_leaf(backup) or type(existed) is not bool
                or backup.casefold() in backups
                or (existed and (not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None))
                or (not existed and digest is not None)):
            raise VaultError("Restore transaction components are unsafe")
        backups.add(backup.casefold())
        targets.append(path.parent / target)
    validate_restore_targets(path, targets)


def create_restore_journal(path: Path, *, kind: str, rollback_dir: Path,
                           components: list[dict[str, Any]], vault_ids: list[str]) -> dict[str, Any]:
    """Persist rollback intent and a one-use out-of-folder digest before moving profile files."""
    path = Path(path)
    if not isinstance(kind, str) or kind not in {"single", "full"}:
        raise VaultError("Restore transaction kind is invalid")
    _mark_names(path, vault_ids)
    _validate_components(path, components)
    if vault_restore_journal_path(path).exists():
        raise VaultError("A vault restore transaction is already pending")
    base = path.parent.resolve()
    rollback_dir = Path(rollback_dir)
    if rollback_dir.parent.resolve() != base or not rollback_dir.name.startswith(_ROLLBACK_PREFIX):
        raise VaultError("Restore rollback directory is unsafe")
    try:
        uuid.UUID(rollback_dir.name[len(_ROLLBACK_PREFIX):])
    except ValueError as exc:
        raise VaultError("Restore rollback directory is unsafe") from exc
    if rollback_dir.exists():
        if _is_reparse(rollback_dir) or not rollback_dir.is_dir():
            raise VaultError("Restore rollback directory is unsafe")
    else:
        rollback_dir.mkdir(parents=True, exist_ok=False)
    marks: list[dict[str, str | None]] = []
    try:
        for name in _mark_names(path, vault_ids):
            value = outside_marks.read(name)
            if value is not None and (not isinstance(value, str) or len(value) > outside_marks.MAX_VALUE):
                raise VaultError("Could not snapshot rollback protection for restore")
            marks.append({"name": name, "value": value})
        nonce = uuid.uuid4().hex
        record: dict[str, Any] = {
            "version": _JOURNAL_VERSION,
            "kind": kind,
            "vault_path": str(path.resolve()),
            "rollback_dir": rollback_dir.name,
            "nonce": nonce,
            "vault_ids": sorted(set(vault_ids)),
            "marks": marks,
            "components": components,
        }
        for component in components:
            target, backup, existed = component.get("target"), component.get("backup"), component.get("existed")
            if (not isinstance(target, str) or Path(target).name != target or not isinstance(backup, str)
                    or Path(backup).name != backup or type(existed) is not bool):
                raise VaultError("Restore transaction component is unsafe")
            backup_path = rollback_dir / backup
            if existed and backup_path.exists() and restore_component_digest(backup_path) != component.get("old_sha256"):
                raise VaultError("Restore rollback snapshot is incomplete")
            if not existed and backup_path.exists():
                raise VaultError("Restore rollback snapshot is inconsistent")
        body = _journal_bytes(record)
        if len(body) > _MAX_JOURNAL_BYTES:
            raise VaultError("Restore transaction journal is too large")
        digest = hashlib.sha256(body).hexdigest()
        # A committed marker is written before the journal is removed. If power fails between those steps,
        # recovery knows the publication finished and only removes stale rollback material.
        token = f"active:{nonce}:{digest}"
        _write_token(path, token)
        atomic_write_bytes(vault_restore_journal_path(path), body)
        record["_digest"] = digest
        return record
    except BaseException:
        # No profile component has moved yet; remove the token/journal if this was a failed prepare.
        try:
            _delete_token(path)
        except VaultError:
            pass
        vault_restore_journal_path(path).unlink(missing_ok=True)
        shutil.rmtree(rollback_dir, ignore_errors=True)
        raise


def _read_restore_journal(path: Path) -> tuple[dict[str, Any], str] | None:
    journal_path = vault_restore_journal_path(path)
    if not journal_path.exists():
        return None
    if _is_reparse(journal_path):
        raise VaultError("Vault restore journal is unsafe")
    try:
        with journal_path.open("rb") as handle:
            body = handle.read(_MAX_JOURNAL_BYTES + 1)
        if len(body) > _MAX_JOURNAL_BYTES:
            raise ValueError("journal too large")
        raw = json.loads(body)
    except (OSError, ValueError, RecursionError) as exc:
        raise VaultError("Vault restore journal is damaged; recovery is required") from exc
    if (not isinstance(raw, dict) or raw.get("version") != _JOURNAL_VERSION
            or not isinstance(raw.get("kind"), str) or raw["kind"] not in {"single", "full"}):
        raise VaultError("Vault restore journal is malformed; recovery is required")
    try:
        if Path(str(raw["vault_path"])).resolve() != Path(path).resolve():
            raise ValueError
        rollback_name = raw["rollback_dir"]
        if (not isinstance(rollback_name, str) or Path(rollback_name).name != rollback_name
                or not rollback_name.startswith(_ROLLBACK_PREFIX)):
            raise ValueError
        uuid.UUID(rollback_name[len(_ROLLBACK_PREFIX):])
        nonce = raw["nonce"]
        if not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{32}", nonce) is None:
            raise ValueError
        ids = raw["vault_ids"]
        if not isinstance(ids, list) or len(ids) > 2 or any(not isinstance(item, str) or not item or len(item) > 256
                                                           for item in ids):
            raise ValueError
        expected_marks = _mark_names(path, ids)
        marks = raw["marks"]
        if (not isinstance(marks, list) or any(not isinstance(item, dict) for item in marks)
                or any(not isinstance(item.get("name"), str) for item in marks)
                or sorted(item["name"] for item in marks) != expected_marks
                or len(marks) != len(expected_marks)):
            raise ValueError
        for item in marks:
            if not isinstance(item, dict) or (item.get("value") is not None and
                                               (not isinstance(item["value"], str)
                                                or len(item["value"]) > outside_marks.MAX_VALUE)):
                raise ValueError
        _validate_components(path, raw["components"])
        if Path(path).parent.resolve().is_symlink() or _is_reparse(Path(path).parent):
            raise ValueError
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise VaultError("Vault restore journal is unsafe or incomplete") from exc
    return raw, hashlib.sha256(body).hexdigest()


def _remove_component(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if _is_reparse(path):
        raise VaultError("A profile component became a reparse point during restore recovery")
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()


def _set_token(path: Path, status: str, nonce: str, digest: str) -> None:
    current = _read_token(path)
    if current != f"active:{nonce}:{digest}":
        raise VaultError("Vault restore journal failed its recovery check")
    _write_token(path, f"{status}:{nonce}:{digest}")


def _finish_journal(path: Path, record: dict[str, Any], digest: str) -> None:
    _set_token(path, "committed", record["nonce"], digest)
    _cleanup_committed(path, record)


def _cleanup_committed(path: Path, record: dict[str, Any]) -> None:
    rollback = Path(path).parent / record["rollback_dir"]
    vault_restore_journal_path(path).unlink(missing_ok=True)
    if rollback.exists() and not _is_reparse(rollback):
        shutil.rmtree(rollback, ignore_errors=True)
    _delete_token(path)


def complete_restore_journal(path: Path, record: dict[str, Any]) -> None:
    """Commit a restore after all files and their rollback metadata are in place."""
    current, digest = _read_restore_journal(path) or (None, "")
    if current is None or current.get("nonce") != record.get("nonce"):
        raise VaultError("Restore transaction changed before completion")
    if _read_token(path) != f"active:{current['nonce']}:{digest}":
        raise VaultError("Vault restore journal failed its recovery check")
    _finish_journal(path, current, digest)


def recover_vault_restore(path: Path, *, lock_held: bool = False) -> str | None:
    """Roll back an active interrupted restore before vault parsing or unlock checks."""
    path = Path(path)
    journal_path = vault_restore_journal_path(path)
    # Read-only probes and a new restore into an empty directory must not create a lock sidecar just to
    # discover there is nothing to recover. Writers recheck under their lock before opening or publishing.
    if not journal_path.exists():
        return None
    if not lock_held:
        with exclusive_writer(path):
            return recover_vault_restore(path, lock_held=True)
    parsed = _read_restore_journal(path)
    if parsed is None:
        return None
    record, digest = parsed
    active = f"active:{record['nonce']}:{digest}"
    committed = f"committed:{record['nonce']}:{digest}"
    token = _read_token(path)
    if token == committed:
        _cleanup_committed(path, record)
        return "committed"
    if token != active:
        raise VaultError("Vault restore journal failed its recovery check")

    base = path.parent
    rollback = base / record["rollback_dir"]
    if _is_reparse(base) or _is_reparse(rollback):
        raise VaultError("Vault restore rollback directory is unsafe")
    # Validate every rollback source before changing any mark or profile component. A tampered or incomplete
    # later entry must not leave the profile partially rolled back.
    for item in reversed(record["components"]):
        target = base / item["target"]
        backup = rollback / item["backup"]
        if _is_reparse(target) or _is_reparse(backup):
            raise VaultError("Vault restore recovery encountered a reparse point")
        if item["existed"]:
            if backup.exists():
                if restore_component_digest(backup) != item["old_sha256"]:
                    raise VaultError("The pre-restore profile backup failed its integrity check")
            elif not target.exists() or restore_component_digest(target) != item["old_sha256"]:
                raise VaultError("The pre-restore profile could not be recovered")
        elif backup.exists():
            raise VaultError("The restore rollback snapshot is inconsistent")

    # Restore the prior marks first. If the registry is unavailable, the journal remains and no profile file changes.
    for item in record["marks"]:
        if item["value"] is None:
            if outside_marks.backend() is not None and not outside_marks.delete(item["name"]):
                raise VaultError("Could not restore rollback protection after an interrupted restore")
        elif outside_marks.backend() is not None and not outside_marks.write(item["name"], item["value"]):
            raise VaultError("Could not restore rollback protection after an interrupted restore")

    for item in reversed(record["components"]):
        target = base / item["target"]
        backup = rollback / item["backup"]
        if item["existed"]:
            if backup.exists():
                _remove_component(target)
                replace_with_retry(backup, target)
        else:
            _remove_component(target)
    _finish_journal(path, record, digest)
    return "rolled_back"
