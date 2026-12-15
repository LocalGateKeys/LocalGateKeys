"""Type-checking view of the VaultSession members that its mixins use.

VaultSession (localvault.vault) is assembled from mixins in vault_entries, vault_factors and
vault_prefs. At runtime the mixins derive from plain ``object``; for mypy they derive from
``SessionMembers`` (declarations only), so code in one mixin that uses state or methods defined elsewhere on
VaultSession is still type checked, and mypy reports a mismatch if VaultSession changes.
"""
from __future__ import annotations

import threading
from abc import abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .secret_text import SecretText
    from .vault_crypto import _HeldFactors

    class SessionMembers:
        # state set in VaultSession.__init__
        path: Path
        backup_dir: Path | None
        item_limit: int | None
        recovery_unlocked: bool
        last_recovery_phrase_change: dict[str, Any] | None
        _state_lock: threading.RLock
        _header: dict[str, Any]
        _catalog_version: int
        _key: bytearray | None
        _edit_token_key: bytearray | None
        _payload: dict[str, Any] | None
        _committed_payload: dict[str, Any] | None
        _recovery_entropy: bytearray | None
        _held_factors: _HeldFactors | None
        _history_marks: dict[str, Any]
        _rollback_marks_off: bool
        _suppress_rolling_backup: bool
        _batch_depth: int
        _batch_failed: bool
        _BACKUP_KEY_REBIND: str

        # methods (decorated with _under_session_lock, which is typed Any, are attributes here)
        save: Any
        _rotate_data_key: Any

        @property
        @abstractmethod
        def item_service(self) -> Any: ...
        @abstractmethod
        def _require_payload(self) -> dict[str, Any]: ...
        @abstractmethod
        def _require_typed_catalog(self) -> dict[str, Any]: ...
        @abstractmethod
        def _save_locked(self) -> None: ...
        @abstractmethod
        def _promoted_header(self, *, catalog_version: int,
                             password: SecretText | None = None) -> dict[str, Any]: ...
        @abstractmethod
        def _prefs(self) -> dict[str, Any]: ...
        @abstractmethod
        def _read_prefs(self) -> dict[str, Any]: ...
        @abstractmethod
        def _commit_prefs(self, changes: dict[str, Any]) -> None: ...
        @abstractmethod
        def _flag_backup_key_rebind(self) -> bool: ...

        # vault_totp_lock._TotpLockMixin (2FA lock)
        def totp_for_store(self, new: Any, old: Any = None, *, record: Any = None) -> dict[str, Any] | None: ...
        def totp_plain(self, totp: Any) -> dict[str, Any]: ...
else:
    SessionMembers = object
