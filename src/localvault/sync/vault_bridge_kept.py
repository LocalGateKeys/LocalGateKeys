"""Kept device identity across rejoin (re-exported by vault_bridge)."""
from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .pairing import DeviceIdentity, PairingError
from .vault_bridge_state import (
    _IDENTITY_KEYS,
    MAX_GROUP_ID,
    MAX_INSTALL_ID,
    SyncGroupState,
    _text,
    save_sync_state,
    sync_only_save,
)
from .vault_bridge_types import _MAX_INT53, _MAX_INT63, BridgeError

# --- kept identity (keep the device id on rejoin, 2026-11-17) -------------------------------------------------

#: Payload key of the kept identity; ``backup.DEVICE_ONLY_PAYLOAD_KEYS`` strips it from every backup.
KEPT_IDENTITY_KEY = "sync_rejoin"
KEPT_IDENTITY_VERSION = 1
_KEPT_KEYS = frozenset({"version", "group_id", "device_identity", "install_id", "own_counter", "hello_counter"})


@dataclass(frozen=True)
class KeptIdentity:
    """The identity this device had in the group it left, and the counters peers hold it to.

    A peer refuses a file or hello from this device id whose counter is not above the last one it
    accepted, so a rejoin under the same id must continue them: ``own_counter`` (the folder view
    counter, ``SyncGroupState.own_counter``) and ``hello_counter`` (the Wi-Fi session hello).  The vault
    generation and the per-item version vectors (``sync_meta``) are not cleared by Leave, so they
    continue by themselves.  ``install_id`` binds it to this installation: a copied or restored vault
    never reuses another PC's identity.
    """

    group_id: str
    device_identity: Mapping[str, str] = field(repr=False)
    install_id: str
    own_counter: int = 0
    hello_counter: int = 0

    def __post_init__(self) -> None:
        _text(self.group_id, "kept group id", MAX_GROUP_ID)
        _text(self.install_id, "kept install id", MAX_INSTALL_ID)
        identity = self.device_identity
        if not isinstance(identity, Mapping) or set(identity) != _IDENTITY_KEYS:
            raise BridgeError("Kept device identity is malformed")
        try:
            DeviceIdentity.from_protected_dict(identity)
        except PairingError as exc:
            raise BridgeError(f"Kept device identity is malformed: {exc}") from None
        object.__setattr__(self, "device_identity", dict(identity))
        if type(self.own_counter) is not int or not 0 <= self.own_counter <= _MAX_INT53:
            raise BridgeError("Kept own counter is malformed")
        if type(self.hello_counter) is not int or not 0 <= self.hello_counter <= _MAX_INT63:
            raise BridgeError("Kept hello counter is malformed")

    @property
    def device_id(self) -> str:
        return self.device_identity["device_id"]

    def identity(self) -> DeviceIdentity:
        return DeviceIdentity.from_protected_dict(self.device_identity)

    @classmethod
    def of(cls, state: SyncGroupState) -> KeptIdentity:
        """What Leave keeps of *state* (bound to the state's own install id, which must be set)."""
        return cls(state.group_id, state.device_identity, state.install_id or "",
                   own_counter=state.own_counter, hello_counter=state.hello_counter)

    def to_dict(self) -> dict[str, Any]:
        return {"version": KEPT_IDENTITY_VERSION, "group_id": self.group_id,
                "device_identity": dict(self.device_identity), "install_id": self.install_id,
                "own_counter": self.own_counter, "hello_counter": self.hello_counter}

    @classmethod
    def from_dict(cls, raw: Any) -> KeptIdentity:
        if not isinstance(raw, Mapping) or set(raw) != _KEPT_KEYS or raw.get("version") != KEPT_IDENTITY_VERSION:
            raise BridgeError("Kept device identity is malformed")
        return cls(raw["group_id"], raw["device_identity"], raw["install_id"],
                   own_counter=raw["own_counter"], hello_counter=raw["hello_counter"])

    def continue_counters(self, state: SyncGroupState) -> SyncGroupState:
        """*state* (a new membership under this identity) with counters that never go below the kept ones."""
        return dataclasses.replace(state, own_counter=max(state.own_counter, self.own_counter),
                                   hello_counter=max(state.hello_counter, self.hello_counter))


def load_kept_identity(session: Any) -> KeptIdentity | None:
    """The kept identity, or None (none kept, or one that does not parse: it is then simply not reused)."""
    raw = session._require_typed_catalog().get(KEPT_IDENTITY_KEY)
    if raw is None:
        return None
    try:
        return KeptIdentity.from_dict(raw)
    except BridgeError:
        return None


def kept_identity_for(session: Any, group_id: Any, install_id: Any) -> KeptIdentity | None:
    """The kept identity if it may be reused to join *group_id* on installation *install_id*, else None.

    Never in the duress vault (it never keeps one, and must not use one either).
    """
    from ..duress import is_decoy

    if is_decoy(session):
        return None
    kept = load_kept_identity(session)
    if kept is None or kept.group_id != group_id or kept.install_id != install_id:
        return None
    return kept


def drop_kept_identity(session: Any) -> bool:
    """Forget the kept identity; returns whether there was one."""
    payload = session._require_typed_catalog()
    if KEPT_IDENTITY_KEY not in payload:
        return False
    with sync_only_save(session), session.transaction():
        session._require_typed_catalog().pop(KEPT_IDENTITY_KEY, None)
    return True


def save_rejoined_state(session: Any, state: SyncGroupState, *, drop_kept: bool) -> None:
    """Store a new membership; with *drop_kept*, forget the kept identity in the same save.

    A join of the kept group drops it either way: it is the live identity again, or it could not be
    reused (removed, another key) and must not be tried again.
    """
    with sync_only_save(session), session.transaction():
        save_sync_state(session, state)
        if drop_kept:
            session._require_typed_catalog().pop(KEPT_IDENTITY_KEY, None)
