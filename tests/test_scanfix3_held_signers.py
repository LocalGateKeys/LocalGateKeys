"""``removal_records.held_signers``: a folder-sync member without a record pin (the pin map is full) is held."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from localvault.sync import removal_records as rr
from localvault.sync.pairing import DeviceIdentity
from localvault.sync.vault_bridge_state import SyncGroupState

VECTORS = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "sync"
GROUP = "5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64"


def _identity(name: str) -> DeviceIdentity:
    data = json.loads((VECTORS / "identities.json").read_text(encoding="utf-8"))
    return DeviceIdentity.from_protected_dict(data["devices"][name]["private"])


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _state(**changes: object) -> SyncGroupState:
    ids = [_identity(n).device_id for n in "ABC"]
    return SyncGroupState(group_id=GROUP, epoch=1, key=os.urandom(32),
                          device_identity=_identity("A").protected_dict(),
                          keyring=(VECTORS / "keyring_epoch1.json").read_bytes(),
                          members_epoch=1, members=tuple(ids), **changes)


def test_pinned_members_with_unchanged_keys_are_not_held() -> None:
    state = rr.pin_signers(_state())
    keys = rr._ring_keys(state)
    assert keys and rr.held_signers(state, keys) == set()


def test_changed_key_is_held() -> None:
    state = rr.pin_signers(_state())
    b = _identity("B").device_id
    keys = {**rr._ring_keys(state), b: _b64(_identity("C").signing_public_key)}
    assert b in rr.held_signers(state, keys)


def test_member_without_pin_when_map_full_is_held() -> None:
    filler_key = _b64(_identity("C").signing_public_key)
    fillers = {f"filler-{i:03d}": filler_key for i in range(rr.MAX_RECORD_SIGNERS)}
    state = _state(record_signers=fillers)
    b = _identity("B").device_id
    new_key = _b64(_identity("C").signing_public_key)  # B's key changed; no pin can record the old one
    keys = {**fillers, b: new_key}
    assert b not in rr.pin_signers(state, keys).record_signers  # the map is full
    assert rr.changed_signers(state, keys) == set()  # the old check missed it
    assert b in rr.held_signers(state, keys)
