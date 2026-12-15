"""Wi-Fi ``key-update``: a member that has no record pin (the pin map is full) stays unconfirmed, as in folder sync."""
from __future__ import annotations

import dataclasses

from test_lan_removal_v2 import _keyring_group, cheap_kdf  # noqa: F401 (fixture)
from test_sync_lan import devs, kinds  # noqa: F401 (fixture)

from localvault.sync import removal_records as rr
from localvault.sync import rotation_note as rn
from localvault.sync.vault_bridge import epoch_reset_fields, save_sync_state
from localvault.updates import canonical_json


def _rotate_on_a(a, new_ring, new_gk) -> None:
    save_sync_state(a.session, dataclasses.replace(a.state, epoch=2, key=new_gk.key, keyring=canonical_json(new_ring),
                                                   members_epoch=2,
                                                   rotation_note=rn.make_note(new_gk, (), a.state.identity()),
                                                   **epoch_reset_fields(a.state)))


def test_pinned_member_with_unchanged_key_stays_confirmed(devs, cheap_kdf):
    a, b, new_ring, new_gk = _keyring_group(devs)
    _rotate_on_a(a, new_ring, new_gk)
    assert kinds(b.sync_with(a)) == []
    assert b.state.epoch == 2 and a.device_id not in b.state.unacked_members


def test_member_without_a_pin_is_held_but_not_reported_as_changed(devs, cheap_kdf, monkeypatch):
    a, b, new_ring, new_gk = _keyring_group(devs)
    save_sync_state(b.session, dataclasses.replace(b.state, record_signers={}))
    monkeypatch.setattr(rr, "MAX_RECORD_SIGNERS", 0)  # no pin can be stored
    _rotate_on_a(a, new_ring, new_gk)
    assert "signer-changed" not in kinds(b.sync_with(a))
    st = b.state
    assert st.epoch == 2 and a.device_id in st.unacked_members
