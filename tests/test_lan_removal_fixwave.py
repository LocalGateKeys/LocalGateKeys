"""Removal v2 over Wi-Fi, fix wave of 2026-11-26: the rotation note in ``key-update`` (R1), features and
records before the view with ``key-mismatch`` (R6), the apply reports, and ``drop_lan_peers`` (quota before
any write, ``key_known``).  ``docs/formats/LAN_SYNC_V3.md`` section 7.
"""
from __future__ import annotations

import dataclasses
import json
import os

import pytest
import test_sync_lan as lan_tests
from test_lan_removal_v2 import _b64, _key_update, _record, _Recorder, _rotate, _second_pair, _trio
from test_sync_lan import (  # noqa: F401 (fixture)
    _group_ab,
    _peer_record,
    _serve,
    _web,
    devs,
    kinds,
)

from localvault.sync import lan_sync as lan
from localvault.sync import lan_sync_removal, lan_sync_serve, pairing
from localvault.sync import removal_records as rr
from localvault.sync import rotation_note as rn
from localvault.sync.group import GroupKey
from localvault.sync.vault_bridge import save_sync_state

NOW = lan_tests.NOW


def _synced_trio(devs):
    a, b, c = _trio(devs)
    for x, y in ((b, a), (c, a), (b, c)):
        assert kinds(x.sync_with(y)) == []
    return a, b, c


# --- R1: no handover without a verified rotation note ---------------------------------------------------


def test_a_rotation_without_a_note_gives_no_handover(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    _rotate(a, note=False)  # a rotation by an older build: no note
    assert lan.key_update_message(a.state, b.device_id, 1) is None
    assert kinds(b.sync_with(a)) == ["epoch-behind"]
    assert kinds(a.sync_with(b)) == ["peer-epoch-behind"]
    assert b.state.epoch == 1


def test_a_note_of_another_key_or_epoch_gives_no_handover(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    _rotate(a)
    st = a.state
    assert lan.key_update_message(st, b.device_id, 1)["note"] == _b64(st.rotation_note)
    for note in (rn.make_note(GroupKey(st.group_id, st.epoch, os.urandom(32)), (), st.identity()),
                 rn.make_note(GroupKey(st.group_id, st.epoch - 1, st.key), (), st.identity())):
        assert lan.key_update_message(dataclasses.replace(st, rotation_note=note), b.device_id, 1) is None


def test_no_key_update_to_a_peer_the_note_names(devs):
    """Attack: the rotation removed B (a lost device), B is still a paired Wi-Fi peer of A."""
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    _rotate(a, removed=[b.device_id])
    assert lan.key_update_message(a.state, b.device_id, 1) is None
    assert kinds(b.sync_with(a)) == ["epoch-behind"]
    assert kinds(a.sync_with(b)) == ["peer-epoch-behind"]
    assert b.state.epoch == 1


def test_the_receiver_checks_the_note(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    peer = _peer_record(a, b)
    gid = a.state.group_id
    key = os.urandom(32)
    me, other = a.state.identity(), pairing.DeviceIdentity.generate()
    for message in (
        _key_update(a, epoch=2, key=key, removed=[b.device_id]),  # names the receiver
        _key_update(a, epoch=2, key=key, removed=[a.device_id], signer=other),  # names the sender
        _key_update(a, epoch=2, key=key, note=rn.make_note(GroupKey(gid, 2, os.urandom(32)), (), me)),  # another key
        _key_update(a, epoch=2, key=key, note=rn.make_note(GroupKey(gid, 3, key), (), me)),  # another epoch
        _key_update(a, epoch=2, key=key, note=b"{}"),  # not a note
    ):
        assert _serve(b, peer, message) == {"type": "error", "reason": "peer-epoch-behind"}
        assert b.state.epoch == 1 and b.state.rotation_note is None
    bare = json.loads(_key_update(a, epoch=2, key=key))
    for bad in (None, "", "not base64!", 5):
        assert _serve(b, peer, lan.encode_message({**bare, "note": bad})) == {"type": "error",
                                                                              "reason": "bad-message"}
    del bare["note"]
    assert _serve(b, peer, lan.encode_message(bare)) == {"type": "error", "reason": "bad-message"}
    note = rn.make_note(GroupKey(gid, 2, key), [pairing.DeviceIdentity.generate().device_id], me)
    assert _serve(b, peer, _key_update(a, epoch=2, key=key, note=note)) == {"type": "key-ok", "epoch": 2}
    assert (b.state.epoch, b.state.key, b.state.rotation_note) == (2, key, note)


def test_the_note_is_stored_and_handed_on(devs):
    a, b, c = _synced_trio(devs)
    _rotate(a)
    assert kinds(b.sync_with(a)) == []
    assert (b.state.epoch, b.state.rotation_note, b.state.note_bound) == (2, a.state.rotation_note, True)
    assert kinds(c.sync_with(b)) == []  # B hands the key on, with A's note
    assert (c.state.epoch, c.state.key, c.state.rotation_note) == (2, a.state.key, a.state.rotation_note)
    assert c.state.note_bound  # A, its signer, is a trusted Wi-Fi peer of C


def test_a_note_signed_by_a_removed_device_takes_the_key_but_has_no_authority(devs):
    """Round 5 (R4-I1, V2): C removed B (plain); A hands on a key change whose note B signed. C
    takes the key (as before: the handover is the accepted Wi-Fi race), but the note refuses and voids
    nothing on C: C's later records still count."""
    a, b, c = _synced_trio(devs)
    save_sync_state(c.session, rr.apply_records(c.state, [_record(c, b.device_id)], self_id=c.device_id)[0])
    _rotate(a, signer=b.state.identity())
    assert kinds(c.sync_with(a)) == []
    assert c.state.epoch == 2 and c.state.rotation_note == a.state.rotation_note and not c.state.note_bound


# --- R6: features and records before the view -----------------------------------------------------------


def test_records_reach_a_device_on_another_key_and_the_mismatch_is_reported(devs):
    """Attack: B holds another key of the same epoch; the view fails, the records still go through."""
    a, b, c = _synced_trio(devs)
    save_sync_state(b.session, dataclasses.replace(b.state, key=os.urandom(32)))
    lan.drop_lan_peers(a.session, a.lease, [c.device_id], install_id=a.install, now=NOW)
    report = b.sync_with(a)
    assert [(i.kind, i.detail) for i in report.issues] == [("key-mismatch", a.device_id)]
    assert c.device_id in rr.removed_device_ids(b.state)
    assert [(i.kind, i.detail) for i in a.responder.last_report.issues] == [("key-mismatch", b.device_id)]
    assert kinds(a.sync_with(b)) == ["key-mismatch"]
    assert kinds(b.responder.last_report) == ["key-mismatch"]


def test_an_older_peer_on_another_key_gets_todays_bad_view(devs, monkeypatch):
    a, b = _group_ab(devs)
    monkeypatch.setattr(lan_sync_serve, "FEATURES", ("collections",))  # both sides talk like an older build
    assert kinds(b.sync_with(a)) == []
    assert a.device_id not in b.state.rekey_peers and b.device_id not in a.state.rekey_peers
    save_sync_state(b.session, dataclasses.replace(b.state, key=os.urandom(32)))
    rec = _Recorder(a)
    assert kinds(b.sync_with(a)) == ["peer-refused"]
    assert "removals" not in rec.types
    assert kinds(a.responder.last_report) == ["bad-peer-data"]


def test_password_change_right_after_an_upgrade_reaches_the_qr_phone(devs):
    for initiator_ahead in (False, True):
        a, b = _group_ab(devs) if not initiator_ahead else _second_pair(devs)
        assert kinds(b.sync_with(a)) == []
        # As after an update from a build without removal v2: neither lists the other in rekey_peers yet.
        for dev in (a, b):
            save_sync_state(dev.session, dataclasses.replace(dev.state, rekey_peers=()))
        lan_sync_removal._asked.clear()  # a new run of the app
        _rotate(a)  # a sync password change before any exchange since the update
        _web(a, "after-rotation")
        assert kinds(a.sync_with(b) if initiator_ahead else b.sync_with(a)) == []
        assert (b.state.epoch, b.state.key) == (a.state.epoch, a.state.key)
        assert kinds(b.sync_with(a)) == []
        assert "after-rotation" in b.labels()


def test_features_go_first_and_once(devs):
    a, b = _group_ab(devs)
    rec = _Recorder(a)
    assert kinds(b.sync_with(a)) == []
    assert rec.types[:3] == ["features", "removals", "view"]
    rec.types.clear()
    assert kinds(b.sync_with(a)) == []
    assert rec.types[:2] == ["removals", "view"] and "features" not in rec.types


def test_a_busy_peer_ends_the_run_quietly_on_the_first_request(devs, monkeypatch):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    monkeypatch.setattr(lan.EXCHANGES, "serve", lambda own, peer: False)
    rec = _Recorder(a)
    report = b.sync_with(a)
    assert kinds(report) == [] and not report.wrote
    assert rec.types == ["removals"]


# --- reports of the merge over Wi-Fi --------------------------------------------------------------------


def test_a_refused_record_naming_this_device_is_reported(devs):
    a, b, c = _synced_trio(devs)
    lan.drop_lan_peers(a.session, a.lease, [c.device_id], install_id=a.install, now=NOW)
    assert kinds(b.sync_with(a)) == []
    assert c.device_id in rr.removed_device_ids(b.state)
    retaliation = _record(c, b.device_id)  # C, removed, removes B
    payload = lan.encode_message({"type": "removals", "records": [_b64(retaliation)]})
    reply, report = lan._serve(b.session, b.lease, _peer_record(a, b), payload, install_id=b.install, now=NOW,
                               inbox=lan.LanInbox())
    assert reply["type"] == "removals"
    assert [(i.kind, i.detail) for i in report.issues] == [("removal-refused", c.device_id)]
    assert b.device_id not in rr.removed_device_ids(b.state)


def test_a_held_note_refuses_the_lost_devices_records_over_wifi(devs):
    """Re-review round 3: A's lost rotation listed C; C's record removing A (a mirror of A's) is refused on A."""
    a, b, c = _synced_trio(devs)
    _rotate(a, removed=[c.device_id], note_bound=True)  # A's own rotation: the note came with the key
    save_sync_state(a.session, dataclasses.replace(a.state, removals=(_b64(_record(a, c.device_id)),)))
    retaliation = _record(c, a.device_id)
    payload = lan.encode_message({"type": "removals", "records": [_b64(retaliation)]})
    reply, report = lan._serve(a.session, a.lease, _peer_record(b, a), payload, install_id=a.install, now=NOW,
                               inbox=lan.LanInbox())
    assert reply["type"] == "removals"
    assert [(i.kind, i.detail) for i in report.issues] == [("removal-refused", c.device_id)]
    assert rr.removed_device_ids(a.state) == {c.device_id}


def test_a_bound_note_loses_its_authority_over_wifi_and_that_is_saved(devs):
    """Re-review R5-M1: B holds a bound note signed by C that lists dev-x; A's record removing C arrives over
    Wi-Fi: B accepts it, the binding is gone for good (saved, reported once)."""
    a, b, c = _synced_trio(devs)
    _rotate(b, removed=["dev-x"], signer=c.state.identity(), note_bound=True)
    assert rr.bound_note(b.state) is not None

    def send(*records: bytes):
        payload = lan.encode_message({"type": "removals", "records": [_b64(r) for r in records]})
        return lan._serve(b.session, b.lease, _peer_record(a, b), payload, install_id=b.install, now=NOW,
                          inbox=lan.LanInbox())[1]

    report = send(_record(a, c.device_id))
    assert ("removal-note-dropped", c.device_id) in [(i.kind, i.detail) for i in report.issues]
    assert c.device_id in rr.removed_device_ids(b.state) and not b.state.note_bound
    assert b.state.rotation_note is not None  # still gates the handover
    report = send(_record(a, c.device_id), _record(a, "dev-y"))
    assert "dev-y" in rr.removed_device_ids(b.state) and report is None  # reported once


# --- drop_lan_peers --------------------------------------------------------------------------------------


def test_drop_lan_peers_over_quota_fails_before_any_write(devs):
    a, b = _group_ab(devs)
    st = a.state
    filler = [rr.make_record(st.identity().signing_key, kind="drop", group_id=st.group_id,
                             device_id=pairing.DeviceIdentity.generate().device_id, epoch=st.epoch,
                             signer=st.device_id, now=NOW) for _ in range(rr.MAX_PER_SIGNER)]
    full, _new = rr.apply_records(st, filler, self_id=a.device_id)
    save_sync_state(a.session, full)
    before = a.state
    with pytest.raises(lan.LanSyncError) as exc:
        lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport)
    assert exc.value.reason == "removal-records-full"
    assert a.state == before and b.device_id not in a.transport.state.revoked_devices


def test_drop_lan_peers_key_known_sets_lan_removed_with_the_record(devs):
    a, b = _group_ab(devs)
    report = lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport,
                                key_known=True)
    st = a.state
    assert report.wrote and st.lan_removed and b.device_id in rr.removed_device_ids(st)
    assert lan.peer_entry(st, b.device_id)["revoked"] is True
    a2, b2 = _second_pair(devs)
    lan.drop_lan_peers(a2.session, a2.lease, [b2.device_id], install_id=a2.install)
    assert not a2.state.lan_removed
