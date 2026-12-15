"""Removal v2 over Wi-Fi (``docs/formats/LAN_SYNC_V3.md`` section 7): the ``removals`` exchange, the key
handover (``key-update`` / ``key-ok``) and ``drop_lan_peers``.

Loopback devices of the LAN test harness (``test_sync_lan``).  A Wi-Fi-only key change is simulated by
moving a device's stored state to the next epoch with a new key; a keyring group uses real key files
(cheap KDF).
"""
from __future__ import annotations

import base64
import dataclasses
import json
import os

import pytest
import test_sync_lan as lan_tests
from test_sync_lan import (  # noqa: F401 (fixture)
    _group_ab,
    _pair,
    _peer_record,
    _serve,
    _web,
    devs,
    kinds,
)

from localvault.sync import keyring as kr
from localvault.sync import lan_sync as lan
from localvault.sync import pairing
from localvault.sync import removal_records as rr
from localvault.sync import rotation_note as rn
from localvault.sync.group import GroupKey
from localvault.sync.vault_bridge import epoch_reset_fields, load_sync_state, save_sync_state
from localvault.updates import canonical_json

NOW = lan_tests.NOW


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _rotate(dev, *, by: int = 1, note: bool = True, removed=(), signer=None, **changes) -> None:
    """A key change on *dev* alone (what a rotation elsewhere looks like to its Wi-Fi peers), holding the
    rotation note of the new epoch (naming *removed*, signed by *signer*, default *dev*) unless *note* is
    False (an older build's rotation)."""
    st = dev.state
    key = os.urandom(32)
    held = (rn.make_note(GroupKey(st.group_id, st.epoch + by, key), removed, signer or st.identity())
            if note else None)
    save_sync_state(dev.session, dataclasses.replace(st, epoch=st.epoch + by, key=key, rotation_note=held,
                                                     **epoch_reset_fields(st), **changes))


def _link(x, y, via) -> None:
    """Pin *y* in *x*'s Wi-Fi peers with the record *via* holds for it (as if *y* had paired with *x*)."""
    rec = via.transport.state.trusted_peers[y.device_id]
    save_sync_state(x.session, lan._with_peer(x.state, lan.peer_to_entry(rec, endpoint=y.endpoint)))
    x.relisten()


def _second_pair(devs):
    """Another group, A2 and B2 (the fixture names each vault)."""
    a2, b2 = devs("a2", group=True), devs("b2")
    _pair(a2, b2)
    return a2, b2


def _trio(devs):
    a, b = _group_ab(devs)
    c = devs("c")
    _pair(a, c)
    _link(b, c, a)
    _link(c, b, a)
    return a, b, c


def _record(signer, device_id: str, *, kind: str = "drop") -> bytes:
    st = signer.state
    return rr.make_record(st.identity().signing_key, kind=kind, group_id=st.group_id, device_id=device_id,
                          epoch=st.epoch, signer=st.device_id, now=NOW)


def _key_update(sender, *, epoch=None, key=None, keyring=None, records=(), note=None, removed=(),
                signer=None) -> bytes:
    """A ``key-update`` from *sender*; *note* defaults to a valid rotation note for *epoch* and *key*
    naming *removed*, signed by *signer* (default the sender)."""
    st = sender.state
    epoch = st.epoch if epoch is None else epoch
    key = st.key if key is None else key
    if note is None:
        note = rn.make_note(GroupKey(st.group_id, epoch, key), removed, signer or st.identity())
    return lan.encode_message({"type": "key-update", "group_id": st.group_id, "epoch": epoch,
                               "key": _b64(key), "keyring": keyring,
                               "records": [_b64(r) for r in records], "note": _b64(note)})


class _Recorder:
    """Wraps a listener and records the message types; *old* answers like a build without removal v2."""

    def __init__(self, dev, *, old: bool = False) -> None:
        self.inner, self.old, self.types = dev.responder, old, []
        dev.transport.set_peer_request_handler(self)

    def __call__(self, peer, request: bytes) -> bytes:
        msg = json.loads(request)
        self.types.append(msg.get("type"))
        if self.old and msg.get("type") == "features":
            return lan.encode_message({"type": "features", "features": ["collections"]})
        if self.old and msg.get("type") in ("removals", "key-update", "key-ok"):
            return lan.encode_message({"type": "error", "reason": "bad-message"})
        return self.inner(peer, request)


def test_features_name_removal_v2_and_both_sides_record_it(devs):
    a, b = _group_ab(devs)
    assert "removal-v2" in lan.FEATURES and rr.FEATURE in lan.FEATURES
    assert kinds(b.sync_with(a)) == []
    assert a.device_id in b.state.rekey_peers and b.device_id in a.state.rekey_peers


def test_removals_exchanged_and_peer_revoked_everywhere(devs):
    a, b, c = _trio(devs)
    for x, y in ((b, a), (c, a), (b, c)):
        assert kinds(x.sync_with(y)) == []
    report = lan.drop_lan_peers(a.session, a.lease, [c.device_id], install_id=a.install, transport=a.transport)
    assert report.issues == ()
    assert c.device_id in rr.removed_device_ids(a.state) and not a.state.lan_removed
    assert kinds(b.sync_with(a)) == []  # B learns the record from A (removals exchange)
    assert c.device_id in rr.removed_device_ids(b.state)
    assert lan.peer_entry(b.state, c.device_id)["revoked"] is True
    assert c.device_id not in b.state.rekey_peers and not b.state.lan_removed
    assert kinds(b.sync_with(c)) == ["peer-revoked"]
    # A plain removal: B still opens C's sessions, only to hand over the records (C learns of its removal).
    assert c.device_id not in b.transport.state.revoked_devices
    _web(c, "from-removed")
    assert kinds(c.sync_with(b)) == ["removed-by-device"]
    assert "from-removed" not in b.labels()


def test_a_responder_learns_records_from_the_initiator(devs):
    a, b, c = _trio(devs)
    for x, y in ((b, a), (c, a), (b, c)):
        assert kinds(x.sync_with(y)) == []
    lan.drop_lan_peers(a.session, a.lease, [c.device_id], install_id=a.install)
    assert kinds(a.sync_with(b)) == []
    assert c.device_id in rr.removed_device_ids(b.state)
    assert lan.peer_entry(b.state, c.device_id)["revoked"] is True


def test_a_record_naming_this_device_stops_wifi_sync_both_ways(devs):
    a, b, c = _trio(devs)
    for x, y in ((b, a), (c, a), (b, c)):
        assert kinds(x.sync_with(y)) == []
    # A record of A (whom C trusts) naming C reaches C, here relayed by B in a removals exchange.
    reply = _serve(c, _peer_record(b, c), lan.encode_message({"type": "removals",
                                                               "records": [_b64(_record(a, c.device_id))]}))
    assert reply == {"type": "error", "reason": "revoked"}
    assert c.device_id in rr.removed_device_ids(c.state)
    assert all(p.get("revoked") is not True for p in c.state.lan_peers)  # nothing about C's peers changes
    assert kinds(c.sync_with(a)) == ["removed-by-device"]
    assert kinds(c.sync_with(b)) == ["removed-by-device"]
    assert "peer-refused" in kinds(b.sync_with(c))
    assert kinds(c.responder.last_report) == ["removed-by-device"]
    assert load_sync_state(c.session) is not None  # never erased


def test_qr_phone_follows_rotation_responder_ahead(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    _rotate(a)
    _web(a, "after-rotation")
    assert kinds(b.sync_with(a)) == []  # A answers B's old-epoch view with key-update
    assert (b.state.epoch, b.state.key) == (a.state.epoch, a.state.key) == (2, a.state.key)
    assert not b.state.lan_removed
    assert kinds(b.sync_with(a)) == []
    assert "after-rotation" in b.labels()


def test_qr_phone_follows_rotation_initiator_ahead(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    _rotate(a)
    _web(a, "after-rotation")
    rec = _Recorder(b)
    assert kinds(a.sync_with(b)) == []  # B answers peer-epoch-behind; A hands over the key
    assert rec.types[:3] == ["removals", "view", "key-update"]  # records before the view (R6)
    assert (b.state.epoch, b.state.key) == (a.state.epoch, a.state.key)
    assert kinds(b.responder.last_report) == []
    assert kinds(a.sync_with(b)) == []
    assert "after-rotation" in b.labels()


def test_key_update_only_for_one_epoch_behind(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    _rotate(a, by=2)
    assert kinds(b.sync_with(a)) == ["epoch-behind"]
    assert kinds(a.sync_with(b)) == ["peer-epoch-behind"]
    assert b.state.epoch == 1
    # The receiver refuses a key two epochs ahead (or the same epoch) whoever sends it.
    for epoch in (3, 1):
        reply = _serve(b, _peer_record(a, b), _key_update(a, epoch=epoch))
        assert reply == {"type": "error", "reason": "peer-epoch-behind"}
    assert b.state.epoch == 1


def test_key_update_refused_from_peer_named_in_record(devs):
    a, b, c = _trio(devs)
    for x, y in ((b, a), (c, a), (b, c)):
        assert kinds(x.sync_with(y)) == []
    # C sends a next key with a record (signed by A, trusted by B) that names C: the record is kept, the key not.
    named = _record(a, c.device_id)
    reply = _serve(b, _peer_record(c, b), _key_update(c, epoch=2, key=os.urandom(32), records=[named]))
    assert reply["type"] == "error"
    assert b.state.epoch == 1 and c.device_id in rr.removed_device_ids(b.state)
    # A record naming the sender refuses the key even when it is not one B accepts (unknown signer).
    a2, b2 = _second_pair(devs)
    stranger = pairing.DeviceIdentity.generate()
    forged = rr.make_record(stranger.signing_key, kind="lost", group_id=b2.state.group_id, device_id=a2.device_id,
                            epoch=2, signer=stranger.device_id, now=NOW)
    reply = _serve(b2, _peer_record(a2, b2), _key_update(a2, epoch=2, key=os.urandom(32), records=[forged]))
    assert reply == {"type": "error", "reason": "peer-epoch-behind"}
    assert b2.state.epoch == 1 and b2.state.removals == ()


def test_key_update_refused_from_revoked_peer(devs):
    a, b = _group_ab(devs)
    lan.remove_lan_peer(b.session, b.lease, a.device_id, install_id=b.install)
    reply = _serve(b, _peer_record(a, b), _key_update(a, epoch=2, key=os.urandom(32)))
    assert reply == {"type": "error", "reason": "revoked"}
    assert b.state.epoch == 1


@pytest.fixture
def cheap_kdf(monkeypatch):
    monkeypatch.setattr(kr, "_PRODUCTION_KDF", lan_tests.CHEAP)


def _keyring_group(devs):
    """A and B in a keyring group (both members, both holding the epoch-1 key file) that pair over Wi-Fi."""
    a, b = _group_ab(devs)
    st = a.state
    gk = GroupKey(st.group_id, st.epoch, st.key)
    ring = kr.create_for_existing_group(gk, lan_tests.PW, st.identity(), "A")
    ring, _ = kr.join_with_password(ring, lan_tests.PW, b.state.identity(), "B")
    raw = canonical_json(ring)
    for dev in (a, b):
        save_sync_state(dev.session, dataclasses.replace(dev.state, keyring=raw, members_epoch=1,
                                                         members=tuple(sorted((a.device_id, b.device_id)))))
    assert kinds(b.sync_with(a)) == []
    new_ring, new_gk = kr.rotate(ring, gk, st.identity(), lan_tests.PW2)
    return a, b, new_ring, new_gk


def test_key_update_with_keyring_accepted_when_it_chains(devs, cheap_kdf):
    a, b, new_ring, new_gk = _keyring_group(devs)
    save_sync_state(a.session, dataclasses.replace(a.state, epoch=2, key=new_gk.key, keyring=canonical_json(new_ring),
                                                   members_epoch=2,
                                                   rotation_note=rn.make_note(new_gk, (), a.state.identity()),
                                                   **epoch_reset_fields(a.state)))
    assert kinds(b.sync_with(a)) == []
    st = b.state
    assert (st.epoch, st.key, st.keyring, st.members_epoch) == (2, new_gk.key, canonical_json(new_ring), 2)
    assert kinds(b.sync_with(a)) == []


@pytest.mark.parametrize("signed_by_k", [False, True])
def test_key_update_with_a_note_voids_the_lost_devices_record(devs, cheap_kdf, signed_by_k):
    """Re-review round 3: B accepted the lost L's record removing K; A's lost rotation (its note lists L, its
    key file keeps K) reaches B over Wi-Fi: K is a member again on B, L is out.  Round 5: a note signed by
    K, which is removed on B, has no authority there: the key is taken, nothing is voided."""
    a, b = _group_ab(devs)
    st = a.state
    gk = GroupKey(st.group_id, st.epoch, st.key)
    lost, kept = pairing.DeviceIdentity.generate(), pairing.DeviceIdentity.generate()
    ring = kr.create_for_existing_group(gk, lan_tests.PW, st.identity(), "A")
    for identity, name in ((b.state.identity(), "B"), (kept, "K"), (lost, "L")):
        ring, _ = kr.join_with_password(ring, lan_tests.PW, identity, name)
    raw = canonical_json(ring)
    everyone = tuple(sorted((a.device_id, b.device_id, kept.device_id, lost.device_id)))
    for dev in (a, b):
        save_sync_state(dev.session, dataclasses.replace(dev.state, keyring=raw, members_epoch=1, members=everyone))
    assert kinds(b.sync_with(a)) == []
    retaliation = rr.make_record(lost.signing_key, kind="drop", group_id=st.group_id, device_id=kept.device_id,
                                 epoch=1, signer=lost.device_id, now=NOW)
    # accepted earlier (L was a trusted member then)
    save_sync_state(b.session, dataclasses.replace(b.state, removals=(_b64(retaliation),),
                                                   members=tuple(m for m in everyone if m != kept.device_id)))
    assert rr.removed_device_ids(b.state) == {kept.device_id}
    new_ring, new_gk = kr.rotate(ring, gk, st.identity(), lan_tests.PW2, remove=[lost.device_id])
    own = _record(a, lost.device_id)
    save_sync_state(a.session, dataclasses.replace(a.state, epoch=2, key=new_gk.key, keyring=canonical_json(new_ring),
                                                   members_epoch=2, removals=(_b64(own),),
                                                   rotation_note=rn.make_note(
                                                       new_gk, [lost.device_id], kept if signed_by_k else st.identity()),
                                                   **epoch_reset_fields(a.state)))
    if signed_by_k:
        assert kinds(b.sync_with(a)) == []
        assert b.state.epoch == 2 and not b.state.note_bound
        assert rr.removed_device_ids(b.state) == {kept.device_id, lost.device_id}
        return
    assert kinds(b.sync_with(a)) == ["removal-voided"]
    assert b.state.epoch == 2 and rr.removed_device_ids(b.state) == {lost.device_id} and b.state.note_bound
    assert kept.device_id in b.state.members and lost.device_id not in b.state.members


def test_key_update_refused_keyring_mismatch(devs, cheap_kdf):
    a, b, new_ring, new_gk = _keyring_group(devs)
    peer = _peer_record(a, b)
    ring_b64 = _b64(canonical_json(new_ring))
    for message in (
        _key_update(a, epoch=2, key=new_gk.key, keyring=None),  # B holds a key file: one is required
        _key_update(a, epoch=2, key=os.urandom(32), keyring=ring_b64),  # the key is not the key file's
        _key_update(a, epoch=2, key=new_gk.key, keyring=_b64(b"not a key file")),
        _key_update(a, epoch=2, key=new_gk.key, keyring=_b64(b.state.keyring)),  # the epoch-1 key file
    ):
        assert _serve(b, peer, message) == {"type": "error", "reason": "peer-epoch-behind"}
        assert b.state.epoch == 1
    assert _serve(b, peer, _key_update(a, epoch=2, key=new_gk.key, keyring=ring_b64)) == {"type": "key-ok",
                                                                                         "epoch": 2}
    assert b.state.epoch == 2


def test_old_peer_without_feature_gets_todays_behaviour(devs):
    a, b = _group_ab(devs)
    old = _Recorder(a, old=True)
    assert kinds(b.sync_with(a)) == []
    assert kinds(b.sync_with(a)) == []
    assert a.device_id not in b.state.rekey_peers
    _rotate(b)
    assert kinds(b.sync_with(a)) == ["peer-epoch-behind"]  # B is ahead: no key-update to an older build
    assert kinds(b.sync_with(a)) == ["peer-epoch-behind"]
    assert not {"removals", "key-update", "key-ok"} & set(old.types)
    assert old.types.count("features") == 1  # asked once, not on every exchange


def test_old_initiator_gets_epoch_behind(devs, monkeypatch):
    a, b = _group_ab(devs)
    from localvault.sync import lan_sync_serve
    with monkeypatch.context() as mp:
        mp.setattr(lan_sync_serve, "FEATURES", ("collections",))  # both sides talk like an older build
        assert kinds(b.sync_with(a)) == []
    assert b.device_id not in a.state.rekey_peers
    _rotate(a)
    assert kinds(b.sync_with(a)) == ["epoch-behind"]
    assert kinds(a.responder.last_report) == ["peer-epoch-behind"]
    assert b.state.epoch == 1


def test_plain_wifi_remove_sets_no_lan_removed(devs):
    a, b = _group_ab(devs)
    assert lan.remove_lan_peer(a.session, a.lease, b.device_id, install_id=a.install, key_known=False)
    assert lan.peer_entry(a.state, b.device_id)["revoked"] is True and not a.state.lan_removed
    a2, b2 = _second_pair(devs)
    assert lan.remove_lan_peer(a2.session, a2.lease, b2.device_id, install_id=a2.install)
    assert a2.state.lan_removed  # today's default


def test_drop_lan_peers_wifi_only_group_writes_record(devs):
    a, b, c = _trio(devs)
    report = lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport,
                                now=NOW)
    assert report.issues == () and report.wrote
    st = a.state
    (only,) = [rr.parse_record(base64.b64decode(r)) for r in st.removals]
    assert (only.kind, only.device_id, only.signer, only.epoch, only.issued_at) == (
        "drop", b.device_id, a.device_id, st.epoch, NOW)
    assert lan.peer_entry(st, b.device_id)["revoked"] is True and not st.lan_removed
    assert b.device_id not in a.transport.state.revoked_devices  # it may still fetch the records
    # Again, or with another device: the first record per device stays.
    lan.drop_lan_peers(a.session, a.lease, [b.device_id, c.device_id], install_id=a.install, now=NOW + 5)
    recs = [rr.parse_record(base64.b64decode(r)) for r in a.state.removals]
    assert [(r.device_id, r.issued_at) for r in recs] == [(b.device_id, NOW), (c.device_id, NOW + 5)]
    with pytest.raises(lan.LanSyncError) as exc:
        lan.drop_lan_peers(a.session, a.lease, [a.device_id], install_id=a.install)
    assert exc.value.reason == "cannot-remove-self"
    with pytest.raises(lan.LanSyncError) as exc:
        lan.drop_lan_peers(a.session, a.lease, ["not-a-peer"], install_id=a.install)
    assert exc.value.reason == "not-member"


def test_no_key_update_to_a_removed_peer(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install)
    _rotate(a)
    st = a.state
    assert lan.key_update_message(st, b.device_id, 1) is None
    unrevoked = tuple({**p, "revoked": False} if p["device_id"] == b.device_id else p for p in st.lan_peers)
    with_record = dataclasses.replace(st, lan_peers=unrevoked, rekey_peers=(b.device_id,))
    assert lan.key_update_message(with_record, b.device_id, 1) is None  # the record alone refuses it
    revoked = dataclasses.replace(st, removals=(), rekey_peers=(b.device_id,))
    assert lan.key_update_message(revoked, b.device_id, 1) is None  # the revoked entry alone refuses it
    ok = dataclasses.replace(with_record, removals=())
    assert lan.key_update_message(ok, b.device_id, 1)["epoch"] == 2
    assert lan.key_update_message(ok, b.device_id, 0) is None and lan.key_update_message(ok, b.device_id, None) is None


def test_enrollment_refuses_id_with_record(devs, monkeypatch):
    a = devs("a", group=True)
    kept = pairing.DeviceIdentity.generate()
    rec = _record(a, kept.device_id)
    state, new = rr.apply_records(a.state, [rec], self_id=a.device_id)
    assert new and kept.device_id not in {p["device_id"] for p in state.lan_peers}
    save_sync_state(a.session, state)
    c = devs("c")
    monkeypatch.setattr(pairing.DeviceIdentity, "generate", staticmethod(lambda: kept))
    with pytest.raises(lan.LanSyncError) as exc:
        _pair(a, c)
    assert exc.value.reason == "refused"
    assert load_sync_state(c.session) is None


def test_licence_only_pc_answers_the_new_messages_bad_message(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    peer = _peer_record(b, a)
    _rotate(b)
    for payload in (lan.encode_message({"type": "removals", "records": []}),
                    _key_update(b, epoch=2, key=os.urandom(32))):
        reply, _report = lan._serve(a.session, a.lease, peer, payload, install_id=a.install, now=NOW,
                                    inbox=lan.LanInbox(), licence_only=True)
        assert reply == {"type": "error", "reason": "bad-message"}
    assert a.state.epoch == 1


def test_initiator_ahead_handover_with_a_multi_chunk_view(devs, monkeypatch):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    entries = tuple({k: v for k, v in p.items() if k != "seen_epoch"} for p in a.state.lan_peers)
    save_sync_state(a.session, dataclasses.replace(a.state, lan_peers=entries))  # A noted B only as responder
    for i in range(4):
        _web(a, f"item{i}")
    monkeypatch.setattr(lan, "CHUNK_BYTES", 256)  # A's view now takes several chunks: the first reply is an ack
    rec = _Recorder(b)
    assert kinds(a.sync_with(b)) == []
    assert rec.types.count("view") > 1
    assert lan.peer_entry(a.state, b.device_id)["seen_epoch"] == 1  # from B's view, after the chunk loop
    _rotate(a)
    assert kinds(a.sync_with(b)) == []  # B answers the first chunk with peer-epoch-behind; A hands over the key
    assert (b.state.epoch, b.state.key) == (a.state.epoch, a.state.key)
    assert kinds(a.sync_with(b)) == []


# --- the removed device learns of a plain removal (live check 2026-11-26, F2) ----------------------


def test_a_plainly_removed_peer_learns_its_removal_over_wifi(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []  # features: A is in B's rekey_peers
    lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport)
    # A still opens B's sessions, but only to hand over the records: everything else is refused.
    assert b.device_id not in a.transport.state.revoked_devices
    peer = _peer_record(b, a)
    assert _serve(a, peer, lan_tests._view_msg(b, b.device_id)) == {"type": "error", "reason": "revoked"}
    assert _serve(a, peer, lan.encode_message({"type": "name", "device_id": b.device_id, "name": "x"})) == {
        "type": "error", "reason": "revoked"}
    before = a.state.removals
    answer = _serve(a, peer, lan.encode_message({"type": "removals", "records": [_b64(_record(b, a.device_id))]}))
    assert answer == {"type": "removals", "records": list(before)}
    assert a.state.removals == before and lan.removed_by(a.state) is None  # B's records are not merged
    assert kinds(b.sync_with(a)) == ["removed-by-device"]
    assert lan.removed_by(b.state) == a.device_id
    a.relisten()  # after a restart too
    assert b.device_id not in a.transport.state.revoked_devices
    assert _serve(a, _peer_record(b, a), lan.encode_message({"type": "features", "features": []}))["type"] == "features"


def test_a_lost_device_removed_in_a_wifi_only_group_is_refused_at_the_hello(devs):
    # Security re-review LIVE-M1: without a cloud folder a lost removal writes a ``drop`` record and sets
    # ``lan_removed`` (the device keeps the key).  It is refused like a lost device, not let in to learn of it.
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport,
                       key_known=True)
    assert a.state.lan_removed and not rr.plainly_removed(a.state, b.device_id)
    assert b.device_id in a.transport.state.revoked_devices
    assert "removed-by-device" not in kinds(b.sync_with(a))
    assert lan.removed_by(b.state) is None
    a.relisten()  # after a restart too
    assert b.device_id in a.transport.state.revoked_devices


def test_a_plain_removal_from_an_earlier_key_is_refused_at_the_hello(devs):
    # LIVE-M2: a password change after the plain removal cut the device off; its record predates the key.
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport)
    assert rr.plainly_removed(a.state, b.device_id)
    _rotate(a)
    assert not rr.plainly_removed(a.state, b.device_id)
    a.relisten()
    assert b.device_id in a.transport.state.revoked_devices
    assert "removed-by-device" not in kinds(b.sync_with(a))


def test_replies_to_a_removed_peer_skip_the_reply_linger(devs):
    # LIVE-M3: a removed peer only gets small replies, closed at once, so it cannot hold the inbound slot.
    from localvault.sync.transport_frames import CloseAtOnce

    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    peer = _peer_record(b, a)
    features = lan.encode_message({"type": "features", "features": []})
    assert not isinstance(lan.serve_request(a.session, a.lease, peer, features, install_id=a.install, now=NOW),
                          CloseAtOnce)
    lan.drop_lan_peers(a.session, a.lease, [b.device_id], install_id=a.install, transport=a.transport)
    for payload in (features, lan.encode_message({"type": "removals", "records": []}), lan_tests._view_msg(b, b.device_id)):
        assert isinstance(lan.serve_request(a.session, a.lease, peer, payload, install_id=a.install, now=NOW),
                          CloseAtOnce)


def test_a_lost_device_is_still_refused_at_the_hello(devs):
    a, b = _group_ab(devs)
    assert kinds(b.sync_with(a)) == []
    st = a.state
    lost = _record(a, b.device_id, kind="lost")
    entries = tuple({**p, "revoked": True} if p["device_id"] == b.device_id else p for p in st.lan_peers)
    save_sync_state(a.session, dataclasses.replace(st, lan_peers=entries, removals=(_b64(lost),)))
    a.relisten()
    assert b.device_id in a.transport.state.revoked_devices
    assert "removed-by-device" not in kinds(b.sync_with(a))
    assert lan.removed_by(b.state) is None
