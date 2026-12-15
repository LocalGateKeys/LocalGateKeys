"""Device names over Wi-Fi sync: the ``name`` message (``docs/formats/LAN_SYNC_V3.md`` section 5).

A device paired before names were exchanged (or renamed since) gets the current name on the next sync;
a name claimed for another device id is ignored; a peer of an older build answers ``bad-message`` and the
sync is unchanged.
"""
from __future__ import annotations

import dataclasses
import json

import pytest
import test_sync_lan as lan_tests
from test_sync_lan import _group_ab, _peer_record, _serve, devs, kinds  # noqa: F401 (fixture)

from localvault.sync import lan_sync as lan
from localvault.sync.lan_sync import load_sync_state, save_sync_state


def _name_of(dev, peer_id):
    return lan.peer_entry(dev.state, peer_id).get("name")


def _forget_names(dev):
    """What a pairing made by a build before this one stored: no name for the peer."""
    st = dev.state
    peers = tuple({k: v for k, v in e.items() if k != "name"} for e in st.lan_peers)
    save_sync_state(dev.session, dataclasses.replace(st, lan_peers=peers))


def _sync(a, b, own_name):
    return lan.sync_with(a.transport, b.device_id, a.session, a.lease, install_id=a.install, now=lan_tests.NOW,
                         own_name=own_name)


def test_old_pairing_without_names_gets_both_names_on_the_first_sync(devs):
    a, b = _group_ab(devs)
    _forget_names(a)
    _forget_names(b)
    a.responder.own_name = "Office PC"
    assert _name_of(b, a.device_id) is None
    assert kinds(_sync(b, a, "Kitchen PC")) == []
    assert _name_of(b, a.device_id) == "Office PC"
    assert _name_of(a, b.device_id) == "Kitchen PC"


def test_a_renamed_device_name_arrives(devs):
    a, b = _group_ab(devs)
    a.responder.own_name = "Office PC"
    assert kinds(_sync(b, a, "Kitchen PC")) == []
    a.responder.own_name = "Study PC"
    assert kinds(_sync(b, a, "Garden PC")) == []
    assert _name_of(b, a.device_id) == "Study PC" and _name_of(a, b.device_id) == "Garden PC"


def test_a_name_claimed_for_another_device_id_is_ignored(devs):
    a, b = _group_ab(devs)
    before = _name_of(a, b.device_id)
    peer = _peer_record(b, a)  # B is the authenticated peer, claiming A's id
    reply = _serve(a, peer, lan.encode_message({"type": "name", "device_id": a.device_id, "name": "Forged"}))
    assert reply["type"] == "name" and reply["device_id"] == a.device_id
    assert _name_of(a, b.device_id) == before
    assert all(e.get("name") != "Forged" for e in a.state.lan_peers)


def test_a_reply_naming_another_device_is_ignored(monkeypatch):
    stored = []
    monkeypatch.setattr(lan, "set_peer_name", lambda *a: stored.append(a))
    lan._exchange_names(lambda m, retry=True: {"type": "name", "device_id": "other", "name": "X"},
                        object(), object(), "me", "peer", "Mine")
    assert stored == []


def test_bad_names_are_bad_messages():
    for name in ("", "x" * 65, "a\nb", "a\x7fb", 5):
        raw = json.dumps({"type": "name", "device_id": "d", "name": name}).encode()
        try:
            lan.parse_message(raw)
        except lan.LanSyncError as exc:
            assert exc.reason == "bad-message"
        else:
            raise AssertionError(name)
    with pytest.raises(lan.LanSyncError) as exc:
        lan.parse_message(b'{"type":"name","name":"x"}')
    assert exc.value.reason == "bad-message"


class _OldResponder:
    """A responder of an older build: it does not know ``name`` and answers bad-message."""

    def __init__(self, dev) -> None:
        self.inner, self.types = dev.responder, []
        dev.transport.set_peer_request_handler(self)

    def __call__(self, peer, request: bytes) -> bytes:
        msg = json.loads(request)
        self.types.append(msg.get("type"))
        if msg.get("type") == "name":
            return lan.encode_message({"type": "error", "reason": "bad-message"})
        return self.inner(peer, request)


def test_sync_with_an_older_build_is_unchanged(devs):
    a, b = _group_ab(devs)
    _forget_names(b)
    old = _OldResponder(a)
    lan_tests._web(a, "shared")
    assert kinds(_sync(b, a, "Kitchen PC")) == []
    assert "name" in old.types and "shared" in b.labels()
    assert _name_of(b, a.device_id) is None


def test_an_older_initiator_never_sends_a_name_and_syncs_as_before(devs, monkeypatch):
    a, b = _group_ab(devs)
    _forget_names(a)
    monkeypatch.setattr(lan, "_exchange_names", lambda *args, **kw: None)  # what an older build does
    assert kinds(_sync(b, a, "Kitchen PC")) == []
    assert _name_of(a, b.device_id) is None
    assert load_sync_state(b.session) is not None


def test_shared_vectors_message_verdicts():
    from pathlib import Path
    doc = json.loads((Path(__file__).parent / "vectors" / "sync" / "lan" / "v3" / "names.json").read_text())
    for case in doc["messages"]:
        try:
            lan.parse_message(case["text"].encode())
            got = "ok"
        except lan.LanSyncError as exc:
            got = exc.reason
        assert got == case["verdict"], case["case"]


def test_the_desktop_sends_the_computer_name(monkeypatch):
    from localvault.sync import pairing

    monkeypatch.setenv("COMPUTERNAME", "OFFICE-PC")
    assert pairing.computer_device_name() == "OFFICE-PC"
    monkeypatch.setenv("COMPUTERNAME", "A\x01B" + "x" * 80)
    name = pairing.computer_device_name()
    assert name.startswith("ABx") and len(name.encode()) == 64
    monkeypatch.setenv("COMPUTERNAME", "\x01\x02")
    monkeypatch.setattr("platform.node", lambda: "")
    assert pairing.computer_device_name() == "Windows PC"
    monkeypatch.delenv("COMPUTERNAME")
    monkeypatch.setattr("platform.node", lambda: "studio.local")
    assert pairing.computer_device_name() == "studio"
