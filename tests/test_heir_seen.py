"""Emergency access: the waiting period counts from the owner's first sight of a request (seen files)."""
from __future__ import annotations

import base64
import importlib.util
import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from localvault import envelope, heir, heir_flow
from localvault import vault as vault_module
from localvault.vault import DEFAULT_KDF, create_vault, unlock_vault

TEST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "correct horse battery staple"
NOW = 1_800_000_000
DAY = 86400
VECTORS = Path(__file__).resolve().parent / "vectors" / "heir"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "lgk-data"))
    monkeypatch.delenv(heir_flow.NOW_ENV, raising=False)
    monkeypatch.setattr(vault_module, "DEFAULT_KDF", {**DEFAULT_KDF, **TEST_KDF})
    vault_module._reset_unlock_throttle_state_for_tests()
    yield
    vault_module._reset_unlock_throttle_state_for_tests()


@pytest.fixture
def shared(tmp_path):
    folder = tmp_path / "shared"
    folder.mkdir()
    return folder


@pytest.fixture
def owner(tmp_path, shared):
    """An owner vault with a 2-of-3, 7-day plan made at ``NOW``."""
    profile = tmp_path / "owner-profile"
    profile.mkdir()
    session = create_vault(profile / "vault.json", MASTER, kdf_overrides=TEST_KDF)
    phrase = session.create_recovery_phrase(MASTER)
    plan, packages = heir.create_plan(session, k=2, n=3, holders=("Anna", "Ben", "Chris"), wait_days=7,
                                      folder=shared, phrase=phrase, reauthenticate=lambda: True, now=NOW)
    return {"session": session, "phrase": phrase, "plan": plan, "packages": packages, "profile": profile}


def _backdated(owner, shared, *, created=NOW):
    """A holder's request whose own time is ``created`` (the requester chooses and signs it)."""
    identity = heir_flow.RequesterIdentity.generate()
    path = heir_flow.request_access(shared, owner["packages"][0], identity, now=created)
    return identity, path, path.name[len("request-"):-len(heir_flow.REQUEST_SUFFIX)]


def _dir(owner, shared):
    return heir_flow.plan_dir(shared, owner["plan"].plan_id)


def _seen_path(owner, shared, request_id):
    return _dir(owner, shared) / f"seen-{request_id}{heir_flow.SEEN_SUFFIX}"


def _status(owner, shared, identity, now):
    return heir_flow.request_status(shared, owner["packages"][:2], identity, now=now)


def _signed_seen(owner, *, key=None, **change):
    payload = {"kind": heir_flow.SEEN_KIND, "plan_id": owner["plan"].plan_id, "request_id": "", "first_seen": NOW}
    payload.update(change)
    signing_key = key if key is not None else heir.plan_signing_key(owner["session"])
    return envelope.seal_signed(heir.FORMAT, heir.VERSION, package_id=str(uuid.uuid4()), sender="",
                                payload=payload, signing_key=signing_key)


# ------------------------------------------------------------------------------------------ the requester
def test_a_backdated_request_waits_from_the_owners_first_sight(owner, shared):
    identity, _path, request_id = _backdated(owner, shared, created=NOW)
    # Without a seen file a backdated request is past the wait at once (today's rule).
    assert _status(owner, shared, identity, NOW + 8 * DAY).state == "no-backup"
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    assert pending.days_left == 7
    found = heir_flow._valid_seen(_seen_path(owner, shared, request_id), owner["plan"].signer, owner["plan"].plan_id)
    assert found == (request_id, NOW + 5 * DAY)
    status = _status(owner, shared, identity, NOW + 8 * DAY)
    assert (status.state, status.days_left) == ("waiting", 4)
    assert _status(owner, shared, identity, NOW + 12 * DAY).state == "no-backup"  # over: the backup rule next


def test_a_request_seen_before_its_own_time_counts_from_its_own_time(owner, shared):
    identity, _path, _rid = _backdated(owner, shared, created=NOW + 3 * DAY)  # requester clock ahead
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + DAY)
    assert pending.days_left == 9
    assert _status(owner, shared, identity, NOW + 9 * DAY).days_left == 1


def test_a_folder_without_seen_files_behaves_as_before(owner, shared):
    identity, _path, _rid = _backdated(owner, shared, created=NOW + DAY)
    assert (_status(owner, shared, identity, NOW + 2 * DAY).days_left) == 6
    assert _status(owner, shared, identity, NOW + 8 * DAY).state == "no-backup"
    assert not list(_dir(owner, shared).glob("seen-*"))


def test_the_earliest_valid_seen_file_wins_on_the_requester_side(owner, shared):
    identity, _path, request_id = _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    copy = _dir(owner, shared) / f"seen-{request_id} (1){heir_flow.SEEN_SUFFIX}"
    copy.write_bytes(_signed_seen(owner, request_id=request_id, first_seen=NOW + 2 * DAY))
    assert _status(owner, shared, identity, NOW + 8 * DAY).days_left == 1
    # The owner adopts the earlier sight (another of its devices) and writes it under the request's own name.
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + 8 * DAY)
    assert pending.days_left == 1
    assert heir.seen_times(owner["session"], owner["plan"].plan_id)[request_id] == NOW + 2 * DAY
    copy.unlink()
    assert _status(owner, shared, identity, NOW + 8 * DAY).days_left == 1


@pytest.mark.parametrize("case", ["other-key", "other-plan", "other-request", "extra-field", "missing-field",
                                  "oversized", "string-time", "float-time", "bool-time", "negative-time",
                                  "deny-kind"])
def test_an_invalid_seen_file_is_ignored(owner, shared, case):
    identity, _path, request_id = _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    early = NOW + DAY
    good = {"request_id": request_id, "first_seen": early}
    if case == "oversized":
        data = _signed_seen(owner, **good)
        data = data[:-1] + b" " * (heir_flow.MAX_FILE + 1) + data[-1:]
    elif case == "other-key":
        data = _signed_seen(owner, key=ed25519.Ed25519PrivateKey.generate(), **good)
    elif case == "other-plan":
        data = _signed_seen(owner, plan_id="00000000-0000-4000-8000-000000000001", **good)
    elif case == "other-request":
        data = _signed_seen(owner, request_id="00000000-0000-4000-8000-000000000002", first_seen=early)
    elif case == "extra-field":
        data = _signed_seen(owner, created=early, **good)
    elif case == "missing-field":
        payload = {"kind": heir_flow.SEEN_KIND, "plan_id": owner["plan"].plan_id, "request_id": request_id}
        data = envelope.seal_signed(heir.FORMAT, heir.VERSION, package_id=str(uuid.uuid4()),
                                    sender="", payload=payload, signing_key=heir.plan_signing_key(owner["session"]))
    elif case == "deny-kind":
        data = _signed_seen(owner, kind=heir_flow.DENY_KIND, **good)
    else:
        value = {"string-time": str(early), "float-time": float(early), "bool-time": True,
                 "negative-time": -1}[case]
        try:
            data = _signed_seen(owner, request_id=request_id, first_seen=value)
        except (ValueError, TypeError, envelope.EnvelopeError):
            pytest.skip("the envelope writer refuses this value itself")
    (_dir(owner, shared) / f"seen-{request_id} (1){heir_flow.SEEN_SUFFIX}").write_bytes(data)
    assert _status(owner, shared, identity, NOW + 8 * DAY).days_left == 4
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + 8 * DAY)
    assert pending.days_left == 4
    assert heir.seen_times(owner["session"], owner["plan"].plan_id)[request_id] == NOW + 5 * DAY


# ---------------------------------------------------------------------------------------------- the owner
def test_the_remembered_sight_survives_a_new_session_and_never_moves(owner, shared):
    _identity, _path, request_id = _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    owner["session"].lock()
    again = unlock_vault(owner["profile"] / "vault.json", MASTER)
    assert heir.seen_times(again, owner["plan"].plan_id) == {request_id: NOW + 5 * DAY}
    (pending,) = heir_flow.pending_requests(again, now=NOW + 6 * DAY)
    assert pending.days_left == 6
    heir_flow.pending_requests(again, now=NOW + 7 * DAY)
    assert heir.seen_times(again, owner["plan"].plan_id) == {request_id: NOW + 5 * DAY}
    # A later time handed in (a stale look) never moves it later either.
    heir.remember_seen(again, owner["plan"].plan_id, {request_id: NOW + 9 * DAY})
    assert heir.seen_times(again, owner["plan"].plan_id) == {request_id: NOW + 5 * DAY}


def test_the_owner_list_uses_the_remembered_sight_not_the_folder(owner, shared):
    _identity, _path, request_id = _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    _seen_path(owner, shared, request_id).unlink()
    # A later seen file in the folder does not move the remembered sight.
    _seen_path(owner, shared, request_id).write_bytes(
        _signed_seen(owner, request_id=request_id, first_seen=NOW + 6 * DAY))
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + 7 * DAY)
    assert pending.days_left == 5


def test_a_deleted_seen_file_is_written_again_with_the_same_time(owner, shared):
    identity, _path, request_id = _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    path = _seen_path(owner, shared, request_id)
    path.unlink()
    assert _status(owner, shared, identity, NOW + 8 * DAY).state == "no-backup"  # gone: its own time again
    heir_flow.pending_requests(owner["session"], now=NOW + 7 * DAY)
    assert heir_flow._valid_seen(path, owner["plan"].signer, owner["plan"].plan_id) == (request_id, NOW + 5 * DAY)
    assert _status(owner, shared, identity, NOW + 8 * DAY).days_left == 4


def test_the_timer_look_remembers_the_sight(owner, shared, monkeypatch):
    from localvault.app.heir_service import HeirService

    _identity, _path, request_id = _backdated(owner, shared, created=NOW)
    profile = SimpleNamespace(id="p1", name="Owner")
    controller = SimpleNamespace(is_unlocked=lambda: True, session=owner["session"], on_lock=[],
                                 profiles=SimpleNamespace(active_profile=lambda: profile,
                                                          profile_dir=lambda _pid: owner["profile"]))
    service = HeirService(controller, None, None, spawn=lambda fn: fn(), clock=lambda: float(NOW + 5 * DAY))
    service._running = True  # no heir backup in this test
    monkeypatch.setenv(heir_flow.NOW_ENV, str(NOW + 5 * DAY))
    assert service.timer_check() is True
    assert heir.seen_times(owner["session"], owner["plan"].plan_id) == {request_id: NOW + 5 * DAY}
    assert _seen_path(owner, shared, request_id).is_file()


def test_seen_files_are_written_for_denied_requests_and_the_deny_still_wins(owner, shared, tmp_path):
    identity, _path, request_id = _backdated(owner, shared, created=NOW)
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + DAY)
    heir_flow.deny(owner["session"], pending, now=NOW + DAY)
    assert heir_flow.pending_requests(owner["session"], now=NOW + 30 * DAY) == []
    assert _seen_path(owner, shared, request_id).is_file()
    assert _status(owner, shared, identity, NOW + 30 * DAY).state == "denied"


def test_grant_now_still_skips_the_wait(owner, shared):
    identity, _path, request_id = _backdated(owner, shared, created=NOW)
    (pending,) = heir_flow.pending_requests(owner["session"], now=NOW + 5 * DAY)
    heir_flow.grant_now(owner["session"], pending, phrase=owner["phrase"], reauthenticate=lambda: True,
                        now=NOW + 5 * DAY)
    status = _status(owner, shared, identity, NOW + 5 * DAY)
    assert status.granted and status.state == "no-backup"  # no wait; the backup rule is unchanged


def test_forgotten_entries_once_the_request_is_gone_and_the_list_is_bounded(owner, shared, monkeypatch):
    _identity, path, request_id = _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + DAY)
    path.unlink()
    heir_flow.pending_requests(owner["session"], now=NOW + 2 * DAY)
    assert heir.seen_times(owner["session"], owner["plan"].plan_id) == {}
    monkeypatch.setattr(heir, "SEEN_LIMIT", 2)
    ids = [_backdated(owner, shared, created=NOW + i)[2] for i in range(3)]
    heir_flow.pending_requests(owner["session"], now=NOW + 3 * DAY)
    assert len(heir.seen_times(owner["session"], owner["plan"].plan_id)) == 2
    assert set(heir.seen_times(owner["session"], owner["plan"].plan_id)) <= set(ids)


def test_removing_the_plan_forgets_the_sights(owner, shared):
    _backdated(owner, shared, created=NOW)
    heir_flow.pending_requests(owner["session"], now=NOW + DAY)
    assert owner["session"]._read_prefs().get(heir.SEEN_PREF) is not None
    heir.remove_plan(owner["session"])
    assert owner["session"]._read_prefs().get(heir.SEEN_PREF) is None


def test_a_damaged_or_other_plans_record_is_read_as_empty(owner):
    plan_id = owner["plan"].plan_id
    good = {"version": 1, "plan_id": plan_id,
            "seen": [{"request_id": "00000000-0000-4000-8000-000000000003", "first_seen": NOW}]}
    assert heir._parse_seen(good, plan_id) == {"00000000-0000-4000-8000-000000000003": NOW}
    assert heir._parse_seen(good, "00000000-0000-4000-8000-000000000004") == {}
    for bad in ({**good, "extra": 1}, {**good, "version": 2}, {**good, "seen": [{"request_id": "x", "first_seen": 1}]},
                {**good, "seen": [{"request_id": "00000000-0000-4000-8000-000000000003", "first_seen": True}]},
                {**good, "seen": [{"request_id": "00000000-0000-4000-8000-000000000003"}]}, [], None):
        assert heir._parse_seen(bad, plan_id) == {}


def test_seen_files_are_heir_files():
    assert heir_flow.is_heir_file("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48.lgkheirseen")
    assert heir_flow._SEEN_NAME.fullmatch("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48 (1).lgkheirseen")
    assert not heir_flow._SEEN_NAME.fullmatch("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48/x.lgkheirseen")
    assert not heir_flow._REQUEST_NAME.fullmatch("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48.lgkheirseen")
    assert not heir_flow._DENY_NAME.fullmatch("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48.lgkheirseen")


# --------------------------------------------------------------------------------------- shared vectors
def _generator():
    spec = importlib.util.spec_from_file_location("heir_vectors_generate_seen", VECTORS / "generate.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_committed_seen_vectors_match_the_desktop():
    assert (VECTORS / "seen_v1.json").read_text(encoding="utf-8") == _generator().render_seen()


def test_the_desktop_reads_the_seen_vectors(tmp_path):
    base = json.loads((VECTORS / "v1.json").read_text(encoding="utf-8"))
    data = json.loads((VECTORS / "seen_v1.json").read_text(encoding="utf-8"))
    signer = base64.b64decode(data["signer"])
    for case in data["cases"]:
        path = tmp_path / "case.bin"
        path.write_bytes(case["data"].encode("utf-8"))
        found = heir_flow._valid_seen(path, signer, data["plan_id"])
        assert (found is not None) == case["valid"], case["name"]
        if found is not None:
            assert found == (case["request_id"], case["first_seen"]), case["name"]
    identity = heir_flow.RequesterIdentity(
        ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(base["requester"]["signing_seed"])),
        X25519PrivateKey.from_private_bytes(bytes.fromhex(base["requester"]["box_key"])))
    packages = [p.encode("utf-8") for p in base["packages"][:2]]
    for expected in data["status"]:
        root = tmp_path / f"root-{expected['with_seen']}-{expected['now']}"
        directory = heir_flow.plan_dir(root, data["plan_id"])
        directory.mkdir(parents=True)
        (directory / data["request"]["file"]).write_bytes(base["request"]["data"].encode("utf-8"))
        for case in data["cases"] if expected["with_seen"] else []:
            (directory / case["file"]).write_bytes(case["data"].encode("utf-8"))
        if expected["with_seen"]:
            assert heir_flow._first_seen(directory, signer, data["plan_id"], data["request"]["id"]) \
                == data["earliest_first_seen"]
            assert heir_flow._wait_start(data["request"]["created"], data["earliest_first_seen"]) \
                == data["effective_start"]
        status = heir_flow.request_status(root, packages, identity, now=expected["now"])
        assert (status.state, status.days_left) == (expected["state"], expected["days_left"])
