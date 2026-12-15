"""Strict passkey sign-in from a strict website login for the same site (owner decision D17).

A passkey counts as strict when its own policy is strict or when any website login for the same site asks for the
master password; a failed lookup counts as strict. Both the extension path and the Windows provider path apply it.
"""
from __future__ import annotations

import pytest
import test_passkey_broker as browser_tests
import test_passkey_system_broker as system_tests

from localvault.vault_entries import _EntriesMixin

STRICT = {"require_master_password": True}


def _browser(tmp_path, rp_id: str = "example.test"):
    """A browser-path broker with one passkey for ``rp_id``; every verification is recorded as allow_hello."""
    broker = browser_tests._broker(tmp_path)
    reply = broker.request("passkey_create_browser", options=browser_tests._create_options(
        rp={"id": rp_id, "name": "Example"}))
    assert reply["ok"] is True, reply
    asked: list[bool] = []

    def reauthenticate(title, lease, *, allow_hello=False, fresh=False):
        assert fresh is True
        asked.append(allow_hello)
        return True
    broker.reauthenticate = reauthenticate
    broker.asked = asked
    broker.answer = ("approve", broker.session.item_service.passkey_records(rp_id)[0]["id"])
    return broker


def _login(broker, url: str, *, match: str = "exact_origin", policy=STRICT, username: str = "ada") -> str:
    return broker.session.create_web_login(urls=[{"url": url, "match": match}], username=username,
                                           password="login password", policy=policy)


def _sign_in(broker, rp_id: str = "example.test") -> list[bool]:
    reply = broker.request("passkey_get_browser", options=browser_tests._get_options(rpId=rp_id))
    assert reply["ok"] is True, reply
    return broker.asked


def test_strict_login_for_the_same_site_makes_the_passkey_strict(tmp_path) -> None:
    broker = _browser(tmp_path)
    _login(broker, "https://example.test")
    assert _sign_in(broker) == [False]  # the master password, never Windows Hello


def test_strict_login_counts_even_when_the_site_discourages_verification(tmp_path) -> None:
    broker = _browser(tmp_path)
    _login(broker, "https://example.test")
    reply = broker.request("passkey_get_browser", options=browser_tests._get_options(userVerification="discouraged"))
    assert reply["ok"] is True and broker.asked == [False]


def test_non_strict_or_missing_login_keeps_hello(tmp_path) -> None:
    broker = _browser(tmp_path / "none")
    assert _sign_in(broker) == [True]  # no login at all
    broker = _browser(tmp_path / "relaxed")
    _login(broker, "https://example.test", policy={"require_master_password": False})
    _login(broker, "https://example.test", policy=None, username="bob")
    assert _sign_in(broker) == [True]


def test_strict_login_for_another_site_does_not_count(tmp_path) -> None:
    broker = _browser(tmp_path)
    _login(broker, "https://other.test")
    _login(broker, "https://example.other.test", username="bob")  # a different registrable domain
    _login(broker, "https://other.test", match="base_domain", username="eve")
    assert _sign_in(broker) == [True]


@pytest.mark.parametrize("rp_id, url, match, strict", [
    # The passkey to login rule (WebAuthn scope): a login on the relying party or one of its subdomains.
    ("example.test", "https://www.example.test", "exact_origin", True),
    ("example.test", "https://login.example.test/signin", "starts_with", True),
    ("example.test", "https://a.b.example.test", "host", True),
    # The fill rule: a login whose row fills on https://<rp_id>.
    ("login.example.test", "https://example.test", "base_domain", True),
    ("login.example.test", "https://login.example.test", "host", True),
    # Neither rule: a parent host saved for itself only, or a sibling host.
    ("login.example.test", "https://example.test", "exact_origin", False),
    ("login.example.test", "https://www.example.test", "host", False),
    ("login.example.test", "https://other.example.test", "exact_origin", False),
])
def test_subdomains_follow_the_existing_matchers(tmp_path, rp_id, url, match, strict) -> None:
    broker = _browser(tmp_path, rp_id)
    _login(broker, url, match=match)
    assert _sign_in(broker, rp_id) == [not strict]


def test_a_failed_login_lookup_counts_as_strict(tmp_path, monkeypatch) -> None:
    broker = _browser(tmp_path)

    def broken(self):
        raise RuntimeError("vault unreadable")
    monkeypatch.setattr(_EntriesMixin, "summaries", broken)
    assert _sign_in(broker) == [False]


def test_a_passkey_without_relying_party_counts_as_strict(tmp_path) -> None:
    broker = _browser(tmp_path)
    assert broker._passkey_strict({"relying_party_id": ""}) is True
    assert broker._passkey_strict({}) is True
    assert broker._passkey_strict({"relying_party_id": "example.test"}) is False


def test_waiting_and_unparsable_logins_are_handled(tmp_path, monkeypatch) -> None:
    broker = _browser(tmp_path)
    entry_id = _login(broker, "https://example.test")
    # A login waiting for Pro still counts: it is read with allow_locked.
    seen: list[bool] = []
    real = _EntriesMixin.get_entry

    def get_entry(self, wanted, *, allow_locked=False):
        seen.append(allow_locked)
        return real(self, wanted, allow_locked=allow_locked)
    monkeypatch.setattr(_EntriesMixin, "get_entry", get_entry)
    assert broker._passkey_strict({"relying_party_id": "example.test"}) is True
    assert seen == [True]
    # A login whose only URL no longer parses matches nothing (as for fill).
    monkeypatch.setattr(_EntriesMixin, "summaries", lambda self: [
        type("S", (), {"id": entry_id, "kind": "web", "scope": {"urls": [{"url": "not a url", "match": "host"}]}})()])
    assert broker._passkey_strict({"relying_party_id": "example.test"}) is False


# -- the Windows passkey provider path ----------------------------------------------------------------------------
def _system(tmp_path):
    broker = system_tests._broker(tmp_path)
    assert broker.create()["ok"] is True
    asked: list[bool] = []

    def reauthenticate(title, lease, *, allow_hello=False, fresh=False):
        assert fresh is True
        asked.append(allow_hello)
        return True
    broker.reauthenticate = reauthenticate
    return broker, asked


@pytest.mark.parametrize("user_verification", ["required", "discouraged"])
def test_system_path_strict_login_asks_for_the_master_password(tmp_path, user_verification) -> None:
    broker, asked = _system(tmp_path)
    broker.session.create_web_login(urls=[{"url": "https://www.example.test", "match": "exact_origin"}],
                                    username="ada", password="login password", policy=STRICT)
    reply = broker.get(user_verification=user_verification)
    assert reply["ok"] is True, reply
    assert asked == [False]


def test_system_path_other_site_and_no_login_keep_hello(tmp_path) -> None:
    broker, asked = _system(tmp_path)
    assert broker.get()["ok"] is True and asked == [True]
    asked.clear()
    broker.session.create_web_login(urls=[{"url": "https://other.test", "match": "base_domain"}],
                                    username="ada", password="login password", policy=STRICT)
    assert broker.get()["ok"] is True and asked == [True]


def test_system_path_failed_lookup_is_strict_and_refused_without_master_password(tmp_path, monkeypatch) -> None:
    broker, asked = _system(tmp_path)

    def broken(self):
        raise RuntimeError("vault unreadable")
    monkeypatch.setattr(_EntriesMixin, "summaries", broken)
    broker.reauthenticate = lambda title, lease, *, allow_hello=False, fresh=False: (
        asked.append(allow_hello) or allow_hello)  # Hello would pass, the master password is refused
    assert broker.get(allow_credentials=[]) == {"ok": False, "error": "user_cancelled"}
    assert asked == [False]
