"""The Argon2id key derived from a sync or share password lives only for the wrap or unwrap that needs it.

``_wrap_password`` and ``_unwrap_password`` wipe the derived key in every path (success, wrong password,
damaged keyring, an error inside the cipher call), and a wiped key cannot be used again by mistake.
"""
from __future__ import annotations

import base64

import pytest

from localvault.secret_text import SecretText
from localvault.sync import keyring as kr
from localvault.sync.group import GroupKey
from localvault.sync.pairing import DeviceIdentity

CHEAP = (1024, 1, 1)
STRONG = "correct horse battery staple 7!"
OTHER = "another very long passphrase 42?"
PINNED = "b68866651af73c45ef7dba740c4f57e74c095af2bfc1950bf55f80c32279a5b4"  # Argon2id(STRONG, 0..15, CHEAP)
ZERO = bytearray(32)


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))


@pytest.fixture
def keys(monkeypatch):
    """Every key ``_argon2`` hands out, with a copy of its value taken before anyone could wipe it."""
    seen: list[tuple[bytearray, bytes]] = []
    real = kr._argon2

    def capture(password, salt, profile):
        key = real(password, salt, profile)
        seen.append((key, bytes(key)))
        return key

    monkeypatch.setattr(kr, "_argon2", capture)
    return seen


def _gk() -> GroupKey:
    return GroupKey("group-1", 1, bytes(range(32)))


def test_argon2_returns_a_fresh_buffer_with_the_pinned_value():
    first = kr._argon2(STRONG, bytes(range(16)), CHEAP)
    second = kr._argon2(STRONG, bytes(range(16)), CHEAP)
    assert isinstance(first, bytearray) and first.hex() == PINNED
    assert first is not second and second == first


@pytest.mark.parametrize("password", [STRONG, "secret"])
def test_wrap_wipes_the_key_and_the_wrap_is_unchanged(keys, password):
    salt, nonce = bytes(range(16)), bytes(12)
    with SecretText.from_str(STRONG) if password == "secret" else _Plain(STRONG) as pw:
        wrap = kr._wrap_password(_gk(), pw, salt, CHEAP, lambda n: nonce[:n])
    (key, value), = keys
    assert key == ZERO and value.hex() == PINNED
    expected = kr.AESGCM(value).encrypt(nonce, _gk().key, kr._password_aad("group-1", 1))
    assert wrap == {"nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(expected).decode()}


class _Plain:
    """A context manager yielding a plain ``str`` (the other password form)."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __enter__(self) -> str:
        return self.text

    def __exit__(self, *exc: object) -> None:
        return None


def _ring(password: str = STRONG):
    ring, gk = kr.create_group(password, DeviceIdentity.generate(), "A", _kdf_override=CHEAP)
    return ring, gk


def test_unwrap_wipes_the_key_after_success(keys):
    ring, gk = _ring()
    keys.clear()
    opened = kr._unwrap_password(ring, STRONG, CHEAP)
    assert opened.key == gk.key
    (key, value), = keys
    assert key == ZERO and value != bytes(ZERO)


def test_unwrap_wipes_the_key_after_a_wrong_password(keys):
    ring, _gk = _ring()
    keys.clear()
    with pytest.raises(kr.KeyringError) as refused:
        kr._unwrap_password(ring, OTHER, CHEAP)
    assert refused.value.reason == "password"
    (key, _value), = keys
    assert key == ZERO


@pytest.mark.parametrize(("field", "value", "reason"), [
    ("ct", base64.b64encode(bytes(48)).decode(), "password"),  # damaged ciphertext: the tag fails
    ("ct", "not base64!", "bad-base64"),  # damaged encoding: raised inside the operation
    ("nonce", base64.b64encode(bytes(5)).decode(), "bad-length"),
])
def test_unwrap_wipes_the_key_after_a_damaged_keyring(keys, field, value, reason):
    ring, _gk = _ring()
    ring["password_wrap"][field] = value
    keys.clear()
    with pytest.raises(kr.KeyringError) as refused:
        kr._unwrap_password(ring, STRONG, CHEAP)
    assert refused.value.reason == reason
    (key, _value), = keys
    assert key == ZERO


def test_wrap_wipes_the_key_when_the_cipher_call_fails(keys, monkeypatch):
    class Broken:
        def __init__(self, key):
            pass

        def encrypt(self, *a):
            raise RuntimeError("cipher failed")

    monkeypatch.setattr(kr, "AESGCM", Broken)
    with pytest.raises(RuntimeError):
        kr._wrap_password(_gk(), STRONG, bytes(16), CHEAP)
    (key, _value), = keys
    assert key == ZERO


def test_join_and_rotation_leave_no_derived_key_behind(keys):
    owner = DeviceIdentity.generate()
    ring, gk = kr.create_group(STRONG, owner, "A", _kdf_override=CHEAP)
    kr.join_with_password(ring, STRONG, DeviceIdentity.generate(), "B", _kdf_override=CHEAP)
    with pytest.raises(kr.KeyringError):
        kr.rotate(ring, gk, owner, STRONG, _kdf_override=CHEAP)  # the reuse check opens the old wrap
    kr.rotate(ring, gk, owner, OTHER, _kdf_override=CHEAP)
    assert len(keys) >= 5
    assert all(key == ZERO for key, _value in keys)
    assert all(value != bytes(ZERO) for _key, value in keys)


# ------------------------------------------------------------------ a wiped key fails closed
def test_a_wiped_key_cannot_wrap_or_unwrap(monkeypatch):
    ring, _gk2 = _ring()
    stale = kr._argon2(STRONG, base64.b64decode(ring["kdf"]["salt"]), CHEAP)
    assert kr._password_cipher(stale) is not None  # the live key is usable
    kr._wipe_key(stale)
    with pytest.raises(kr.KeyringError) as refused:
        kr._password_cipher(stale)
    assert refused.value.reason == "wiped-key"

    monkeypatch.setattr(kr, "_argon2", lambda *a: stale)  # a reused, already wiped buffer
    with pytest.raises(kr.KeyringError) as wrap_refused:
        kr._wrap_password(_gk(), STRONG, bytes(16), CHEAP)
    assert wrap_refused.value.reason == "wiped-key"
    with pytest.raises(kr.KeyringError) as unwrap_refused:
        kr._unwrap_password(ring, STRONG, CHEAP)  # the right password, but the key buffer was wiped
    assert unwrap_refused.value.reason == "wiped-key"


def test_a_key_used_once_is_wiped_and_refused_the_second_time(keys):
    kr._wrap_password(_gk(), STRONG, bytes(16), CHEAP)
    (key, _value), = keys
    with pytest.raises(kr.KeyringError) as refused:
        kr._password_cipher(key)
    assert refused.value.reason == "wiped-key"


@pytest.mark.parametrize("bad", [bytes(range(32)), bytearray(16), bytearray(33)])
def test_only_a_32_byte_buffer_is_taken_as_a_password_key(bad):
    with pytest.raises(kr.KeyringError) as refused:
        kr._password_cipher(bad)  # type: ignore[arg-type]
    assert refused.value.reason == "wiped-key"
