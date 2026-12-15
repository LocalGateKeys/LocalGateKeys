"""The master-password strength line scrubs the estimator's private copies (py-core-4)."""

from __future__ import annotations

import pytest

from localvault import password_tools, secret_text
from localvault.app.master_strength import master_strength, master_strength_secret
from localvault.secret_text import SecretText

PASSWORDS = [
    "",
    "a",
    "ab",
    "password",
    "Password1!",
    "p@ssw0rd",
    "drowssap",
    "qwertyuiop",
    "abcdefgh123",
    "aaaaaaaaaaaa",
    "abcabcabcabc",
    "1990-05-17 secret",
    "17051990",
    "correct horse battery staple",
    "Tr0ub4dor&3",
    "café crème brûlée",
    "€€€€ wide",
    "zxcvbnm,./",
    "x" * 200,
    "Summer2024!",
    "l3tm31n!l3tm31n!",
]


def _fresh(text: str) -> str:
    return "".join(list(text))


@pytest.mark.parametrize("password", PASSWORDS)
def test_estimate_is_unchanged_inside_the_block(password: str) -> None:
    plain = password_tools.estimate_strength(password)
    with password_tools.scrubbed_copies():
        inside = password_tools.estimate_strength(_fresh(password))
        result = (inside.score, inside.guesses, inside.warning, inside.suggestions)
    assert result == (plain.score, plain.guesses, plain.warning, plain.suggestions)
    assert password_tools.estimate_strength(password) == plain  # nothing shared was scrubbed


@pytest.mark.parametrize("password", PASSWORDS)
def test_master_strength_secret_matches_str_version(password: str) -> None:
    secret = SecretText.from_str(password)
    assert master_strength_secret(secret) == master_strength(password)
    assert bytes(secret.buffer) == password.encode(
        "utf-8"
    )  # the caller's buffer is left for the caller


@pytest.mark.skipif(
    secret_text._layout() is None, reason="string layout not proven on this interpreter"
)
def test_block_scrubs_every_noted_copy(monkeypatch) -> None:
    noted: list[str] = []
    original = password_tools._keep

    def keep(text: str) -> str:
        noted.append(text)
        return original(text)

    monkeypatch.setattr(password_tools, "_keep", keep)
    password = _fresh("Tr0ub4dor&3 1990-05-17 abcabc qwerty")
    with password_tools.scrubbed_copies():
        password_tools.estimate_strength(password)
    assert noted
    assert all(len(text) < 2 or all(ord(char) == 0 for char in text) for text in noted)
    assert all(
        ord(char) == 0 for char in password
    )  # the whole-text slice is the private copy itself
    assert password_tools.estimate_strength("Tr0ub4dor&3").score >= 0  # shared tables still intact


def test_outside_the_block_nothing_is_noted() -> None:
    password = _fresh("outside the block password")
    password_tools.estimate_strength(password)
    assert password == "outside the block password"
