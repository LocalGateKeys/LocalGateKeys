"""NFC of a secret without a whole-text str, and scrubbing of private copies (py-core-28, py-core-4)."""

from __future__ import annotations

import base64
import random
import sys
import unicodedata

import pytest
from argon2.low_level import Type, hash_secret_raw

from localvault import secret_text
from localvault import totp_lock as tl
from localvault.secret_text import (
    SecretText,
    nfc_secret,
    nfc_utf8,
    scrub_bytes,
    scrub_text,
    utf8_scalar_count,
)

SAMPLES = [
    "plain ascii password",
    "café crème brûlée",  # already NFC
    "café crème brûlée",  # NFD
    "Straße é é ÅÅ ḍ̇ q̣̇",  # mixed, singletons, reordering
    "각 각 한국어 한",  # Hangul syllables and jamo
    "क़ क़ ো ୋ ො",  # Indic compositions and exclusions
    "ἄ ἄ Ω Ǻ",  # Greek, ohm sign
    "emoji \U0001f600́ \U0001d15e \U0001d160 ⾀0",  # astral, composition exclusions
    "́leading mark then text",
    "x" * 40 + "̀" * 30 + "̖" * 30,  # long run of marks
    "é",
    "€",
]


def _nfc_bytes(text: str) -> bytes:
    return unicodedata.normalize("NFC", text).encode("utf-8")


@pytest.mark.parametrize("text", SAMPLES)
def test_nfc_utf8_matches_unicodedata(text: str) -> None:
    for form in ("NFC", "NFD", "NFKC", "NFKD"):
        variant = unicodedata.normalize(form, text)
        out = nfc_utf8(bytearray(variant.encode("utf-8")))
        assert bytes(out) == _nfc_bytes(variant)
        assert utf8_scalar_count(out) == len(unicodedata.normalize("NFC", variant))


def test_nfc_utf8_random_strings() -> None:
    rng = random.Random(20261210)  # noqa: S311 - a fixed seed for repeatable samples, not a secret
    pools = [
        range(0x20, 0x7F),
        range(0x0300, 0x0370),
        range(0x00C0, 0x0250),
        range(0x1100, 0x1200),
        range(0xAC00, 0xAC40),
        range(0x0900, 0x0980),
        range(0x1F00, 0x2000),
        range(0x1D15E, 0x1D16A),
    ]
    for _ in range(3000):
        text = "".join(chr(rng.choice(rng.choice(pools))) for _ in range(rng.randint(1, 24)))
        assert bytes(nfc_utf8(bytearray(text.encode("utf-8")))) == _nfc_bytes(text)


def test_scan_end_bounds_every_composing_code_point() -> None:
    """Above the scanned range nothing has a combining class or a canonical decomposition."""
    for code in range(secret_text._NFC_SCAN_END, sys.maxunicode + 1):
        if 0xD800 <= code <= 0xDFFF:
            continue
        char = chr(code)
        assert unicodedata.combining(char) == 0
        mapping = unicodedata.decomposition(char)
        assert not mapping or mapping.startswith("<")


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff",
        b"abc\xc3",
        b"\xc3\x28",
        b"\xed\xa0\x80",
        b"\xf5\x80\x80\x80",
        b"\xe2\x82",
        b"\xc0\xaf",
    ],
)
def test_malformed_utf8_is_refused_without_the_bytes(raw: bytes) -> None:
    with pytest.raises(UnicodeDecodeError) as refused:
        nfc_utf8(bytearray(b"x\xcc\x81" + raw))
    assert refused.value.object == b""


@pytest.mark.parametrize("text", SAMPLES)
def test_totp_lock_key_is_byte_identical(text: str) -> None:
    """The 2FA lock key from str and SecretText input, in every form, equals Argon2id of the NFC bytes."""
    password = (text + " padding!")[:64]
    tk = bytearray(range(32))
    lock = tl.build_lock(
        password,
        tk,
        "0123456789abcdef",
        recovery=None,
        salt=b"s" * 16,
        nonce=b"n" * 12,
        time_cost=1,
        memory_kib=8192,
        parallelism=1,
    )
    expected = hash_secret_raw(
        _nfc_bytes(password),
        base64.b64decode(lock["salt"]),
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
        version=19,
    )
    for form in ("NFC", "NFD"):
        variant = unicodedata.normalize(form, password)
        assert bytes(tl.derive_kek(variant, lock)) == expected
        assert bytes(tl.derive_kek(SecretText.from_str(variant), lock)) == expected
        assert tl.unwrap_tk(SecretText.from_str(variant), lock) == tk
    assert tl._scalar_count(SecretText.from_str(unicodedata.normalize("NFD", password))) == len(
        unicodedata.normalize("NFC", password)
    )


def test_nfc_secret_counts_and_leaves_source() -> None:
    source = SecretText.from_str("café")
    normal = nfc_secret(source)
    assert bytes(normal.buffer) == "café".encode() and normal.char_count == 4
    assert bytes(source.buffer) == "café".encode()


def _fresh(text: str) -> str:
    return "".join(list(text))  # a new, uninterned object


@pytest.mark.skipif(
    secret_text._layout() is None, reason="string layout not proven on this interpreter"
)
@pytest.mark.parametrize(
    "text", ["ascii secret value", "café latin", "€ wide Δ", "\U0001f600 astral"]
)
def test_scrub_text_overwrites_private_copy(text: str) -> None:
    copy = _fresh(text)
    scrub_text(copy)
    assert len(copy) == len(text) and all(
        ord(char) == 0 for char in copy
    )  # a wide str of zeros != ASCII zeros


@pytest.mark.skipif(
    secret_text._layout() is None, reason="string layout not proven on this interpreter"
)
def test_scrub_leaves_shared_objects_alone() -> None:
    interned = sys.intern(_fresh("interned secret"))
    scrub_text(interned)
    assert interned == "interned secret"
    single = chr(0xE9)
    scrub_text(single)
    assert single == "é" and chr(0xE9) == "é"
    scrub_text("")
    scrub_text(b"not a str")
    one = bytes([65])
    scrub_bytes(one)
    assert bytes([65]) == b"A"
    data = bytes(_fresh("bytes secret").encode())
    scrub_bytes(data)
    assert data == bytes(len(data))
    buffer = bytearray(b"buffer secret")
    scrub_bytes(buffer)
    assert buffer == bytearray(len(buffer))
