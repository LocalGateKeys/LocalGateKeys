"""A wipeable holder for secret text, and Argon2id run directly on its buffer.

A Python ``str`` cannot be wiped, so the master password lives here as UTF-8 in a
``bytearray`` that is zeroed when the secret is done with.  Where a library step
needs a ``str`` or ``bytes`` anyway, ``scrub_text`` / ``scrub_bytes`` overwrite that
private copy before it is freed, and ``nfc_utf8`` normalises without ever holding
the whole text as one ``str``.
"""
from __future__ import annotations

import ctypes
import hmac
import sys
import threading
import unicodedata
from types import TracebackType

from argon2.low_level import ffi, lib

_WIPED = "secret was wiped"


class SecretText:
    """Secret text in a wipeable buffer. Never printed, compared with ==, hashed or pickled."""

    __slots__ = ("_buffer", "_chars")

    def __init__(self, buffer: bytearray, char_count: int) -> None:
        self._buffer: bytearray | None = buffer
        self._chars = char_count

    @classmethod
    def from_str(cls, value: str) -> SecretText:
        if not isinstance(value, str):
            raise TypeError("SecretText needs a str")
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError:
            # The stock message names the offending character; keep it out of every error.
            raise ValueError("secret is not valid text") from None
        return cls(bytearray(encoded), len(value))

    @property
    def buffer(self) -> bytearray:
        if self._buffer is None:
            raise ValueError(_WIPED)
        return self._buffer

    @property
    def char_count(self) -> int:
        if self._buffer is None:
            raise ValueError(_WIPED)
        return self._chars

    def equals(self, other: SecretText) -> bool:
        """Constant-time comparison of the two secrets."""
        return hmac.compare_digest(self.buffer, other.buffer)

    def wipe(self) -> None:
        buffer, self._buffer = self._buffer, None
        if buffer is not None:
            buffer[:] = b"\0" * len(buffer)

    def __enter__(self) -> SecretText:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.wipe()

    def __repr__(self) -> str:
        return "SecretText(***)"

    def __str__(self) -> str:
        raise TypeError("SecretText cannot be converted to str")

    def __eq__(self, other: object) -> bool:
        raise TypeError("compare with SecretText.equals()")

    def __hash__(self) -> int:
        raise TypeError("SecretText is not hashable")

    def __reduce__(self) -> tuple:
        raise TypeError("SecretText cannot be pickled")


def as_secret(value: str | SecretText) -> tuple[SecretText, bool]:
    """Return the secret and whether the caller owns it (and so must wipe it): True for a str."""
    if isinstance(value, SecretText):
        return value, False
    return SecretText.from_str(value), True


def is_blank_secret(value: object) -> bool:
    """True unless ``value`` is a non-empty ``str`` or ``SecretText`` (a wiped one raises ValueError)."""
    if isinstance(value, SecretText):
        return value.char_count == 0
    return not isinstance(value, str) or not value


def secrets_match(first: str | SecretText, second: str | SecretText) -> bool:
    """Constant-time equality of two secrets given as ``str`` or ``SecretText``.

    A ``str`` is copied into a temporary buffer that is wiped before return; a
    ``SecretText`` stays the caller's. Text that cannot be encoded matches nothing.
    """
    owned: list[SecretText] = []
    try:
        pair = []
        for value in (first, second):
            try:
                secret, mine = as_secret(value)
            except ValueError:
                return False
            if mine:
                owned.append(secret)
            pair.append(secret)
        return pair[0].equals(pair[1])
    finally:
        for secret in owned:
            secret.wipe()


# ------------------------------------------------------------------ scrubbing private str / bytes copies
_LAYOUT_LOCK = threading.Lock()
_LAYOUT_UNSET = object()
#: CPython object offsets checked on sample objects (``_check_layout``); None turns scrubbing off.
_LAYOUT: object = _LAYOUT_UNSET


class _Layout:
    __slots__ = ("ascii_data", "bytes_data", "compact_data", "state")

    def __init__(self, state: int, ascii_data: int, compact_data: int, bytes_data: int) -> None:
        self.state, self.ascii_data, self.compact_data, self.bytes_data = state, ascii_data, compact_data, bytes_data


def _state_bits(text: str, layout_state: int) -> tuple[int, int, int, int, int]:
    """``(interned, kind, compact, ascii, static)`` from a str object's state word."""
    value = ctypes.c_uint32.from_address(id(text) + layout_state).value
    return value & 3, (value >> 2) & 7, (value >> 5) & 1, (value >> 6) & 1, (value >> 7) & 1


def _check_layout() -> _Layout | None:
    """The str and bytes layout of this interpreter, proven on fresh sample objects; None if anything differs."""
    if sys.implementation.name != "cpython":
        return None
    try:
        pointer, size = ctypes.sizeof(ctypes.c_void_p), ctypes.sizeof(ctypes.c_ssize_t)
        state = 2 * size + 2 * pointer  # refcount, type, length, hash
        samples = (((0x41, 0x42, 0x43, 0x44), 1, 1, "ascii"), ((0xE9, 0xE8, 0xEA), 1, 0, "latin-1"),
                   ((0x100, 0x3B1, 0x4E2D), 2, 0, "utf-16-le"), ((0x1F600, 0x10348, 0x41), 4, 0, "utf-32-le"))
        offsets: dict[int, set[int]] = {0: set(), 1: set()}
        for codes, kind, is_ascii, codec in samples:
            text = "".join(map(chr, codes))
            if _state_bits(text, state) != (0, kind, 1, is_ascii, 0):
                return None
            offset = sys.getsizeof(text) - (len(text) + 1) * kind
            if ctypes.string_at(id(text) + offset, len(text) * kind) != text.encode(codec):
                return None
            offsets[is_ascii].add(offset)
        if len(offsets[0]) != 1 or len(offsets[1]) != 1:
            return None
        interned = sys.intern("".join(map(chr, (0x6C, 0x67, 0x6B, 0x2D, 0x73, 0x63, 0x72, 0x75, 0x62))))
        if _state_bits(interned, state)[0] == 0:
            return None
        sample = bytes(bytearray(b"lgk-scrub-check"))
        bytes_data = sys.getsizeof(b"") - 1
        if ctypes.string_at(id(sample) + bytes_data, len(sample)) != sample:
            return None
        return _Layout(state, offsets[1].pop(), offsets[0].pop(), bytes_data)
    except Exception:  # noqa: BLE001 - scrubbing is defence in depth: any doubt turns it off
        return None


def _layout() -> _Layout | None:
    global _LAYOUT
    with _LAYOUT_LOCK:
        if _LAYOUT is _LAYOUT_UNSET:
            _LAYOUT = _check_layout()
        return _LAYOUT if isinstance(_LAYOUT, _Layout) else None


def scrub_text(text: object) -> None:
    """Best effort: overwrite the characters of a private ``str`` copy of a secret before it is freed.

    Only pass a ``str`` this code made and that nothing else keeps; it must not be used afterwards.
    Interned, statically allocated and immortal strings and one-character Latin-1 strings (shared
    interpreter objects) are left alone, as is any interpreter whose layout ``_check_layout`` did not prove.
    """
    layout = _layout()
    if layout is None or type(text) is not str or not text:
        return
    is_immortal = getattr(sys, "_is_immortal", None)
    if is_immortal is not None and is_immortal(text):
        return
    interned, kind, compact, is_ascii, static = _state_bits(text, layout.state)
    if interned or static or not compact or kind not in (1, 2, 4) or (kind == 1 and len(text) < 2):
        return
    offset = layout.ascii_data if is_ascii else layout.compact_data
    ctypes.memset(id(text) + offset, 0, len(text) * kind)


def scrub_bytes(data: object) -> None:
    """Best effort: zero a private ``bytes`` copy of a secret (same rules as ``scrub_text``; bytearrays are zeroed
    in place).  Objects shorter than two bytes are shared interpreter objects and are left alone."""
    if isinstance(data, bytearray):
        data[:] = b"\0" * len(data)
        return
    layout = _layout()
    if layout is None or type(data) is not bytes or len(data) < 2:
        return
    is_immortal = getattr(sys, "_is_immortal", None)
    if is_immortal is not None and is_immortal(data):
        return
    ctypes.memset(id(data) + layout.bytes_data, 0, len(data))


# ------------------------------------------------------------------ NFC without a whole-text str
#: Code points at or above this have no canonical decomposition and combining class 0 (a test proves it).
_NFC_SCAN_END = 0x30000
_NFC_LOCK = threading.Lock()
_NFC_JOINS: frozenset[int] | None = None


def _build_nfc_joins() -> frozenset[int]:
    """Code points that must stay in the same normalisation segment as the text before them.

    A segment may start only at a code point with combining class 0 that cannot compose with what comes
    before it and whose own decomposition starts with such a code point.  Splitting there is exact: NFC of
    the whole text equals the NFC of each segment joined (UAX #15; ``tests/test_secret_text_nfc.py``).
    """
    backward = set(range(0x1161, 0x1176)) | set(range(0x11A8, 0x11C3))  # Hangul vowel and trailing jamo
    for code in range(_NFC_SCAN_END):
        mapping = unicodedata.decomposition(chr(code))
        if not mapping or mapping.startswith("<"):
            continue
        parts = mapping.split()
        if len(parts) == 2 and unicodedata.normalize("NFC", chr(int(parts[0], 16)) + chr(int(parts[1], 16))) == chr(code):
            backward.add(int(parts[1], 16))
    joins = set(backward)
    for code in range(_NFC_SCAN_END):
        char = chr(code)
        if unicodedata.combining(char):
            joins.add(code)
            continue
        mapping = unicodedata.decomposition(char)
        if mapping and not mapping.startswith("<"):
            first = unicodedata.normalize("NFD", char)[0]
            if unicodedata.combining(first) or ord(first) in backward:
                joins.add(code)
    return frozenset(joins)


def _nfc_joins() -> frozenset[int]:
    global _NFC_JOINS
    with _NFC_LOCK:
        if _NFC_JOINS is None:
            _NFC_JOINS = _build_nfc_joins()
        return _NFC_JOINS


_UTF8_MIN = {1: 0, 2: 0x80, 3: 0x800, 4: 0x10000}


def _bad_utf8() -> UnicodeDecodeError:
    return UnicodeDecodeError("utf-8", b"", 0, 0, "invalid UTF-8")  # never carries the secret's bytes


def _utf8_width(lead: int) -> int:
    if lead < 0x80:
        return 1
    if 0xC2 <= lead <= 0xDF:
        return 2
    if 0xE0 <= lead <= 0xEF:
        return 3
    if 0xF0 <= lead <= 0xF4:
        return 4
    raise _bad_utf8()


def _nfc_piece(part: memoryview) -> bytearray:
    """NFC of one short segment; every str and bytes copy made for it is scrubbed before return."""
    if len(part) == 1:
        return bytearray(part)  # one ASCII character is its own NFC
    try:
        text = str(part, "utf-8")  # already validated by nfc_utf8; strict all the same
    except UnicodeDecodeError:
        raise _bad_utf8() from None  # the decoder's error would carry the segment's bytes
    normal: str | None = None
    encoded: bytes | None = None
    try:
        normal = unicodedata.normalize("NFC", text)
        encoded = normal.encode("utf-8")
        return bytearray(encoded)
    finally:
        scrub_bytes(encoded)
        if normal is not text:
            scrub_text(normal)
        scrub_text(text)


def nfc_utf8(raw: bytes | bytearray) -> bytearray:
    """Unicode NFC of UTF-8 ``raw`` into a new buffer the caller wipes; UnicodeDecodeError for malformed UTF-8.

    Byte-identical to ``unicodedata.normalize("NFC", raw.decode()).encode()``, but the text is
    normalised one segment (a character and the marks that belong to it) at a time, so no ``str`` of
    the whole secret is made, and each segment's own copies are scrubbed.
    """
    if raw.isascii():
        return bytearray(raw)  # ASCII is already NFC
    joins = _nfc_joins()
    pieces: list[bytearray] = []
    view = memoryview(raw)
    try:
        size, start, position = len(raw), 0, 0
        while position < size:
            lead = raw[position]
            width = _utf8_width(lead)
            if position + width > size:
                raise _bad_utf8()
            code = lead & (0x7F >> width) if width > 1 else lead
            for offset in range(1, width):
                byte = raw[position + offset]
                if byte & 0xC0 != 0x80:
                    raise _bad_utf8()
                code = (code << 6) | (byte & 0x3F)
            if code < _UTF8_MIN[width] or 0xD800 <= code <= 0xDFFF or code > 0x10FFFF:
                raise _bad_utf8()  # overlong, surrogate or out of range: refused before any text is made
            if position > start and code not in joins:
                with view[start:position] as part:
                    pieces.append(_nfc_piece(part))
                start = position
            position += width
        if size > start:
            with view[start:size] as part:
                pieces.append(_nfc_piece(part))
        out = bytearray(sum(len(piece) for piece in pieces))
        at = 0
        for piece in pieces:
            out[at:at + len(piece)] = piece
            at += len(piece)
        return out
    finally:
        for piece in pieces:
            piece[:] = b"\0" * len(piece)
        view.release()


def utf8_scalar_count(raw: bytes | bytearray) -> int:
    """Unicode scalar values in valid UTF-8 ``raw`` (lead bytes counted; no text copy)."""
    return sum(1 for byte in raw if byte & 0xC0 != 0x80)


def nfc_secret(secret: SecretText) -> SecretText:
    """A new ``SecretText`` holding the NFC form of ``secret`` (the caller wipes both)."""
    normal = nfc_utf8(secret.buffer)
    return SecretText(normal, utf8_scalar_count(normal))


def argon2id_raw(secret: bytearray, salt: bytes, *, time_cost: int, memory_cost: int,
                 parallelism: int, hash_len: int) -> bytearray:
    """Argon2id (version 0x13) of ``secret`` without copying it into an immutable object."""
    out = ffi.new("uint8_t[]", hash_len)
    view = ffi.from_buffer("uint8_t[]", secret)
    try:
        rv = lib.argon2_hash(time_cost, memory_cost, parallelism, view, len(secret), salt, len(salt),
                             out, hash_len, ffi.NULL, 0, lib.Argon2_id, lib.ARGON2_VERSION_NUMBER)
        if rv != 0:
            message = ffi.string(lib.argon2_error_message(rv)).decode("ascii", "replace")
            raise RuntimeError(f"Argon2 failed: {message}")
        return bytearray(ffi.buffer(out, hash_len))
    finally:
        del view
        ffi.memmove(out, bytes(hash_len), hash_len)
