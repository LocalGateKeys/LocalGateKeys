"""OCR PDF pre-filter: object streams are inflated within fixed bounds and their objects meet the same rules (D15)."""
from __future__ import annotations

import zlib

import pytest

from localvault import ocr_search
from localvault.ocr_search import OcrError, _pdf_page_count

CATALOG = b"<< /Type /Catalog /Pages 2 0 R >>"
PAGES = b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>"
PAGE = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>"


def _objstm(objects: list[tuple[int, bytes]], *, number: int = 9, compress: bool = True, extra: bytes = b"",
            filter_entry: bytes | None = None) -> bytes:
    """One object stream holding ``objects`` ((number, body) pairs), as an indirect object."""
    offsets, body = [], b""
    for obj_number, text in objects:
        offsets.append(b"%d %d" % (obj_number, len(body)))
        body += text + b"\n"
    head = b" ".join(offsets) + b"\n"
    content = head + body
    data = zlib.compress(content) if compress else content
    filters = filter_entry if filter_entry is not None else (b"/Filter /FlateDecode " if compress else b"")
    return (b"%d 0 obj\n<< /Type /ObjStm /N %d /First %d %s/Length %d %s>>\nstream\n" % (
        number, len(objects), len(head), filters, len(data), extra) + data + b"\nendstream\nendobj\n")


def _pdf(*streams: bytes, plain: bytes = b"") -> bytes:
    xref = zlib.compress(b"\x01\x00\x10\x00" * 4)
    return (b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + plain + b"".join(streams)
            + b"20 0 obj\n<< /Type /XRef /Size 21 /W [1 2 1] /Filter /FlateDecode /Length %d >>\nstream\n"
            % len(xref) + xref + b"\nendstream\nendobj\nstartxref\n0\n%%EOF\n")


def _modern(*extra_objects: tuple[int, bytes], **kwargs) -> bytes:
    return _pdf(_objstm([(1, CATALOG), (2, PAGES), (3, PAGE), (4, PAGE), *extra_objects], **kwargs))


def test_a_modern_pdf_with_object_streams_passes_and_counts_its_pages():
    assert _pdf_page_count(_modern()) == 2


def test_pages_in_several_object_streams_and_plain_objects_are_counted():
    data = _pdf(_objstm([(1, CATALOG), (2, PAGES), (3, PAGE)], number=9),
                _objstm([(4, PAGE)], number=10, extra=b"/Extends 9 0 R "),
                plain=b"5 0 obj\n" + PAGE + b"\nendobj\n")
    assert _pdf_page_count(data) == 3


def test_an_unfiltered_object_stream_is_read_as_is():
    assert _pdf_page_count(_modern(compress=False)) == 2


def test_page_count_from_the_page_tree_inside_an_object_stream():
    assert _pdf_page_count(_pdf(_objstm([(1, CATALOG), (2, PAGES)]))) == 2


@pytest.mark.parametrize("body", [
    b"<< /S /JavaScript /JS (app.alert(1)) >>",
    b"<< /Type /Action /S /Launch /F (cmd.exe) >>",
    b"<< /S /URI /URI (https://example.test/) >>",
    b"<< /OpenAction 5 0 R >>",
    b"<< /AA << /O 6 0 R >> >>",
    b"<< /Subtype /RichMedia >>",
])
def test_active_or_remote_content_inside_an_object_stream_is_refused(body):
    with pytest.raises(OcrError, match="active or remote"):
        _pdf_page_count(_modern((5, body)))


@pytest.mark.parametrize("body", [b"<< /S /J#61vaScript >>", b"<< /AcroForm << /XFA 7 0 R >> >>"])
def test_what_a_byte_scan_cannot_see_inside_an_object_stream_is_refused(body):
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(_modern((5, body)))


@pytest.mark.parametrize("data", [
    _modern(filter_entry=b"/Filter /LZWDecode "),  # not zlib
    _modern(filter_entry=b"/Filter [/ASCIIHexDecode /FlateDecode] "),
    _modern(extra=b"/DecodeParms << /Predictor 12 >> "),
    _modern(extra=b"/F (other.bin) "),  # an external file
    _modern((5, b"6 0 obj << >> endobj")),  # an indirect object nested inside
    _modern((5, b"<< /Length 3 >>\nstream\nabc\nendstream")),  # a stream nested inside
    _modern((5, b"<< /Type /ObjStm >>")),  # an object stream named inside another
    _pdf(_objstm([(1, CATALOG)])[:-30]),  # truncated (no endstream)
    _pdf(_objstm([(1, CATALOG)]).replace(b"stream\nx", b"stream\nX")),  # damaged deflate data
    _pdf(b"9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length 3 >>\n%% no stream here\n"),
])
def test_object_streams_the_filter_cannot_inspect_are_refused(data):
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(data)


def test_damaged_deflate_data_is_refused():
    stream = _objstm([(1, CATALOG), (2, PAGES)])
    start = stream.index(b"stream\n") + len(b"stream\n")
    damaged = stream[:start] + bytes(b ^ 0x5A for b in stream[start:start + 6]) + stream[start + 6:]
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(_pdf(damaged))


def test_inflated_size_and_object_count_are_bounded(monkeypatch):
    padding = (5, b"<< /Padding (" + b"a" * 5000 + b") >>")
    data = _modern(padding)
    assert _pdf_page_count(data) == 2
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAM_BYTES", 4096)  # a zip bomb stops at the cap
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(data)
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAM_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAM_TOTAL", 4096)
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(data)
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAM_TOTAL", 32 * 1024 * 1024)
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAM_OBJECTS", 3)
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(data)
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAM_OBJECTS", 100_000)
    monkeypatch.setattr(ocr_search, "MAX_OBJECT_STREAMS", 0)
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(data)


def test_a_real_zip_bomb_is_refused_without_inflating_it_all():
    bomb = zlib.compress(b"0" * (64 * 1024 * 1024), 9)
    stream = (b"9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length %d >>\nstream\n" % len(bomb)
              + bomb + b"\nendstream\nendobj\n")
    with pytest.raises(OcrError, match="cannot be checked"):
        _pdf_page_count(_pdf(stream))


def test_the_page_limit_still_applies_to_pages_in_object_streams():
    many = [(10 + i, PAGE) for i in range(ocr_search.MAX_OCR_PAGES + 1)]
    with pytest.raises(OcrError, match="page count"):
        _pdf_page_count(_pdf(_objstm([(1, CATALOG), *many])))
