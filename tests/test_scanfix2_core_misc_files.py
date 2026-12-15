"""Small file races and checks: the noted shared-file list, the unlock-time restore test, the OCR PDF gate."""
from __future__ import annotations

import contextlib
from pathlib import Path

import pytest

from localvault import file_lock, restore_test, share_open


def _file(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.write_text("{}", encoding="utf-8")
    return path


def test_note_and_take_hold_the_cross_process_lock(tmp_path, monkeypatch):
    held: list[Path] = []
    original = file_lock.exclusive_writer

    @contextlib.contextmanager
    def watching(path):
        with original(path):
            held.append(Path(path))
            yield

    monkeypatch.setattr(file_lock, "exclusive_writer", watching)
    shared = _file(tmp_path, "a.lgkshare")
    share_open.note(shared)
    assert share_open.take() == [shared]
    assert held == [share_open._pending_path()] * 2


def test_each_write_uses_its_own_temporary_name(tmp_path, monkeypatch):
    names: list[str] = []
    original = share_open.os.replace

    def replace(src, dst):
        names.append(str(src))
        return original(src, dst)

    monkeypatch.setattr(share_open.os, "replace", replace)
    share_open.note(_file(tmp_path, "a.lgkshare"))
    share_open.note(_file(tmp_path, "b.lgkshare"))
    assert len(names) == 2 and names[0] != names[1]
    assert not [p for p in share_open._pending_path().parent.iterdir() if p.name.endswith(".tmp")]


def test_note_still_works_when_the_lock_is_busy(tmp_path, monkeypatch):
    @contextlib.contextmanager
    def busy(path):
        raise OSError(13, "busy")
        yield  # pragma: no cover

    monkeypatch.setattr(file_lock, "exclusive_writer", busy)
    shared = _file(tmp_path, "a.lgkshare")
    share_open.note(shared)
    assert share_open.take() == [shared]


def test_restore_test_skips_a_backup_removed_after_it_was_read(tmp_path):
    gone = tmp_path / "vault.backup-1.json"

    class Session:
        def check_rolling_backup(self):
            return gone, 3

    state = tmp_path / "restore-test.json"
    assert restore_test.run_at_unlock(Session(), state, 2_000_000_000, enabled=True) is None
    assert not state.exists()


@pytest.mark.parametrize("body", [b"/Type /Page /J#61vaScript (x)", b"/Type /Page /Open#41ction 1 0 R",
                                  b"/Type /ObjStm /N 3", b"/Type /Page /AcroForm << /XFA 5 0 R >>"])
def test_ocr_pdf_gate_refuses_what_a_byte_scan_cannot_see(body):
    from localvault import ocr_search

    with pytest.raises(ocr_search.OcrError):
        ocr_search._pdf_page_count(b"%PDF-1.7\n" + body + b"\n%%EOF")


def test_ocr_pdf_gate_still_counts_a_plain_page():
    from localvault import ocr_search

    assert ocr_search._pdf_page_count(b"%PDF-1.4\n1 0 obj << /Type /Page /MediaBox [0 0 10 10] >>\n%%EOF") == 1
