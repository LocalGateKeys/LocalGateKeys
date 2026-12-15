"""Attachments: garbage collection never removes the sidecar of a document that is being created or replaced."""
from __future__ import annotations

import threading

from localvault.attachments import AttachmentStore
from localvault.item_service import ItemService
from localvault.vault import create_vault

MASTER = "Demo-only-master-attachments!"
KDF = {"memory_cost_kib": 8192, "time_cost": 1, "parallelism": 1}


def test_stores_of_one_session_share_one_lock(tmp_path) -> None:
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    try:
        assert AttachmentStore(session)._lock is AttachmentStore(session)._lock is session._state_lock
    finally:
        session.lock()


def _source(tmp_path, data: bytes = b"%PDF-1.7 synthetic"):
    path = tmp_path / "source" / "receipt.pdf"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    return path


def _race(session, monkeypatch, cls, method: str, action) -> list:
    """Run *action* while a garbage collection starts on another thread at *cls.method* (the item save)."""
    original = getattr(cls, method)
    entered, collected = threading.Event(), threading.Event()
    removed: list = []

    def collect() -> None:
        removed.extend(AttachmentStore(session).garbage_collect())
        collected.set()

    def paused(self, *args, **kwargs):
        entered.set()
        worker = threading.Thread(target=collect, daemon=True)
        worker.start()
        # Without the shared lock the collection finishes here, before the item that references the
        # new sidecar is saved.
        collected.wait(0.5)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(cls, method, paused)
    result = action()
    assert entered.is_set()
    assert collected.wait(5)
    monkeypatch.undo()
    return [result, removed]


def test_collection_during_create_keeps_the_new_document(tmp_path, monkeypatch) -> None:
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    try:
        item_id, removed = _race(session, monkeypatch, ItemService, "_append",
                                 lambda: session.documents.create(_source(tmp_path), title="Receipt"))
        assert removed == []
        attachment_id = session.item_service.get_item(item_id)["payload"]["attachment_id"]
        assert AttachmentStore(session).read_bytes(attachment_id) == b"%PDF-1.7 synthetic"
    finally:
        session.lock()


def test_collection_during_replace_keeps_the_new_sidecar(tmp_path, monkeypatch) -> None:
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    try:
        item_id = session.documents.create(_source(tmp_path), title="Receipt")
        old_id = session.item_service.get_item(item_id)["payload"]["attachment_id"]
        replacement = tmp_path / "source" / "new.pdf"
        replacement.write_bytes(b"%PDF-1.7 replaced")
        service = type(session.item_service)
        new_id, _removed = _race(session, monkeypatch, service, "update_typed_item",
                                 lambda: session.documents.replace(item_id, replacement))
        assert session.item_service.get_item(item_id)["payload"]["attachment_id"] == new_id != old_id
        assert AttachmentStore(session).read_bytes(new_id) == b"%PDF-1.7 replaced"
    finally:
        session.lock()
