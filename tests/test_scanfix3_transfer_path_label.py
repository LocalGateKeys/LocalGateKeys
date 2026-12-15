"""Transfer path errors name the path in the app language: the label is translated, not English."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from localvault import i18n
from localvault.app.transfer_controller import TransferController
from localvault.transfer import TransferError


@pytest.fixture(autouse=True)
def _german(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("LOCALGATEKEYS_LANG", raising=False)
    before = i18n.current()
    i18n.set_language("de")
    yield
    i18n.set_language(before)


def _controller() -> TransferController:
    controller = object.__new__(TransferController)
    controller.binding = SimpleNamespace(current=lambda: None)
    return controller


@pytest.mark.parametrize("path", [r"\\server\share\a.lgktransfer", "   "])
def test_export_destination_label_is_translated(path: str) -> None:
    with pytest.raises(TransferError) as caught:
        _controller().export(path, "transfer-pass")
    message = str(caught.value)
    assert message.startswith(i18n.t("transfer.transferDestination"))
    assert "Transfer" not in message and "must" not in message


@pytest.mark.parametrize("path", [r"\\server\share\a.lgktransfer", "   "])
def test_package_label_is_translated(path: str) -> None:
    with pytest.raises(TransferError) as caught:
        _controller().inspect_package(path)
    message = str(caught.value)
    assert message.startswith(i18n.t("transfer.transferPackage"))
    assert "Transfer" not in message and "must" not in message
