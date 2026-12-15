"""The Wi-Fi address follower reads the controller's current settings, not the object it was built with."""
from __future__ import annotations

import threading
from dataclasses import replace
from types import SimpleNamespace

from localvault.settings import AppSettings


def _moved_snapshot():
    from localvault.sync.lan_interfaces import Interface, NetworkSnapshot

    return NetworkSnapshot(interfaces=(Interface("Wi-Fi", ("192.168.1.23",)),), primary="192.168.1.23")


def _factory_endpoint(monkeypatch, controller):
    """Builds the real service factory with fake transports and returns the LAN endpoint callable."""
    from localvault.app import sync as app_sync
    from localvault.sync import service as sync_service

    captured: dict = {}
    monkeypatch.setattr(app_sync, "_announcer", lambda: None)
    monkeypatch.setattr(app_sync, "_browser", lambda: None)
    monkeypatch.setattr(sync_service, "FolderAdapter", lambda **kw: object())
    monkeypatch.setattr(sync_service, "LanAdapter", lambda **kw: captured.update(kw) or object())
    monkeypatch.setattr(sync_service, "ThreadScheduler", lambda: object())
    monkeypatch.setattr(sync_service, "SyncService", lambda *a, **kw: SimpleNamespace())
    monkeypatch.setattr("localvault.sync.install.load_or_create_install_id", lambda: "install-1")
    service = app_sync._default_factory(controller, lambda *a: None)
    return captured["endpoint"], service.address_follower


def _controller(settings):
    guard = SimpleNamespace(lease=lambda: 1, require=lambda lease: None)
    return SimpleNamespace(settings=settings, session=object(), guard=guard, vault_lock=threading.RLock())


def test_listener_sees_wifi_turned_off_after_settings_were_replaced(monkeypatch):
    from localvault.app.sync import SyncWebService

    controller = _controller(AppSettings(sync_lan_endpoint="192.168.1.10:47821"))
    endpoint, follower = _factory_endpoint(monkeypatch, controller)
    follower._probe = lambda: None  # no adapter probe in tests: the stored address is kept
    assert endpoint() is not None
    controller.settings = replace(controller.settings, clipboard_clear_seconds=45)  # like SettingsService.apply
    fake_web = SimpleNamespace(_controller=controller, service=None, view=lambda: {})
    SyncWebService._save_endpoint(fake_web, "")  # wifi_disable
    assert endpoint() is None


def test_follower_save_keeps_a_setting_changed_after_it_was_built():
    from localvault.app.sync import AddressFollower

    controller = SimpleNamespace(settings=AppSettings(sync_lan_endpoint="192.168.1.10:47821",
                                                      strict_offline_mode=True, clipboard_clear_seconds=30))
    follower = AddressFollower(lambda: controller.settings, probe=_moved_snapshot)
    controller.settings = replace(controller.settings, strict_offline_mode=False, clipboard_clear_seconds=90)
    assert follower() == "192.168.1.23:47821"
    assert controller.settings.sync_lan_endpoint == "192.168.1.23:47821"  # the current object learns the move
    saved = AppSettings.load()
    assert saved.sync_lan_endpoint == "192.168.1.23:47821"
    assert saved.strict_offline_mode is False and saved.clipboard_clear_seconds == 90  # not reverted


def test_the_app_factory_gives_the_follower_the_current_settings(monkeypatch):
    controller = _controller(AppSettings(sync_lan_endpoint="192.168.1.10:47821", clipboard_clear_seconds=30))
    _endpoint, follower = _factory_endpoint(monkeypatch, controller)
    controller.settings = replace(controller.settings, clipboard_clear_seconds=90)
    follower._probe = _moved_snapshot
    assert follower() == "192.168.1.23:47821"
    saved = AppSettings.load()
    assert saved.clipboard_clear_seconds == 90 and saved.sync_lan_endpoint == "192.168.1.23:47821"
