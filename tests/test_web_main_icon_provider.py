"""The window's item-icon provider (t-py-a-22): built through ``web.main.build_icon_provider``."""
from __future__ import annotations

from types import SimpleNamespace

from localvault.app.icons import IconProvider
from localvault.web.main import build_icon_provider


class _Bus:
    def __init__(self) -> None:
        self.events: list[str] = []

    def emit(self, name, detail) -> None:
        self.events.append(name)


class _Provider:
    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.cleared = 0

    def clear(self) -> None:
        self.cleared += 1


def _controller(**settings):
    return SimpleNamespace(settings=SimpleNamespace(**settings), on_lock=[])


def test_switches_are_read_from_the_current_settings_at_each_use():
    controller, bus = _controller(strict_offline_mode=True, website_icons=False), _Bus()
    icons = build_icon_provider(controller, bus, factory=_Provider)
    offline, website = icons.kwargs["offline"], icons.kwargs["website_icons"]
    assert offline() is True and website() is False
    controller.settings = SimpleNamespace(strict_offline_mode=False, website_icons=True)  # a settings change
    assert offline() is False and website() is True
    icons.kwargs["on_ready"]()
    assert bus.events == ["items.changed"]


def test_missing_or_odd_values_fail_closed():
    icons = build_icon_provider(_controller(), _Bus(), factory=_Provider)
    assert icons.kwargs["offline"]() is True and icons.kwargs["website_icons"]() is False
    icons = build_icon_provider(_controller(strict_offline_mode=None, website_icons="yes"), _Bus(), factory=_Provider)
    assert icons.kwargs["offline"]() is True and icons.kwargs["website_icons"]() is False


def test_icons_are_dropped_at_lock():
    controller = _controller(strict_offline_mode=True, website_icons=False)
    icons = build_icon_provider(controller, _Bus(), factory=_Provider)
    for hook in controller.on_lock:
        hook()
    assert icons.cleared == 1


def test_default_factory_is_the_real_provider():
    controller = _controller(strict_offline_mode=True, website_icons=False)
    icons = build_icon_provider(controller, _Bus())
    assert isinstance(icons, IconProvider)
    assert controller.on_lock == [icons.clear]
