"""The Home overview can be folded to one summary line; the choice is kept in the settings on this device."""
from __future__ import annotations

from test_item_collections_bridge import api  # noqa: F401

from localvault.settings import AppSettings


def test_overview_collapsed_defaults_off_and_is_remembered(api, tmp_path):
    assert api.overview_get()["collapsed"] is False
    assert api.overview_collapsed_set(True) == {"ok": True, "collapsed": True}
    assert api.overview_get()["collapsed"] is True
    assert api._controller.settings.overview_collapsed is True
    api.vault_lock()
    assert api.overview_get()["collapsed"] is True  # also while locked
    assert api.overview_collapsed_set("yes")["error"]["code"] == "invalid"


def test_overview_collapsed_survives_a_restart(tmp_path):
    path = tmp_path / "settings.json"
    assert AppSettings().overview_collapsed is False
    AppSettings(overview_collapsed=True).save(path)
    assert AppSettings.load(path).overview_collapsed is True
