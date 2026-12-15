"""Export: a file name given a new suffix never silently replaces an existing file of that name."""
from __future__ import annotations

import pytest
from test_app_import_export import MASTER, env  # noqa: F401 - the shared fixture

from localvault.api.result import ApiError


def _login(env):  # noqa: F811
    env.controller.session.create_web_login(urls=[{"url": "https://a.test", "match": "exact_origin"}],
                                            username="a", password="pw-123456789012", label="A")


def test_a_rewritten_suffix_does_not_replace_an_existing_file(env):  # noqa: F811
    _login(env)
    existing = env.tmp / "out.csv"
    existing.write_text("keep me", encoding="utf-8")
    env.dialogs.save_path = env.tmp / "out"  # the dialog asked about "out", not "out.csv"
    env.port.passwords = [MASTER]
    with pytest.raises(ApiError) as refused:
        env.exports.export("csv", False, "", "")
    assert refused.value.code == "export_failed"
    assert existing.read_text(encoding="utf-8") == "keep me"


def test_the_name_the_dialog_confirmed_is_replaced(env):  # noqa: F811
    _login(env)
    existing = env.tmp / "out.csv"
    existing.write_text("old export", encoding="utf-8")
    env.dialogs.save_path = existing  # the dialog already asked before replacing it
    env.port.passwords = [MASTER]
    env.exports.export("csv", False, "", "")
    assert "pw-123456789012" in existing.read_text(encoding="utf-8")
