"""Copy once: after the one copy, revealing recovery codes or the password needs the master password."""
from __future__ import annotations

import pytest
from test_feature_pack_services import MASTER, _grace, env  # noqa: F401 - the shared fixture

from localvault.api.result import ApiError
from localvault.app.secrets import SecretService


def _copied_once(env):  # noqa: F811
    controller, port, extras, ref = env
    extras.recovery_codes_save(ref, ["code-1", "code-2"])
    controller.session.set_entry_access(ref["id"], {"copy": "once"})
    port.passwords = [MASTER]
    SecretService(controller, port).copy(ref, "password")
    _grace(controller)  # a recent check that Windows Hello or the grace would otherwise accept
    port.asked.clear()
    return controller, port, extras, ref


def test_recovery_codes_after_the_one_copy_need_the_master_password(env):  # noqa: F811
    controller, port, extras, ref = _copied_once(env)
    port.passwords = []  # cancelled
    with pytest.raises(ApiError):
        extras.recovery_codes(ref)
    assert port.asked == ["Confirm it's you to copy again."]
    port.passwords = [MASTER]
    assert extras.recovery_codes(ref)["codes"] == ["code-1", "code-2"]


def test_password_reveal_after_the_one_copy_needs_the_master_password(env):  # noqa: F811
    controller, port, _extras, ref = _copied_once(env)
    secrets = SecretService(controller, port)
    port.passwords = []
    with pytest.raises(ApiError):
        secrets.reveal_password(ref)
    assert port.asked == ["Confirm to reveal this password"]
    port.passwords = [MASTER]
    assert secrets.reveal_password(ref)["password"] == "pw-first-1234567"


def test_reveal_before_any_copy_still_accepts_the_grace(env):  # noqa: F811
    controller, port, extras, ref = env
    extras.recovery_codes_save(ref, ["code-1"])
    controller.session.set_entry_access(ref["id"], {"copy": "once"})
    _grace(controller)
    port.asked.clear()
    assert extras.recovery_codes(ref)["codes"] == ["code-1"]
    assert SecretService(controller, port).reveal_password(ref)["password"] == "pw-first-1234567"
    assert port.asked == []
