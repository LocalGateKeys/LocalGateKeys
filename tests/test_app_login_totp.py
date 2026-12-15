"""App logins carry an optional 2FA key (``payload.totp``), like a web login's record-level ``totp``."""
from __future__ import annotations

import json

import pytest
from test_app_typed import MASTER, env  # noqa: F401 - fixture
from test_cli_service import CLIENT, FakeHost

from localvault import cli_service
from localvault.api.result import ApiError
from localvault.app.home import HomeService
from localvault.app.secrets import SecretService
from localvault.export import export_json, item_to_record
from localvault.history import _protected_field
from localvault.item_history import _SECRET_PATHS
from localvault.item_schema import ItemSchemaError, validate_payload
from localvault.templates import BUILTIN_TEMPLATES
from localvault.vault import ProFeatureRequired, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
SECRET = "JBSWY3DPEHPK3PXP"
TOTP = {"secret": SECRET, "algorithm": "SHA1", "digits": 6, "period": 30}


def test_schema_accepts_omits_and_rejects_totp() -> None:
    assert validate_payload("app_login", {"app": "Steam", "totp": TOTP})["totp"] == TOTP
    # Missing or null: left out, so existing app logins normalise unchanged.
    assert "totp" not in validate_payload("app_login", {"app": "Steam"})
    assert "totp" not in validate_payload("app_login", {"app": "Steam", "totp": None})
    # The web entry rules: extra scalar keys and an empty secret are kept, bad types and ranges rejected.
    assert validate_payload("app_login", {"totp": {"secret": SECRET, "issuer": "Valve"}})["totp"]["issuer"] == "Valve"
    for bad in ({"secret": 5}, {"secret": SECRET, "digits": 5}, {"secret": SECRET, "digits": "6"},
                {"secret": SECRET, "period": 121}, {"secret": SECRET, "algorithm": 1}, "otpauth://totp/x",
                {"secret": SECRET, "nested": {"a": 1}}):
        with pytest.raises(ItemSchemaError):
            validate_payload("app_login", {"totp": bad})


def test_totp_is_a_protected_secret_of_app_login() -> None:
    assert _protected_field("app_login", "payload.totp")
    assert "payload.totp" in _SECRET_PATHS["app_login"]
    template = next(t for t in BUILTIN_TEMPLATES if t["id"] == "builtin.app-login")
    assert {"name": "totp", "label": "2FA setup key", "type": "text", "required": False, "secret": True} \
        in template["fields"]


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    session = create_vault(tmp_path / "vault.json", MASTER, kdf_overrides=KDF)
    session.item_limit = None
    yield session
    session.lock()


def test_redacted_and_pro_gated(vault) -> None:
    items = vault.items
    item_id = items.create_typed("app_login", "Game", {"app": "Steam", "totp": TOTP})
    assert items.get_item(item_id)["payload"].get("totp_present") is True
    assert "totp" not in items.get_item(item_id)["payload"]
    vault.pro_features = frozenset()  # the free plan
    with pytest.raises(ProFeatureRequired):
        items.create_typed("app_login", "Other", {"totp": TOTP})
    revision = items.get_item(item_id)["revision"]
    # Unchanged key (other edits) and removing it still save on the free plan; a new key does not.
    assert items.update_typed_item(item_id, payload={"username": "u", "totp": dict(TOTP)}, expected_revision=revision)
    with pytest.raises(ProFeatureRequired):
        items.update_typed_item(item_id, payload={"totp": {**TOTP, "secret": "GEZDGNBVGY3TQOJQ"}})
    assert items.update_typed_item(item_id, payload={"totp": None})
    assert "totp" not in items.get_item(item_id, include_protected=True)["payload"]
    assert items.create_typed("app_login", "No key", {"app": "x"})


def test_export_carries_otpauth(vault, tmp_path) -> None:
    item_id = vault.items.create_typed("app_login", "Game", {"app": "Steam", "username": "p1", "password": "pw",
                                                             "totp": TOTP})
    record = item_to_record(vault.items.get_item(item_id, include_protected=True))
    assert record.kind == "login" and record.username == "p1" and record.password == "pw"
    assert record.totp_uri == f"otpauth://totp/Game?secret={SECRET}"
    summary = export_json(vault, tmp_path / "out.json", include_totp=True)
    assert summary.totp_count == 1
    game = next(i for i in json.loads((tmp_path / "out.json").read_text("utf-8"))["items"] if i["name"] == "Game")
    assert game["login"]["totp"].startswith("otpauth://totp/") and game["login"]["password"] == "pw"
    export_json(vault, tmp_path / "plain.json", include_totp=False)
    assert SECRET not in (tmp_path / "plain.json").read_text("utf-8")


def test_typed_editor_detail_codes_and_copy(env) -> None:  # noqa: F811
    typed, controller, port = env
    controller.session.item_limit = None
    saved = typed.save(None, "app_login", {"title": "Game", "values": {"app": "Steam", "username": "p1"},
                                           "protected": {"password": "pw", "totp": "jbsw y3dp ehpk 3pxp"}})
    ref = saved["ref"]
    stored = controller.session.item_service.get_item(ref["id"], include_protected=True)["payload"]["totp"]
    assert stored == TOTP
    detail = typed.detail(ref)
    assert detail["has_totp"] is True and all(f["name"] != "totp" for f in detail["fields"])
    assert SECRET not in json.dumps(detail)
    assert typed.open_edit(ref)["protected_present"]["totp"] is True
    with pytest.raises(ApiError):
        typed.reveal(ref, "totp")  # the key itself is never released as text
    secrets = SecretService(controller, port)
    code = secrets.totp(ref)
    assert len(code["code"].replace(" ", "")) == 6
    secrets.copy(ref, "totp")
    assert controller.clipboard.value.isdigit() and len(controller.clipboard.value) == 6
    codes = HomeService(controller).codes()["codes"]
    row = next(c for c in codes if c["ref"]["id"] == ref["id"])
    assert row["title"] == "Game" and row["ref"]["source"] == "typed" and "code" in row
    assert SECRET not in json.dumps(codes)
    # An otpauth:// link keeps its settings; a bad key is refused; clearing removes it.
    revision = controller.session.item_service.get_item(ref["id"])["revision"]
    typed.save(ref, "app_login", {"title": "Game", "revision": revision, "values": {"app": "Steam"},
                                  "protected": {"totp": f"otpauth://totp/Valve:p1?secret={SECRET}&digits=8&period=60"}})
    stored = controller.session.item_service.get_item(ref["id"], include_protected=True)["payload"]["totp"]
    assert stored["digits"] == 8 and stored["period"] == 60
    revision = controller.session.item_service.get_item(ref["id"])["revision"]
    with pytest.raises(ApiError) as bad:
        typed.save(ref, "app_login", {"title": "Game", "revision": revision, "protected": {"totp": "!!!"}})
    assert bad.value.code == "invalid"
    typed.save(ref, "app_login", {"title": "Game", "revision": revision, "clear": ["totp"]})
    assert "totp" not in controller.session.item_service.get_item(ref["id"], include_protected=True)["payload"]
    assert typed.detail(ref)["has_totp"] is False


def test_typed_editor_free_plan_shows_upgrade(env) -> None:  # noqa: F811
    typed, controller, port = env
    controller.session.item_limit = None
    controller.session.pro_features = frozenset()
    with pytest.raises(ApiError) as refused:
        typed.save(None, "app_login", {"title": "Game", "protected": {"totp": SECRET}})
    assert refused.value.code == "pro_required" and port.upgrades


def test_cli_totp_reads_app_login(monkeypatch) -> None:
    monkeypatch.setattr(cli_service, "generate_totp", lambda secret, **kw: ("654321", 11))
    host = FakeHost(allowed=("game",))
    host._session.item_service.items.append(
        {"id": "game", "kind": "app_login", "title": "Game", "payload": {"app": "Steam", "totp": dict(TOTP)}})
    service = cli_service.CliService(host, deadline=5.0, now=lambda: 1_700_000_000)
    assert service.dispatch({"action": "totp", "ref": "Game"}, CLIENT) == {"ok": True, "code": "654321",
                                                                         "seconds_left": 11}
    assert service.dispatch({"action": "read", "ref": "lgk://game/totp"}, CLIENT) == {"ok": True, "value": "654321"}
