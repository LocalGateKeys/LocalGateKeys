"""Custom item icons: picture, brand logo or glyph per item, stored in preferences on this device only."""
from __future__ import annotations

import base64
import io

import pytest
from PIL import Image
from test_api_bridge import KDF, Bus, Ops, Sched

from localvault import licensing
from localvault.api.bridge import Api
from localvault.app.controller import WebController
from localvault.item_icon_choice import ItemIconError, logo_slugs, normalize_item_icon, read_map
from localvault.item_schema import new_item
from localvault.item_service import ItemService
from localvault.profiles import ProfileManager
from localvault.settings import AppSettings
from localvault.web.ui_port import WebUiPort

MASTER = "master password 12"


def _png(size=(40, 30), fmt="PNG", **kw) -> bytes:
    out = io.BytesIO()
    Image.new("RGBA", size, (200, 10, 10, 255)).save(out, format=fmt, **kw)
    return out.getvalue()


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    monkeypatch.setattr("localvault.app.controller.clear_master_unlock_requirement", lambda _pid: None)
    profiles = ProfileManager(tmp_path / "data")
    profiles.ensure_profile()
    controller = WebController(profiles=profiles, settings=AppSettings(idle_source="vault"), bus=Bus(),
                               scheduler=Sched(), create_kwargs={"kdf_overrides": KDF})
    api = Api(controller, WebUiPort(Bus(), timeout=1), Ops())
    assert api.vault_create(MASTER, MASTER)["ok"] is True
    return api


def _s(api):
    return api._controller.session


def _web(api):
    eid = _s(api).upsert_web(origin="https://bank.example", username="me", password="bank-password-1")
    return {"source": "credential", "id": eid, "kind": "web"}


def _note(api):
    iid = ItemService(_s(api))._append(new_item("note", "Router", {"body": "hello"}))
    return {"source": "typed", "id": iid, "kind": "note"}


def _record(api, ref):
    p = _s(api)._require_payload()
    rows = p["entries"] if ref["source"] == "credential" else p["items"]
    return dict(next(r for r in rows if r["id"] == ref["id"]))


# ------------------------------------------------------------------ normalise
def test_normalise_accepts_png_and_fits():
    out = normalize_item_icon(_png((256, 128)))
    img = Image.open(io.BytesIO(out))
    assert img.format == "PNG" and img.mode == "RGBA" and max(img.size) == 96


@pytest.mark.parametrize("data", [b"", b"garbage" * 10, b"x" * (64 * 1024 + 1)], ids=["empty", "garbage", "big"])
def test_normalise_rejects_garbage(data):
    with pytest.raises(ItemIconError):
        normalize_item_icon(data)


def test_normalise_rejects_jpeg_oversize_and_animated():
    out = io.BytesIO()
    Image.new("RGB", (20, 20)).save(out, format="JPEG")
    with pytest.raises(ItemIconError):
        normalize_item_icon(out.getvalue())
    with pytest.raises(ItemIconError):
        normalize_item_icon(_png((300, 20)))
    frames = [Image.new("RGBA", (10, 10), c) for c in ((255, 0, 0, 255), (0, 255, 0, 255))]
    anim = io.BytesIO()
    frames[0].save(anim, format="PNG", save_all=True, append_images=frames[1:])
    with pytest.raises(ItemIconError):
        normalize_item_icon(anim.getvalue())


# ------------------------------------------------------------------ bridge
@pytest.mark.parametrize("make", [_web, _note])
def test_roundtrip_every_choice(api, make):
    ref = make(api)
    before = _record(api, ref)
    assert api.item_icon_get(ref) == {"ok": True, "choice": None}
    res = api.item_icon_set(ref, {"type": "image", "data": base64.b64encode(_png()).decode()})
    assert res["ok"] is True and res["choice"]["type"] == "image"
    assert res["choice"]["url"].startswith("data:image/png;base64,")
    slug = sorted(logo_slugs())[0]
    assert api.item_icon_set(ref, {"type": "logo", "slug": slug})["choice"] == {"type": "logo", "slug": slug}
    assert api.item_icon_set(ref, {"type": "glyph", "name": "wifi"})["choice"] == {"type": "glyph", "name": "wifi"}
    assert api.item_icon_get(ref)["choice"] == {"type": "glyph", "name": "wifi"}
    assert api.item_icon_set(ref, None)["choice"] is None
    assert "item_icons" not in _s(api)._require_payload()["preferences"]
    after = _record(api, ref)
    assert after.get("updated_at") == before.get("updated_at") and after.get("revision") == before.get("revision")


def test_rejects_unknown_bad_and_missing(api):
    ref = _web(api)
    for choice in ({"type": "logo", "slug": "no-such-brand-x"}, {"type": "glyph", "name": "rocket"},
                   {"type": "emoji", "x": "y"}, {"type": "glyph", "name": "wifi", "extra": 1}, "wifi"):
        assert api.item_icon_set(ref, choice)["ok"] is False
    assert api.item_icon_set(ref, {"type": "image", "data": "not base64!"})["ok"] is False
    assert api.item_icon_set(ref, {"type": "image", "data": "A" * 90_001})["ok"] is False
    gone = {"source": "typed", "id": ref["id"], "kind": "note"}
    assert api.item_icon_get(gone)["ok"] is False
    assert api.item_icon_set({"source": "credential", "id": "nope", "kind": "web"}, None)["ok"] is False


def test_stale_ids_pruned_and_malformed_tolerated(api):
    ref = _web(api)
    prefs = _s(api)._require_payload().setdefault("preferences", {})
    prefs["item_icons"] = {"purged-id": {"glyph": "key"}, ref["id"]: {"glyph": "nope"}}
    assert api.item_icon_get(ref)["choice"] is None
    assert api.items_list()["ok"] is True
    api.item_icon_set(ref, {"type": "glyph", "name": "key"})
    assert set(prefs["item_icons"]) == {ref["id"]}
    prefs["item_icons"] = "broken"
    assert read_map(_s(api)._require_payload()) == {}
    assert api.item_icon_get(ref)["choice"] is None
    assert api.item_icon_set(ref, {"type": "glyph", "name": "key"})["ok"] is True


def test_home_rows(api):
    web, note = _web(api), _note(api)
    api.item_icon_set(web, {"type": "image", "data": base64.b64encode(_png()).decode()})
    api.item_icon_set(note, {"type": "glyph", "name": "note"})
    rows = {r["ref"]["id"]: r for r in api.items_list()["items"]}
    assert rows[web["id"]]["icon"].startswith("data:image/png;base64,") and rows[web["id"]]["icon_choice"] is None
    assert rows[note["id"]]["icon"] is None and rows[note["id"]]["icon_choice"] == {"type": "glyph", "name": "note"}


def test_picture_limit_is_300_and_logos_or_glyphs_still_work(api):
    from localvault.item_icon_choice import MAX_PICTURE_ICONS

    payload = _s(api)._require_payload()
    png = base64.b64encode(normalize_item_icon(_png())).decode()
    rows = [new_item("note", f"n{i}", {"body": ""}) for i in range(MAX_PICTURE_ICONS)]
    payload["items"].extend(rows)
    payload.setdefault("preferences", {})["item_icons"] = {r["id"]: {"png": png, "updated_at": 1} for r in rows}
    ref = _note(api)
    image = {"type": "image", "data": base64.b64encode(_png()).decode()}
    res = api.item_icon_set(ref, image)
    assert res["ok"] is False and res["error"]["code"] == "limit"
    assert res["error"]["message"] == "You can have up to 300 picture icons. Remove one, or choose a logo or symbol."
    assert api.item_icon_set(ref, {"type": "glyph", "name": "key"})["ok"] is True
    first = {"source": "typed", "id": rows[0]["id"], "kind": "note"}
    assert api.item_icon_set(first, image)["ok"] is True  # replacing a picture is not a new one
    assert api.item_icon_set(first, None)["ok"] is True
    assert api.item_icon_set(ref, image)["ok"] is True  # one freed: the 300th fits again
