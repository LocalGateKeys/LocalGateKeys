"""Custom item icons: a picture, a bundled brand logo or a built-in glyph, chosen per item.

Stored in ``payload["preferences"]["item_icons"]`` as
``{item id: {"png": b64 | "logo": slug | "glyph": name, "updated_at": int}}`` (a value without ``updated_at``,
written before icons synced, reads as ``updated_at`` 0).  Never part of an item record, so it never changes an
item's digest, revision, ``updated_at`` or history.  It syncs between this person's own devices as its own
``ic:<item id>`` state (``sync.vault_bridge_icons``; contract 2026-11-30), only with devices that read icon
states, and never to people a collection is shared with, phone backups or exports.

An icon belongs to a live item (in ``entries`` or ``items``): for an item in Recently deleted or gone it counts
as absent, and the next icon write (or sync apply) prunes it.  Reading is tolerant: anything malformed counts as
"no custom icon".  A well-formed logo or glyph this build does not know is kept (another device may know it) and
shows as the automatic icon.
"""
from __future__ import annotations

import base64
import binascii
import functools
import json
import time
from importlib import resources  # nosemgrep: python.lang.compatibility.python37.python37-compatibility-importlib2 -- Project requires Python 3.12 or newer.
from typing import Any

from .site_icon import IconDecodeError, normalize_site_icon
from .sync.vault_bridge_icons import choice_ok
from .sync.vault_bridge_types import _MAX_INT53, MAX_PICTURE_ICONS

MAX_ITEM_ICONS = 20_000
MAX_INPUT_BYTES = 64 * 1024
MAX_STORED_BYTES = 32 * 1024
GLYPHS = frozenset({"globe", "desktop", "note", "card", "person", "bookmark", "wifi", "key", "bank", "passkey",
                    "receipt", "shield", "repeat", "doc"})
_PREF_KEY = "item_icons"
_CHOICE_KEYS = ("png", "logo", "glyph")


class ItemIconError(ValueError):
    """A picture that is not acceptable."""


class UnknownChoice(ValueError):
    """An unknown logo, glyph or choice shape."""


class PictureLimit(ValueError):
    """This vault already has ``MAX_PICTURE_ICONS`` picture icons."""


@functools.lru_cache(maxsize=1)
def logo_slugs() -> frozenset[str]:
    try:
        raw = resources.files("localvault.assets").joinpath("site_logos.json").read_text(encoding="utf-8")
        logos = json.loads(raw).get("logos")
        return frozenset(str(k) for k in logos) if isinstance(logos, dict) else frozenset()
    except Exception:  # noqa: BLE001
        return frozenset()


def normalize_item_icon(data: bytes) -> bytes:
    """An untrusted picture as a small RGBA PNG (96x96, or 64x64 if that is still too big)."""
    if len(data) > MAX_INPUT_BYTES:
        raise ItemIconError("too large")
    for side in (96, 64):
        try:
            png = normalize_site_icon(data, max_side=side, reject_animated=True)
        except IconDecodeError as exc:
            raise ItemIconError(str(exc)) from None
        if len(png) <= MAX_STORED_BYTES:
            return png
    raise ItemIconError("too large after re-encoding")


def valid_value(value: Any) -> dict[str, Any] | None:
    """A stored value in its normal form (``updated_at`` filled in), or None when it is malformed."""
    if not isinstance(value, dict):
        return None
    keys = [k for k in _CHOICE_KEYS if k in value]
    if len(keys) != 1 or set(value) - {keys[0], "updated_at"}:
        return None
    at = value.get("updated_at", 0)
    if type(at) is not int or not 0 <= at <= _MAX_INT53 or not choice_ok(keys[0], value[keys[0]]):
        return None
    return {keys[0]: value[keys[0]], "updated_at": at}


def raw_map(payload: Any) -> dict[Any, Any]:
    """The stored icon map as it is (unchecked), ``{}`` when there is none or it is not a map."""
    prefs = payload.get("preferences") if isinstance(payload, dict) else None
    raw = prefs.get(_PREF_KEY) if isinstance(prefs, dict) else None
    return raw if isinstance(raw, dict) and len(raw) <= MAX_ITEM_ICONS else {}


def read_map(payload: Any) -> dict[str, dict[str, Any]]:
    """The stored icon map, keeping only well-formed entries (live items or not); never raises."""
    out: dict[str, dict[str, Any]] = {}
    for key, value in raw_map(payload).items():
        good = valid_value(value)
        if isinstance(key, str) and good is not None:
            out[key] = good
    return out


def live_ids(payload: Any) -> set[str]:
    """Ids of the live items and logins (``entries`` and ``items``; Recently deleted is not live)."""
    ids: set[str] = set()
    if not isinstance(payload, dict):
        return ids
    for name in ("entries", "items"):
        rows = payload.get(name)
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                ids.add(row["id"])
    return ids


def live_map(payload: Any) -> dict[str, dict[str, Any]]:
    """``read_map`` of the live items only: an icon of an item in Recently deleted or gone counts as absent."""
    live = live_ids(payload)
    return {k: v for k, v in read_map(payload).items() if k in live}


def store_map(payload: dict[str, Any], icons: dict[str, dict[str, Any]]) -> None:
    """Replace the stored map (removed when empty)."""
    prefs = payload.setdefault("preferences", {})
    if not isinstance(prefs, dict):
        raise ValueError("Vault preferences are malformed")
    if icons:
        prefs[_PREF_KEY] = {k: dict(icons[k]) for k in sorted(icons)}
    else:
        prefs.pop(_PREF_KEY, None)


def forget_icon(payload: Any, item_id: str) -> None:
    """Drop one item's icon without saving (the item moved to Recently deleted: restored, it is automatic)."""
    prefs = payload.get("preferences") if isinstance(payload, dict) else None
    icons = prefs.get(_PREF_KEY) if isinstance(prefs, dict) else None
    if isinstance(prefs, dict) and isinstance(icons, dict) and icons.pop(item_id, None) is not None and not icons:
        prefs.pop(_PREF_KEY, None)


def to_stored(choice: dict[str, Any] | None) -> dict[str, str] | None:
    """A page choice as the stored form, without ``updated_at``; raises ItemIconError / UnknownChoice."""
    if choice is None:
        return None
    kind = choice.get("type")
    if kind == "image" and set(choice) == {"type", "data"} and isinstance(choice["data"], str):
        try:
            data = base64.b64decode(choice["data"], validate=True)
        except (binascii.Error, ValueError):
            raise ItemIconError("not base64") from None
        return {"png": base64.b64encode(normalize_item_icon(data)).decode("ascii")}
    if kind == "logo" and set(choice) == {"type", "slug"} and choice["slug"] in logo_slugs():
        return {"logo": str(choice["slug"])}
    if kind == "glyph" and set(choice) == {"type", "name"} and choice["name"] in GLYPHS:
        return {"glyph": str(choice["name"])}
    raise UnknownChoice("unknown icon choice")


def write_choice(session: Any, item_id: str, stored: dict[str, str] | None, *, now: int | None = None) -> None:
    """Set or clear one item's icon, pruning icons of items that are not live, then save the vault.

    A new choice gets ``updated_at = max(now, previous updated_at + 1)`` so it is newer than whatever this
    device held for the item (sync keeps the newest).  A 301st picture raises ``PictureLimit``.
    """
    payload = session._require_payload()
    if not isinstance(payload.setdefault("preferences", {}), dict):
        raise ValueError("Vault preferences are malformed")
    current = live_map(payload)
    previous = read_map(payload).get(item_id)
    if stored is None:
        current.pop(item_id, None)
    else:
        if item_id not in current and len(current) >= MAX_ITEM_ICONS:
            raise ValueError("too many custom icons")
        if "png" in stored and "png" not in current.get(item_id, {}):
            if sum(1 for v in current.values() if "png" in v) >= MAX_PICTURE_ICONS:
                raise PictureLimit("too many picture icons")
        clock = int(time.time()) if now is None else now
        at = min(max(clock, previous["updated_at"] + 1 if previous else 0), _MAX_INT53)
        value = {**stored, "updated_at": at}
        if valid_value(value) != value:
            raise ValueError("icon choice is malformed")
        current[item_id] = value
    store_map(payload, current)
    session.save()


def to_view(stored: dict[str, Any] | None) -> dict[str, str] | None:
    """The stored form as the page sees it; a logo or glyph this build does not know is the automatic icon."""
    if not stored:
        return None
    if "png" in stored:
        return {"type": "image", "url": "data:image/png;base64," + stored["png"]}
    if "logo" in stored:
        return {"type": "logo", "slug": stored["logo"]} if stored["logo"] in logo_slugs() else None
    return {"type": "glyph", "name": stored["glyph"]} if stored.get("glyph") in GLYPHS else None
