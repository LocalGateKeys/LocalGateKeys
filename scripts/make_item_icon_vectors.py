"""Write the custom item icon vectors in ``tests/vectors/item_icons`` (contract 2026-11-30 I7).

Every verdict comes from the real desktop code (``localvault.sync.vault_bridge``, ``attachment_flow``,
``lan_sync``); only randomness is fixed.  LGKCore (Swift) and lgk-core (Kotlin) read the same files.

* ``states.json``: valid icon states with wrappers and digests, malformed ones with the reason
  ``check_remote_state`` gives (``bad-remote`` / ``update-needed``), a tombstone, a conflict copy, and id
  classification cases.
* ``capability.json``: a signed ``.lgkicon`` capability file (view counter 2) of device A for a fixed key, and
  LAN ``features`` messages with and without ``icons``.
* ``picture.json``: PNG header acceptance cases on raw bytes.

Usage (from the repo root, PYTHONPATH=src)::

    python scripts/make_item_icon_vectors.py [OUT_DIR]
"""

# ruff: noqa: S101

from __future__ import annotations

import base64
import copy
import hashlib
import json
import struct
import sys
import tempfile
import zlib
from pathlib import Path

from localvault.item_icon_choice import GLYPHS, logo_slugs
from localvault.sync import attachment_flow, lan_sync, vault_bridge
from localvault.sync import group as grp
from localvault.sync.engine import ItemState, conflict_copy_id
from localvault.sync.pairing import DeviceIdentity

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests/vectors/item_icons"
NOW = 1_800_000_000
ITEM = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
OTHER = "22222222-2222-4222-8222-222222222222"
VV = {"a1111111-0000-4000-8000-00000000000a": 1}
SIG = b"\x89PNG\r\n\x1a\n"


def stream(label: str, count: int) -> bytes:
    out = b""
    i = 0
    while len(out) < count:
        out += hashlib.sha256(f"item-icons|{label}|{i}".encode()).digest()
        i += 1
    return out[:count]


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def png(width: int, height: int) -> bytes:
    """A real RGBA PNG (deflate level 0, so the bytes never depend on the zlib build) of a solid colour."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    rows = b"".join(b"\x00" + b"\x1f\x6f\xd0\xff" * width for _ in range(height))
    return SIG + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(rows, 0)) + chunk(b"IEND", b"")


def header(width: int, height: int) -> bytes:
    """Signature and IHDR chunk only (33 bytes): enough for the I1 checks."""
    return SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))


def padded(size: int) -> bytes:
    """A 16 x 16 header followed by filler bytes up to *size* (the I1 checks never read past byte 24)."""
    head = header(16, 16)
    return head + stream(f"pad-{size}", size - len(head))


def state(sid: str, wrapper: object) -> ItemState:
    return ItemState(sid, VV, False, None, wrapper)


def verdict(sid: str, wrapper: object) -> str:
    return vault_bridge.check_remote_state(state(sid, wrapper)) or "ok"


def record(choice: dict, *, item: str = ITEM, at: int = NOW) -> dict:
    return {"kind": "icon", "item_id": item, "updated_at": at, **choice}


def wrap(rec: dict, *, schema: int = 1, rank: object = None) -> dict:
    return {"ns": "icon", "schema": schema, "updated_at": rec.get("updated_at") if rank is None else rank,
            "record": rec}


def states_doc() -> dict:
    picture = b64(png(2, 2))
    assert len(picture) % 4 == 0 and picture.endswith("="), "the picture needs base64 padding for the cases below"
    known = sorted(logo_slugs())[0]
    unknown_logo = "zzlogo2099"
    assert unknown_logo not in logo_slugs()
    valid_choices = [
        ("png", {"png": picture}),
        ("known_logo", {"logo": known}),
        ("unknown_logo", {"logo": unknown_logo}),
        ("glyph", {"glyph": "key"}),
        ("unknown_glyph", {"glyph": "future_symbol"}),
        ("updated_at_zero", {"glyph": "globe"}),
        ("updated_at_max", {"logo": "github"}),
    ]
    valid = []
    for name, choice in valid_choices:
        at = 0 if name == "updated_at_zero" else 2**53 - 1 if name == "updated_at_max" else NOW
        rec = record(choice, at=at)
        sid = "ic:" + ITEM
        w = vault_bridge.icon_wrapper(vault_bridge.check_icon_record(sid, rec))
        assert w == wrap(rec)
        assert vault_bridge._unwrap(state(sid, w), is_copy=False) == ("icon", rec)
        assert verdict(sid, w) == "ok", name
        valid.append({"name": name, "id": sid, "wrapper": w, "digest": vault_bridge.wrapper_digest(w)})

    sid = "ic:" + ITEM
    base = record({"glyph": "key"})
    # A non-canonical encoding of the same bytes: set the unused low bits of the last data character.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    pad = len(picture) - len(picture.rstrip("="))
    last = picture[-pad - 1]
    noncanon = picture[:-pad - 1] + alphabet[alphabet.index(last) | (1 if pad == 1 else 0b1111)] + picture[-pad:]
    assert base64.b64decode(noncanon) == base64.b64decode(picture) and noncanon != picture
    bad_png_sig = b64(b"\x89PNX\r\n\x1a\n" + png(2, 2)[8:])
    cases: list[tuple[str, str, object, str]] = [
        ("record_not_object", sid, wrap(base) | {"record": ["key"]}, "bad-remote"),
        ("record_extra_key", sid, wrap({**base, "title": "x"}), "bad-remote"),
        ("record_two_choices", sid, wrap({**base, "logo": "github"}), "bad-remote"),
        ("record_no_choice", sid, wrap({k: v for k, v in base.items() if k != "glyph"}), "bad-remote"),
        ("record_wrong_kind", sid, wrap({**base, "kind": "membership"}), "bad-remote"),
        ("record_item_id_mismatch", "ic:" + OTHER, wrap(base), "bad-remote"),
        ("record_item_id_uppercase", "ic:" + ITEM.upper(), wrap({**base, "item_id": ITEM.upper()}), "bad-remote"),
        ("record_item_id_not_uuid", "ic:not-a-uuid", wrap({**base, "item_id": "not-a-uuid"}), "bad-remote"),
        ("state_id_without_prefix", ITEM, wrap(base), "bad-remote"),
        ("updated_at_negative", sid, wrap({**base, "updated_at": -1}), "bad-remote"),
        ("updated_at_too_big", sid, wrap({**base, "updated_at": 2**53}), "bad-remote"),
        ("updated_at_bool", sid, wrap({**base, "updated_at": True}, rank=True), "bad-remote"),
        ("updated_at_string", sid, wrap({**base, "updated_at": "1800000000"}), "bad-remote"),
        ("wrapper_rank_mismatch", sid, wrap(base, rank=NOW - 1), "bad-remote"),
        ("wrapper_extra_key", sid, wrap(base) | {"extra": 1}, "bad-remote"),
        ("wrapper_copy_id_on_plain_state", sid, wrap(base) | {"id": sid}, "bad-remote"),
        ("wrapper_missing_record", sid, {k: v for k, v in wrap(base).items() if k != "record"}, "bad-remote"),
        ("schema_0", sid, wrap(base, schema=0), "bad-remote"),
        ("schema_string", sid, wrap(base) | {"schema": "1"}, "bad-remote"),
        ("schema_2_is_update_needed", sid, wrap(base, schema=2), "update-needed"),
        ("schema_2_with_unknown_record_is_update_needed", sid,
         {"ns": "icon", "schema": 2, "updated_at": NOW, "record": {"kind": "icon", "future": True}}, "update-needed"),
        ("png_not_base64", sid, wrap(record({"png": "!!!!"})), "bad-remote"),
        ("png_with_newline", sid, wrap(record({"png": picture[:40] + "\n" + picture[40:]})), "bad-remote"),
        ("png_without_padding", sid, wrap(record({"png": picture.rstrip("=")})), "bad-remote"),
        ("png_noncanonical_bits", sid, wrap(record({"png": noncanon})), "bad-remote"),
        ("png_urlsafe_alphabet", sid, wrap(record({"png": b64(bytes([0xFB]) * 30 + png(2, 2)).replace("+", "-")
                                                                 .replace("/", "_")})), "bad-remote"),
        ("png_empty", sid, wrap(record({"png": ""})), "bad-remote"),
        ("png_bad_signature", sid, wrap(record({"png": bad_png_sig})), "bad-remote"),
        ("png_width_zero", sid, wrap(record({"png": b64(header(0, 16))})), "bad-remote"),
        ("png_height_257", sid, wrap(record({"png": b64(header(16, 257))})), "bad-remote"),
        ("png_too_big", sid, wrap(record({"png": b64(padded(32769))})), "bad-remote"),
        ("png_not_string", sid, wrap(record({"png": 5})), "bad-remote"),
        ("logo_uppercase", sid, wrap(record({"logo": "GitHub"})), "bad-remote"),
        ("logo_dash", sid, wrap(record({"logo": "my-logo"})), "bad-remote"),
        ("logo_underscore", sid, wrap(record({"logo": "my_logo"})), "bad-remote"),
        ("logo_empty", sid, wrap(record({"logo": ""})), "bad-remote"),
        ("logo_too_long", sid, wrap(record({"logo": "a" * 65})), "bad-remote"),
        ("logo_trailing_newline", sid, wrap(record({"logo": "github\n"})), "bad-remote"),
        ("logo_non_ascii_digit", sid, wrap(record({"logo": "github٣"})), "bad-remote"),
        ("logo_null", sid, wrap(record({"logo": None})), "bad-remote"),
        ("glyph_digit", sid, wrap(record({"glyph": "key2"})), "bad-remote"),
        ("glyph_uppercase", sid, wrap(record({"glyph": "Key"})), "bad-remote"),
        ("glyph_too_long", sid, wrap(record({"glyph": "a" * 33})), "bad-remote"),
        ("glyph_empty", sid, wrap(record({"glyph": ""})), "bad-remote"),
        ("glyph_number", sid, wrap(record({"glyph": 3})), "bad-remote"),
    ]
    malformed = []
    for name, cid, w, reason in cases:
        got = verdict(cid, w)
        assert got == reason, (name, got, reason)
        malformed.append({"name": name, "id": cid, "wrapper": w, "reason": reason})
    long_logo = record({"logo": "a" * 64})
    long_glyph = record({"glyph": "a_" * 16})
    for name, rec in (("logo_64_chars", long_logo), ("glyph_32_chars", long_glyph)):
        w = wrap(rec)
        assert verdict(sid, w) == "ok"
        valid.append({"name": name, "id": sid, "wrapper": w, "digest": vault_bridge.wrapper_digest(w)})

    copy_wrapper = copy.deepcopy(valid[3]["wrapper"])
    copy_id = conflict_copy_id(sid, hashlib.sha256(grp.canonical_json(copy_wrapper)).hexdigest())
    copy_wrapper["id"] = copy_id
    assert vault_bridge._unwrap(state(copy_id, copy_wrapper), is_copy=True)[0] == "icon"

    ids = []
    for value in ("ic:" + ITEM, "ic:" + ITEM.upper(), "ic:", "ic:x", "cm:" + ITEM, "col:" + ITEM, ITEM, "icon:" + ITEM,
                  "IC:" + ITEM, "xic:" + ITEM, "heir:plan"):
        ids.append({"id": value, "icon_state_id": vault_bridge.is_icon_state_id(value),
                    "reserved": vault_bridge._is_reserved_id(value)})
    return {
        "comment": [
            "Custom item icon states (docs/superpowers/specs/2026-11-30-custom-item-icons.md I1), written by "
            "scripts/make_item_icon_vectors.py from the desktop code.",
            "valid[]: {name, id, wrapper, digest}. Each wrapper must be accepted as is; digest is sha256 hex of the "
            "canonical JSON of the wrapper (the engine digest). A logo or glyph name this build does not know "
            "(unknown_logo, unknown_glyph) is VALID: store it, sync it on unchanged, draw the automatic icon.",
            "malformed[]: {name, id, wrapper, reason}. reason is what checking the remote upsert of that state "
            "(state id = id, live, vv irrelevant) must give: 'bad-remote' or 'update-needed'. The wrapper schema is "
            "read first: an int schema > 1 is update-needed whatever else is wrong.",
            "png rule: the text must be canonical standard base64 (A-Z a-z 0-9 + /, '=' padding, no whitespace, "
            "and base64(decode(text)) == text, so unused low bits are zero), at most 43692 characters; the decoded "
            "bytes are 24..32768 long, start with 89 50 4E 47 0D 0A 1A 0A, and the big-endian uint32 at byte "
            "offsets 16 (width) and 20 (height) are each 1..256. No image decoder is involved (see picture.json).",
            "logo must match ^[a-z0-9]{1,64}$ and glyph ^[a-z_]{1,32}$ as a WHOLE string (ASCII only; beware "
            "regex '$' accepting a trailing newline, and \\d matching non-ASCII digits).",
            "updated_at is a JSON integer 0..2^53-1 (not a bool, not a string); the wrapper updated_at must be the "
            "same integer as the record's.",
            "tombstone: how clearing a custom icon (back to the automatic icon) travels: a deleted state, no item.",
            "conflict_copy: a conflict copy of an icon state (ns 'icon' under a non-'ic:' id, carrying 'id'); "
            "apply drops it without a word (no issue, no write).",
            "ids[]: {id, icon_state_id, reserved}. icon_state_id: the id starts with 'ic:' (icon state space). "
            "reserved: no entry or item may use the id (licence 'lic:', 'heir:plan', collection 'col:'/'cm:'/'csl:' "
            "and icon 'ic:' ids); reserved ids never show in lists, AutoFill, exports, share views or backups.",
        ],
        "ns": "icon", "schema": 1, "prefix": vault_bridge.ICON_ID_PREFIX,
        "glyphs": sorted(GLYPHS), "max_picture_icons": vault_bridge.MAX_PICTURE_ICONS,
        "valid": valid, "malformed": malformed,
        "tombstone": {"id": sid, "deleted": True, "deleted_at": NOW, "item": None},
        "conflict_copy": {"id": copy_id, "wrapper": copy_wrapper, "expected": "dropped"},
        "ids": ids,
    }


def identity(who: str) -> DeviceIdentity:
    devices = json.loads((ROOT / "tests/vectors/sync/identities.json").read_text(encoding="utf-8"))["devices"]
    return DeviceIdentity.from_protected_dict(devices[who]["private"])


class _Nonces:
    def __init__(self, label: str) -> None:
        self.data, self.pos = stream(label, 12 * 4), 0

    def take(self, n: int) -> bytes:
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out


def capability_doc() -> dict:
    a = identity("A")
    gk = grp.GroupKey("7c2e9b41-3d5a-4f80-9e16-b0a4c8d2f357", 3, stream("capability-key", 32))
    nonces = _Nonces("capability-nonces")
    icon = grp.encode_view(gk, a.device_id, attachment_flow.CAP_COUNTERS["icons"], (), NOW, nonce_source=nonces.take)
    col = grp.encode_view(gk, a.device_id, attachment_flow.CAP_COUNTERS["collections"], (), NOW,
                          nonce_source=nonces.take)
    icon_sig, col_sig = grp.sign_view(icon, a.signing_key), grp.sign_view(col, a.signing_key)
    signer = b64(a.signing_public_key)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / attachment_flow.BLOBS_DIR_NAME
        folder.mkdir()
        assert not attachment_flow.icons_capable(Path(tmp), gk, a.device_id, signer)
        (folder / f"{a.device_id}.lgkicon").write_bytes(icon)
        (folder / f"{a.device_id}.lgkicon.lgksig").write_bytes(icon_sig)
        assert attachment_flow.icons_capable(Path(tmp), gk, a.device_id, signer)
        # The .lgkcol file (counter 1) copied under the icon name does not count.
        (folder / f"{a.device_id}.lgkicon").write_bytes(col)
        (folder / f"{a.device_id}.lgkicon.lgksig").write_bytes(col_sig)
        assert not attachment_flow.icons_capable(Path(tmp), gk, a.device_id, signer)

    def message(name: str, raw: bytes) -> dict:
        try:
            msg = lan_sync.parse_message(raw)
            ok = msg["type"] == "features"
            out = {"verdict": "ok" if ok else "other", "icon_peer": ok and "icons" in msg["features"]}
        except lan_sync.LanSyncError as exc:
            out = {"verdict": exc.reason, "icon_peer": False}
        return {"name": name, "raw": raw.decode("utf-8"), **out}

    canon = grp.canonical_json
    ours = canon({"type": "features", "features": list(lan_sync.FEATURES)})
    messages = [
        message("ours", ours),
        message("older_build_without_icons", canon({"type": "features", "features": ["collections", "removal-v2"]})),
        message("icons_only", canon({"type": "features", "features": ["icons"]})),
        message("icons_and_unknown", canon({"type": "features", "features": ["later", "icons"]})),
        message("uppercase_is_another_feature", canon({"type": "features", "features": ["ICONS"]})),
        message("prefix_is_another_feature", canon({"type": "features", "features": ["icons2"]})),
        message("empty_list", canon({"type": "features", "features": []})),
        message("bad_message_is_not_capable", canon({"type": "features", "features": "icons"})),
    ]
    return {
        "comment": [
            "Icon gating (contract I4), written by scripts/make_item_icon_vectors.py.",
            "lgkicon: device A's (tests/vectors/sync/identities.json) signed folder capability file for custom item "
            "icons under group_key: a zero-record format-1 view (same format as the .lgkcol file) whose header "
            "counter is 2. File name attachments/<device id>.lgkicon, signature attachments/<device id>.lgkicon.lgksig. "
            "A device is icon-capable in a folder only with a file that decodes under the group key, names the "
            "device, holds no record, has counter 2, and whose signature verifies with the device's signing key. "
            "lgkcol_copied_as_lgkicon: the .lgkcol file of A (counter 1) placed under the .lgkicon names must NOT "
            "count.",
            "features: what this build sends in its LAN v3 'features' message (features_message is the exact bytes). "
            "messages[]: {name, raw, verdict, icon_peer}: verdict 'ok' or the parse error reason; icon_peer is "
            "whether the peer is recorded in icon_peers (feature name 'icons', exact, case-sensitive). A malformed "
            "message (bad-message) means not capable.",
        ],
        "device": "A", "group_id": gk.group_id, "epoch": gk.epoch, "group_key_hex": gk.key.hex(), "written_at": NOW,
        "signer_b64": signer,
        "lgkicon": {"file_b64": b64(icon), "sig_b64": b64(icon_sig), "counter": 2},
        "lgkcol_copied_as_lgkicon": {"file_b64": b64(col), "sig_b64": b64(col_sig), "capable": False},
        "suffixes": {"icons": attachment_flow.ICONS_CAP_SUFFIX, "icons_sig": attachment_flow.ICONS_CAP_SIG_SUFFIX},
        "feature": "icons", "features": list(lan_sync.FEATURES), "features_message": ours.decode("ascii"),
        "messages": messages,
    }


def picture_doc() -> dict:
    cases = []

    def case(name: str, raw: bytes) -> None:
        text = b64(raw)
        cases.append({"name": name, "bytes": len(raw), "b64": text, "accept": vault_bridge.png_text_ok(text)})
        assert vault_bridge.png_bytes_ok(raw) == vault_bridge.png_text_ok(text)

    case("real_2x2", png(2, 2))
    for w, h in ((0, 16), (16, 0), (1, 1), (256, 256), (257, 16), (16, 257), (1, 256), (2**31, 1), (2**32 - 1, 16)):
        case(f"width_{w}_height_{h}", header(w, h))
    case("signature_only", SIG)
    case("truncated_header_23_bytes", header(16, 16)[:23])
    case("exactly_24_bytes", header(16, 16)[:24])
    case("bad_signature", b"\x89PNG\r\n\x1a\x0b" + header(16, 16)[8:])
    case("jpeg", bytes.fromhex("ffd8ffe000104a46494600010100000100010000") + bytes(16))
    case("size_32768", padded(32768))
    case("size_32769", padded(32769))
    expect = {c["name"]: c["accept"] for c in cases}
    assert expect["width_1_height_1"] and expect["width_256_height_256"] and expect["size_32768"]
    assert not (expect["width_0_height_16"] or expect["width_257_height_16"] or expect["size_32769"]
                or expect["truncated_header_23_bytes"])
    return {
        "comment": [
            "Picture header acceptance (contract I1/I5), written by scripts/make_item_icon_vectors.py.",
            "cases[]: {name, bytes, b64, accept}. b64 is the canonical base64 of the raw bytes; accept is whether a "
            "'png' value with that text is valid: decoded length 24..32768, PNG signature, big-endian uint32 width "
            "at byte 16 and height at byte 20 each 1..256. These checks run on the raw bytes BEFORE any image "
            "decoder; only accepted bytes may be decoded. Note 32768 and 32769 bytes both encode to 43692 base64 "
            "characters: the decoded length decides. Filler bytes after the header are not a valid image (a "
            "decoder may still fail on them; that only means the automatic icon is drawn).",
        ],
        "max_bytes": vault_bridge.ICON_PNG_MAX_BYTES, "max_side": vault_bridge.ICON_MAX_SIDE, "cases": cases,
    }


def write(out: Path, name: str, doc: dict) -> Path:
    data = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    (out / name).write_bytes(data)
    return out / name


def generate(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    return [write(out, "states.json", states_doc()), write(out, "capability.json", capability_doc()),
            write(out, "picture.json", picture_doc())]


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    for path in generate(out):
        print(path)


if __name__ == "__main__":
    main()
