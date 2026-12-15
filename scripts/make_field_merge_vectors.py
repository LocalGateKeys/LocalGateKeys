"""Write ``tests/vectors/sync/field_merge.json``: the field-merge vectors (contract 2026-12-01, section F8).

Every expected output is computed by the reference engine (``localvault.sync.engine.merge`` with bases); nothing
is typed by hand.  The 18 cases written out in the contract are checked against the contract's own expected
results before the file is written, so a drift of the engine from the contract stops the generator.  Kotlin
(``FieldMergeVectorsTest``) and Swift (``FieldMergeVectorsTests``) run the same file.

Usage (from the repo root, PYTHONPATH=src)::

    python scripts/make_field_merge_vectors.py [OUT_FILE]
"""

# ruff: noqa: S101

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

from localvault.sync.engine import ItemState, MergeOutcome, merge
from localvault.updates import canonical_json

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests/vectors/sync/field_merge.json"
A = "a1111111-0000-4000-8000-00000000000a"
B = "b2222222-0000-4000-8000-00000000000b"
DEVICES = {"A": A, "B": B}
TOMBSTONE_AT = 1790000900

# The contract's fixtures and written-out cases (F8), verbatim.
CONTRACT = r"""
{
 "fixtures": {
  "login": {"created_at": 1790000000, "favorite": false, "id": "11111111-aaaa-4000-8000-000000000001", "kind": "web", "label": "Example account", "notes": "", "password": "Maple-Orbit-7731", "password_history": [], "policy": {"fill": "click", "require_master_password": false, "save_prompts": true}, "scope": {"origin": "https://accounts.example.com"}, "tags": ["personal"], "updated_at": 1790000100, "username": "sam@example.com"},
  "wifi": {"created_at": 1790000000, "favorite": false, "id": "22222222-aaaa-4000-8000-000000000002", "kind": "wifi", "payload": {"hidden": false, "notes": "", "password": "old-wifi-pass", "security": "wpa2", "ssid": "HomeNet"}, "tags": [], "title": "Home Wi-Fi", "updated_at": 1790000100},
  "note": {"created_at": 1790000000, "favorite": false, "id": "33333333-aaaa-4000-8000-000000000003", "kind": "note", "payload": {"body": "Gym locker details", "fields": [{"hidden": true, "name": "PIN", "value": "1111"}]}, "tags": [], "title": "Locker", "updated_at": 1790000100},
  "card": {"created_at": 1790000000, "favorite": false, "id": "44444444-aaaa-4000-8000-000000000004", "kind": "card", "payload": {"billing_address_id": "", "brand": "visa", "cardholder": "Sam Doe", "cvv": "123", "expiry": "12/28", "last4": "1111", "notes": "", "number": "4111111111111111", "pin": "", "template_id": ""}, "tags": [], "title": "Visa", "updated_at": 1790000100}
 },
 "cases": [
  {
   "name": "clean-password-vs-notes",
   "why": "PC changed the password (history row added), phone changed the notes: one item, both changes, vector bumped for A.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"password": "Cedar-Lamp-0912", "password_history": [{"changed_at": 1790000200, "password": "Maple-Orbit-7731"}], "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"notes": "Security questions are in the safe.", "password": "Cedar-Lamp-0912", "password_history": [{"changed_at": 1790000200, "password": "Maple-Orbit-7731"}], "updated_at": 1790000300}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "same-value-both-sides",
   "why": "Both set the same username; A also changed the notes and ranks first, so the result equals A's version: merged vector, no bump, no copy.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"notes": "New address since May.", "updated_at": 1790000400, "username": "sam.new@example.com"}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "username": "sam.new@example.com"}},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"notes": "New address since May.", "updated_at": 1790000400, "username": "sam.new@example.com"}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "clash-password-loser-notes-kept",
   "why": "Both changed the password: B ranks first (newer), its password stays; A's note change still goes in; A's whole version becomes the conflict copy.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"notes": "Changed after the breach mail.", "password": "Cedar-Lamp-0912", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"password": "River-Stone-4410", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"notes": "Changed after the breach mail.", "password": "River-Stone-4410", "updated_at": 1790000300}}, "copies": [{"id": "4b8690e1-dfce-5a88-bbdc-dbb5ed7beaab", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  },
  {
   "name": "clash-winner-has-all",
   "why": "Both renamed; B ranks first and A changed nothing else: exactly today's result (B with the merged vector, copy of A).",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"label": "Example (work)", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"favorite": true, "label": "Example (home)", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"favorite": true, "label": "Example (home)", "updated_at": 1790000300}}, "copies": [{"id": "8c4946fc-2d3f-5c04-bc9f-98a2d8a4bdcf", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  },
  {
   "name": "tags-add-and-remove",
   "why": "A added 'work'; B removed 'old' and added 'travel' (and reordered): tags merge element by element in B's order (rank winner), then A's additions.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {"tags": ["personal", "old"]}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"tags": ["personal", "old", "work"], "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"tags": ["travel", "personal"], "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"tags": ["travel", "personal", "work"], "updated_at": 1790000300}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "item-first-custom-field-vs-password",
   "why": "Wi-Fi item: A added its first custom field (wrapper schema 1 -> 2), B changed the Wi-Fi password: the merged wrapper is recomputed to schema 2.",
   "fixture": "wifi",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"updated_at": 1790000200, "payload": {"fields": [{"hidden": true, "name": "Router admin", "value": "admin-1234"}]}}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"password": "new-wifi-pass-2026"}}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"fields": [{"hidden": true, "name": "Router admin", "value": "admin-1234"}], "password": "new-wifi-pass-2026"}}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "note-field-edit-vs-field-add",
   "why": "The PENDING case: two different custom fields of one note on two phones. A changed PIN, B added 'Door code': one note with both.",
   "fixture": "note",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"updated_at": 1790000200, "payload": {"fields": [{"hidden": true, "name": "PIN", "value": "2222"}]}}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"fields": [{"hidden": true, "name": "PIN", "value": "1111"}, {"hidden": false, "name": "Door code", "value": "9876"}]}}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"fields": [{"hidden": true, "name": "PIN", "value": "2222"}, {"hidden": false, "name": "Door code", "value": "9876"}]}}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "field-delete-vs-edit",
   "why": "A deleted the PIN field, B changed its value: a clash on that row. B ranks first: B's row stays and A's version becomes the copy.",
   "fixture": "note",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"updated_at": 1790000200, "$delete": ["payload.fields"]}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"fields": [{"hidden": true, "name": "PIN", "value": "3333"}]}}},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"fields": [{"hidden": true, "name": "PIN", "value": "3333"}]}}}, "copies": [{"id": "87f7fee9-2840-546a-b715-0fa7db858936", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  },
  {
   "name": "no-base-today-rule",
   "why": "Same edits as case 1 but this device holds no base: today's rule (B wins, copy of A, merged vector, no bump).",
   "fixture": "login",
   "base": null,
   "local": {"vv": {"A": 4, "B": 2}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}}, "copies": [{"id": "1b68fe15-fc9f-58b8-a5f2-2e0ec3fee404", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  },
  {
   "name": "base-not-at-meet",
   "why": "A base is held but at {A:2,B:2}, not at the meet {A:3,B:2}: it is not used (exact match only).",
   "fixture": "login",
   "base": {"vv": {"A": 2, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}}, "copies": [{"id": "1b68fe15-fc9f-58b8-a5f2-2e0ec3fee404", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  },
  {
   "name": "first-join-timestamps-only",
   "why": "First join: the same login on both devices, different only in created_at/updated_at, no base: one item, created_at = min, updated_at = max; equals neither side, so A's counter is bumped.",
   "fixture": "login",
   "base": null,
   "local": {"vv": {"A": 1}, "set": {}},
   "remote": {"vv": {"B": 1}, "set": {"created_at": 1790000050, "updated_at": 1790000120}},
   "expect": {"upsert": {"vv": {"A": 2, "B": 1}, "set": {"updated_at": 1790000120}}, "copies": [], "conflicts": 0, "merged": 0}
  },
  {
   "name": "first-join-updated-at-only",
   "why": "Only updated_at differs: the newer one is the result unchanged (merged vector, no bump, no copy).",
   "fixture": "login",
   "base": null,
   "local": {"vv": {"A": 1}, "set": {}},
   "remote": {"vv": {"B": 1}, "set": {"updated_at": 1790000150}},
   "expect": {"upsert": {"vv": {"A": 1, "B": 1}, "set": {"updated_at": 1790000150}}, "copies": [], "conflicts": 0, "merged": 0}
  },
  {
   "name": "merged-record-refused",
   "why": "The bridge refuses the merged record (accept false): today's rule.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}},
   "accept": false,
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"notes": "Security questions are in the safe.", "updated_at": 1790000300}}, "copies": [{"id": "1b68fe15-fc9f-58b8-a5f2-2e0ec3fee404", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  },
  {
   "name": "edit-vs-delete",
   "why": "B deleted while A edited: live wins with the merged vector and a conflict, as today; the base is not used.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "deleted": true},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000200}}, "copies": [], "conflicts": 1, "merged": 0}
  },
  {
   "name": "card-number-group-vs-holder",
   "why": "Card: A replaced the card (number, brand, last4 move together; CVV too), B fixed the cardholder name.",
   "fixture": "card",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"updated_at": 1790000200, "payload": {"brand": "mastercard", "cvv": "456", "last4": "4444", "number": "5555555555554444"}}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"cardholder": "Sam A. Doe"}}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"updated_at": 1790000300, "payload": {"brand": "mastercard", "cardholder": "Sam A. Doe", "cvv": "456", "last4": "4444", "number": "5555555555554444"}}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "ai-flag-vs-fill-policy",
   "why": "A turned on 'AI agents may use this login' (scope.ai_agents), B changed the fill choice (policy.fill): both kept.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"scope": {"ai_agents": true, "origin": "https://accounts.example.com"}, "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"policy": {"fill": "auto", "require_master_password": false, "save_prompts": true}, "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"policy": {"fill": "auto", "require_master_password": false, "save_prompts": true}, "scope": {"ai_agents": true, "origin": "https://accounts.example.com"}, "updated_at": 1790000300}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "a-vs-a-and-b-same-value",
   "why": "Both set the same password; A also changed notes; B ranks first: the result equals A's content, which is not the rank winner, so A's counter is bumped.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"notes": "Rotated.", "password": "Cedar-Lamp-0912", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 5, "B": 3}, "set": {"notes": "Rotated.", "password": "Cedar-Lamp-0912", "updated_at": 1790000300}}, "copies": [], "conflicts": 0, "merged": 1}
  },
  {
   "name": "kind-differs",
   "why": "Kinds differ between the two sides: never field-merged.",
   "fixture": "login",
   "base": {"vv": {"A": 3, "B": 2}, "set": {}},
   "local": {"vv": {"A": 4, "B": 2}, "set": {"kind": "desktop", "updated_at": 1790000200}},
   "remote": {"vv": {"A": 3, "B": 3}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000300}},
   "expect": {"upsert": {"vv": {"A": 4, "B": 3}, "set": {"password": "Cedar-Lamp-0912", "updated_at": 1790000300}}, "copies": [{"id": "88519f32-4e3e-52b6-9c0b-eaa5868c59fb", "vv": {"A": 4, "B": 2}, "of": "local"}], "conflicts": 1, "merged": 0}
  }
 ]
}
"""

_ATTACHMENT_1 = {"blob": "1" * 64, "blob_size": 4140, "id": "d0c00000-0000-4000-8000-000000000001",
                 "key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "mime_type": "application/pdf",
                 "name": "lease-2026.pdf", "size": 4096, "sha256": "2" * 64}
_ATTACHMENT_2 = {"blob": "3" * 64, "blob_size": 8236, "id": "d0c00000-0000-4000-8000-000000000002",
                 "key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=", "mime_type": "application/pdf",
                 "name": "lease-2026-signed.pdf", "size": 8192, "sha256": "4" * 64}

#: Fixtures of the generator's own cases (same rules as the contract's).
EXTRA_FIXTURES: dict[str, dict[str, Any]] = {
    "document": {"created_at": 1790000000, "favorite": False, "id": "55555555-aaaa-4000-8000-000000000005",
                 "kind": "document", "payload": {"attachment_id": _ATTACHMENT_1["id"], "description": "",
                                                 "template_id": None},
                 "tags": [], "title": "Lease", "updated_at": 1790000100},
    "passkey": {"created_at": 1790000000, "favorite": False, "id": "66666666-aaaa-4000-8000-000000000006",
                "kind": "passkey", "payload": {"algorithm": -7, "created": "2026-11-01",
                                               "credential_id": "Y3JlZC0x", "discoverable": True,
                                               "notes": "", "private_key": "pk-one", "relying_party_id":
                                               "example.com", "rp_name": "Example", "template_id": None,
                                               "user_display_name": "Sam", "user_handle": "dXNlci0x",
                                               "user_name": "sam@example.com"},
                "tags": [], "title": "Example passkey", "updated_at": 1790000100},
    "share-wifi": {"collection_ids": ["c0000000-0000-4000-8000-0000000000c1"], "created_at": 1790000000,
                   "id": "77777777-aaaa-4000-8000-000000000007", "kind": "wifi",
                   "payload": {"hidden": False, "notes": "", "password": "office-pass", "security": "wpa2",
                               "ssid": "Office"}, "title": "Office Wi-Fi", "updated_at": 1790000100},
    "desktop": {"created_at": 1790000000, "favorite": False, "id": "88888888-aaaa-4000-8000-000000000008",
                "kind": "desktop", "label": "Accounting app", "notes": "", "password": "Desk-Pass-1",
                "password_history": [], "policy": {"fill": "click"},
                "scope": {"binding_mode": "strict", "control_fingerprint": {"class": "Edit"},
                          "exe_path": "C:\\Program Files\\Books\\books.exe", "exe_sha256": "5" * 64,
                          "password_selector": "#pw", "username_selector": "#user", "window_title": "Books 2025"},
                "tags": [], "updated_at": 1790000100, "username": "sam"},
    "membership": {"collection_ids": ["c0000000-0000-4000-8000-0000000000c1"], "item_id":
                   "11111111-aaaa-4000-8000-000000000001", "kind": "membership"},
}

_HISTORY_BASE = [{"changed_at": 1789990000 + 100 * i, "password": f"Old-Pass-{i:02d}"} for i in range(9, 0, -1)]


def extra_cases(contract: dict[str, Any]) -> list[dict[str, Any]]:
    """The generator's own cases (F8 list): compact form, outputs computed below."""
    case1 = contract["cases"][0]
    merged_set = case1["expect"]["upsert"]["set"]
    return [
        {"name": "identical-merges-join", "fixture": "login", "base": None,
         "why": "Both devices already hold the same merged content under different vectors: the identical rule "
                "joins them, no conflict, not counted as merged.",
         "local": {"vv": {"A": 5, "B": 3}, "set": merged_set}, "remote": {"vv": {"A": 4, "B": 4}, "set": merged_set}},
        {"name": "equal-vector-timestamps", "fixture": "login", "base": None,
         "why": "Equal vectors, contents differ only in updated_at and the local side is newer: F4.7 with equal "
                "vectors, nothing to write, no copy.",
         "local": {"vv": {"A": 2}, "set": {"updated_at": 1790000200}},
         "remote": {"vv": {"A": 2}, "set": {"updated_at": 1790000150}}},
        {"name": "two-bases-at-meet", "fixture": "login",
         "base": [{"vv": {"A": 3, "B": 2}, "set": {}}, {"vv": {"A": 3, "B": 2}, "set": {"label": "Example (old)"}}],
         "why": "Two different contents are held at the meet vector: no base (ambiguous), today's rule.",
         "local": case1["local"], "remote": case1["remote"]},
        {"name": "history-overflow-no-clash", "fixture": "login",
         "base": {"vv": {"A": 3, "B": 2}, "set": {"password_history": _HISTORY_BASE}},
         "why": "A changed the password (a 10th history row), B changed the notes and gained an imported history "
                "row: the union has 11 rows with no clash, so the pair is not mergeable and today's rule applies.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {
             "password": "Cedar-Lamp-0912", "updated_at": 1790000200,
             "password_history": [{"changed_at": 1790000200, "password": "Maple-Orbit-7731"}, *_HISTORY_BASE]}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {
             "notes": "Imported from the old manager.", "updated_at": 1790000300,
             "password_history": [{"changed_at": 1789999950, "password": "Imported-Old-1"}, *_HISTORY_BASE]}}},
        {"name": "document-title-vs-file", "fixture": "document",
         "base": {"vv": {"A": 3, "B": 2}, "set": {}},
         "why": "Document: A renamed it, B replaced the file (attachment_id and the wrapper attachment move "
                "together as the file unit): one item with both.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {"title": "Lease (flat 2)", "updated_at": 1790000200}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300,
                                                    "payload": {"attachment_id": _ATTACHMENT_2["id"]}},
                    "attachment": _ATTACHMENT_2}},
        {"name": "passkey-notes-vs-credential", "fixture": "passkey",
         "base": {"vv": {"A": 3, "B": 2}, "set": {}},
         "why": "Passkey: A wrote a note, B re-registered the credential (one group unit): both kept.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {"updated_at": 1790000200, "payload": {"notes": "Phone only."}}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "payload": {
             "credential_id": "Y3JlZC0y", "created": "2026-11-20", "private_key": "pk-two"}}}},
        {"name": "share-view-item", "fixture": "share-wifi",
         "base": {"vv": {"A": 3, "B": 2}, "set": {}},
         "why": "A shared collection's view of an item (no tags or favorite, collection_ids present): A renamed "
                "it, B changed the password.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {"title": "Office Wi-Fi (2nd floor)", "updated_at": 1790000200}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300,
                                                    "payload": {"password": "office-pass-2027"}}}},
        {"name": "desktop-binding-vs-label", "fixture": "desktop",
         "base": {"vv": {"A": 3, "B": 2}, "set": {}},
         "why": "Desktop login: A renamed it, B rebound it (the binding keys of scope are one unit): both kept.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {"label": "Accounting (books)", "updated_at": 1790000200}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "scope": {
             **EXTRA_FIXTURES["desktop"]["scope"], "exe_sha256": "6" * 64, "window_title": "Books 2026"}}}},
        {"name": "custom-fields-duplicate-names", "fixture": "login",
         "base": {"vv": {"A": 3, "B": 2}, "set": {"custom_fields": [{"name": "PIN", "value": "1"}]}},
         "why": "B's custom fields have two rows named PIN: rows by name do not apply, the scalar rule on the "
                "whole list does (only B changed it), and A's notes are kept.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {"notes": "Branch code 12.", "updated_at": 1790000200,
                                                   "custom_fields": [{"name": "PIN", "value": "1"}]}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {"updated_at": 1790000300, "custom_fields": [
             {"name": "PIN", "value": "1"}, {"name": "PIN", "value": "2"}]}}},
        {"name": "ns-collection-untouched", "fixture": "membership", "ns": "collection",
         "id": "cm:11111111-aaaa-4000-8000-000000000001",
         "base": {"vv": {"A": 3, "B": 2}, "set": {}},
         "why": "A collection membership pair (ns collection) keeps today's rule even with a base at the meet.",
         "local": {"vv": {"A": 4, "B": 2}, "set": {"collection_ids": ["c0000000-0000-4000-8000-0000000000c1",
                                                                      "c0000000-0000-4000-8000-0000000000c2"]}},
         "remote": {"vv": {"A": 3, "B": 3}, "set": {"collection_ids": ["c0000000-0000-4000-8000-0000000000c3"]}}},
        {"name": "bases-none", "fixture": "login", "base": None, "bases_off": True,
         "why": "Case clean-password-vs-notes with bases=None (field merge off): today's rule, byte for byte.",
         "local": case1["local"], "remote": case1["remote"]},
    ]


# --- building states -------------------------------------------------------------------------------------


def _vv(compact: dict[str, int]) -> dict[str, int]:
    return {DEVICES[k]: n for k, n in sorted(compact.items(), key=lambda kv: DEVICES[kv[0]])}


def _record(fixture: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    record = copy.deepcopy(fixture)
    for key, value in change.items():
        if key == "$delete":
            continue
        if key == "payload":
            record["payload"].update(copy.deepcopy(value))
        else:
            record[key] = copy.deepcopy(value)
    for path in change.get("$delete", []):
        if path.startswith("payload."):
            del record["payload"][path.split(".", 1)[1]]
        else:
            del record[path]
    return record


def _schema(ns: str, record: dict[str, Any]) -> int:
    payload = record.get("payload")
    fields = payload.get("fields") if isinstance(payload, dict) else None
    return 2 if ns == "item" and record.get("kind") != "note" and isinstance(fields, list) and fields else 1


def _wrapper(ns: str, record: dict[str, Any], attachment: Any = None) -> dict[str, Any]:
    if ns == "collection":
        updated = 0
    else:
        updated = record.get("updated_at", 0)
    out = {"ns": ns, "schema": _schema(ns, record), "updated_at": updated, "record": record}
    if attachment is not None:
        out["attachment"] = attachment
    return out


def _ns(fixture_name: str, case: dict[str, Any]) -> str:
    if "ns" in case:
        return str(case["ns"])
    return "entry" if fixture_name in ("login", "desktop") else "item"


def _side(fixtures: dict[str, Any], case: dict[str, Any], side: dict[str, Any], item_id: str) -> ItemState:
    if side.get("deleted"):
        return ItemState(item_id, _vv(side["vv"]), True, TOMBSTONE_AT, None)
    name = case["fixture"]
    record = _record(fixtures[name], side.get("set", {}))
    attachment = side.get("attachment", _ATTACHMENT_1 if record.get("kind") == "document" else None)
    return ItemState(item_id, _vv(side["vv"]), False, None, _wrapper(_ns(name, case), record, attachment))


def state_json(s: ItemState) -> dict[str, Any]:
    return {"id": s.item_id, "vv": s.vv, "deleted": s.deleted, "deleted_at": s.deleted_at, "item": s.item}


def _bases(fixtures: dict[str, Any], case: dict[str, Any], item_id: str) -> list[tuple[dict[str, int], Any]]:
    raw = case["base"]
    if raw is None:
        return []
    out = []
    for entry in raw if isinstance(raw, list) else [raw]:
        s = _side(fixtures, case, entry, item_id)
        out.append((s.vv, s.item))
    return out


def run_case(case: dict[str, Any]) -> MergeOutcome:
    """What ``tests/test_field_merge_vectors.py`` does with one written case of the file."""
    local = state_from_json(case["local"])
    remote = state_from_json(case["remote"])
    bases = None if case["base"] is None else {local.item_id: [(b["vv"], b["item"]) for b in case["base"]]}
    accept = bool(case.get("accept", True))
    return merge({local.item_id: local}, [remote], bases=bases, device_id=A, accept=lambda _w: accept)


def state_from_json(raw: dict[str, Any]) -> ItemState:
    return ItemState(raw["id"], raw["vv"], raw["deleted"], raw["deleted_at"], raw["item"])


def outcome_json(out: MergeOutcome) -> dict[str, Any]:
    return {"upserts": [state_json(s) for s in out.upserts], "deletes": [state_json(s) for s in out.deletes],
            "copies": [state_json(s) for s in out.copies], "conflicts": len(out.conflicts),
            "merged": len(out.merged)}


def _contract_expected(fixtures: dict[str, Any], case: dict[str, Any], local: ItemState,
                       remote: ItemState) -> dict[str, Any]:
    exp = case["expect"]
    upserts = []
    if "upsert" in exp:
        upserts.append(state_json(_side(fixtures, case, exp["upsert"], local.item_id)))
    copies = []
    for c in exp["copies"]:
        src = local if c["of"] == "local" else remote
        item = {**(src.item or {}), "id": c["id"]}
        copies.append({"id": c["id"], "vv": _vv(c["vv"]), "deleted": False, "deleted_at": None, "item": item})
    return {"upserts": upserts, "deletes": [], "copies": copies, "conflicts": exp["conflicts"],
            "merged": exp["merged"]}


def build_case(fixtures: dict[str, Any], case: dict[str, Any], *, written: bool) -> dict[str, Any]:
    item_id = case.get("id") or fixtures[case["fixture"]]["id"]
    local = _side(fixtures, case, case["local"], item_id)
    remote = _side(fixtures, case, case["remote"], item_id)
    base = None if case.get("bases_off") else [
        {"vv": vv, "item": item} for vv, item in _bases(fixtures, case, item_id)]
    out: dict[str, Any] = {"name": case["name"], "note": case["why"], "base": base,
                           "local": state_json(local), "remote": state_json(remote)}
    if "accept" in case:
        out["accept"] = case["accept"]
    out["expected"] = outcome_json(run_case(out))
    if written:
        want = _contract_expected(fixtures, case, local, remote)
        if canonical_json(want) != canonical_json(out["expected"]):
            raise AssertionError(f"{case['name']}: the engine disagrees with the contract:\n"
                                 f"engine   {json.dumps(out['expected'], sort_keys=True)}\n"
                                 f"contract {json.dumps(want, sort_keys=True)}")
    return out


def document() -> dict[str, Any]:
    contract = json.loads(CONTRACT)
    fixtures = {**contract["fixtures"], **EXTRA_FIXTURES}
    cases = [build_case(fixtures, c, written=True) for c in contract["cases"]]
    cases += [build_case(fixtures, c, written=False) for c in extra_cases(contract)]
    return {
        "description": "Field-level merge of concurrent edits (contract docs/superpowers/specs/2026-12-01-field-merge.md "
                       "F8). For each case call merge({local.id: local}, [remote], bases={local.id: [(b.vv, b.item) "
                       "for b in base]} (bases=None when base is null), device_id=device_id, accept=lambda _: "
                       "accept (default true)) and compare upserts, deletes and copies state by state (id, vv, "
                       "deleted, deleted_at, canonical JSON of item), then the number of conflicts and merged "
                       "pairs. Generated by scripts/make_field_merge_vectors.py.",
        "device_id": A,
        "cases": cases,
    }


def render() -> bytes:
    return (json.dumps(document(), indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    out.write_bytes(render())
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
