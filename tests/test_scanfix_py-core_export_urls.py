"""Exports keep every URL row of a web login, not only scope.origin (scan 2026-11-19)."""

from __future__ import annotations

import csv
import io
import json

from localvault.export import entry_to_record, render_csv, render_json, render_keepass_xml


def _login(scope):
    return {"id": "e1", "kind": "web", "label": "Shop", "username": "me", "password": "pw", "scope": scope}


def test_extra_url_rows_are_exported_origin_first():
    entry = _login({"origin": "https://shop.example",
                    "urls": [{"url": "https://shop.example", "match": "exact_origin"},
                             {"url": "https://pay.example", "match": "host"},
                             {"url": "https://shop.example", "match": "exact_origin"},
                             {"url": "https://m.shop.example/login", "match": "starts_with"}]})
    record = entry_to_record(entry)
    assert record.urls == ["https://shop.example", "https://pay.example", "https://m.shop.example/login"]
    rows = list(csv.reader(io.StringIO(render_csv([record], include_totp=False).decode("utf-8"))))
    assert rows[1][rows[0].index("login_uri")] == "https://shop.example,https://pay.example,https://m.shop.example/login"
    uris = json.loads(render_json([record], include_totp=False))["items"][0]["login"]["uris"]
    assert [u["uri"] for u in uris] == record.urls
    xml = render_keepass_xml([record], include_totp=False).decode("utf-8")
    assert "https://pay.example" in xml and "https://m.shop.example/login" in xml


def test_url_rows_without_origin_key_and_legacy_origin_only():
    rows_only = entry_to_record(_login({"urls": [{"url": "https://a.example", "match": "exact_origin"},
                                                 {"url": "https://b.example", "match": "base_domain"}]}))
    assert rows_only.urls == ["https://a.example", "https://b.example"]
    assert rows_only.title == "Shop"
    legacy = entry_to_record(_login({"origin": "https://old.example"}))
    assert legacy.urls == ["https://old.example"]
    assert entry_to_record(_login({})).urls == []
