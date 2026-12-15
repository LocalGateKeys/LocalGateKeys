"""Item summaries, site icons and the item mixin of VaultSession (re-exported by localvault.vault)."""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import os
import secrets
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Self, cast

from . import waiting_items
from .access_policy import normalized_policy
from .i18n import t
from .item_schema import (
    ItemSchemaError,
    ItemSummary,
    summary_from_item,
)
from .origin import OriginError, canonicalize_origin, origin_of
from .totp import generate_totp, normalize_secret
from .totp_lock import is_sealed
from .vault_constants import SITE_PAIR_INFO
from .vault_crypto import _canonical_json_chunks, _hkdf, _zero
from .vault_errors import (
    _EDIT_TOKEN_IGNORED_KEYS,
    DuplicateLoginError,
    ItemLimitReached,
    LoginChangedError,
    VaultError,
    VaultLockedError,
    _same_revision,
    _same_totp,
    require_pro_feature,
)
from .vault_schema import _normalize_entry_collections
from .vault_session_typing import SessionMembers

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


# --------------------------------------------------------------------------

# Password history (UX plan workstream 8). Up to 10 rows are read; rows older than 365 days are
# dropped when the next password change is written. This
# release still writes at most 5: Windows 0.4.9 and the iPhone refuse synced records with more than
# 5 rows, so the write limit is raised in a later release, once every reader accepts 10.
PASSWORD_HISTORY_WRITE_LIMIT = 5
PASSWORD_HISTORY_READ_LIMIT = 10
PASSWORD_HISTORY_MAX_AGE = 365 * 24 * 3600


def _sealed_totp(totp: dict[str, Any]) -> dict[str, Any]:
    """A sealed record-level 2FA key checked as the sync normaliser checks it (spec 2026-12-02 section 6)."""
    from .sync.vault_bridge import _check_totp_record

    value = copy.deepcopy(dict(totp))
    _check_totp_record(value)
    return value


def push_password_history(history: Any, previous: str, now: int) -> list[dict[str, Any]]:
    """The history after ``previous`` was replaced at ``now``: newest first, capped and aged out."""
    rows = [row for row in (history if isinstance(history, list) else []) if isinstance(row, dict)]
    rows.insert(0, {"password": previous, "changed_at": now})
    cutoff = now - PASSWORD_HISTORY_MAX_AGE
    kept = [row for row in rows if not isinstance(row.get("changed_at"), int) or row["changed_at"] >= cutoff]
    return kept[:PASSWORD_HISTORY_WRITE_LIMIT]


@dataclass(frozen=True)
class EntrySummary:
    id: str
    kind: str
    label: str
    username: str
    scope: dict[str, Any]
    created_at: int
    updated_at: int
    favorite: bool = False
    tags: tuple[str, ...] = ()
    collection_ids: tuple[str, ...] = ()
    locked: bool = False  # waits for Pro (``waiting_items``): listed with metadata only



MAX_SITE_ICON_BYTES = 32 * 1024
PNG_SIGNATURE = bytes.fromhex("89504e470d0a1a0a")


def _decode_site_icon(value: Any) -> bytes | None:
    if not isinstance(value, str) or not value or len(value) > MAX_SITE_ICON_BYTES * 2:
        return None
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None
    return data if data.startswith(PNG_SIGNATURE) else None


_LOGIN_SUBDOMAINS = ("www.", "app.", "login.", "accounts.", "account.", "auth.", "signin.", "secure.", "my.", "id.")


def friendly_origin_label(origin: str) -> str:
    """Short default name for a website login: ``https://app.example.com:8443``
    becomes ``example.com``. Falls back to the origin when it has no host."""
    host = origin.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0] if "://" in origin else origin
    if host.startswith("["):
        return origin
    for prefix in _LOGIN_SUBDOMAINS:
        if host.startswith(prefix) and host.count(".") >= 2:
            host = host[len(prefix):]
            break
    return host or origin


class _EntriesMixin(SessionMembers):
    """Item reads and edits of an unlocked VaultSession."""

    def summaries(self) -> list[EntrySummary]:
        entries = self._require_payload()["entries"]
        waiting = waiting_items.waiting_set(self)
        return [
            EntrySummary(
                id=str(item["id"]),
                kind=str(item["kind"]),
                label=str(item["label"]),
                username=str(item["username"]),
                scope=copy.deepcopy(item["scope"]),
                created_at=int(item.get("created_at", 0)),
                updated_at=int(item.get("updated_at", 0)),
                favorite=bool(item.get("favorite", False)),
                tags=tuple(item.get("tags", [])),
                collection_ids=tuple(item.get("collection_ids") or ()),
                locked=str(item["id"]) in waiting,
            )
            for item in entries
        ]

    def item_summaries(self) -> list[ItemSummary]:
        """Return typed-item metadata only; no note/bookmark payload is read."""
        payload = self._require_typed_catalog()
        waiting = waiting_items.waiting_set(self)
        return [summary_from_item(item, locked=str(item.get("id")) in waiting) for item in payload.get("items", [])]

    # Explicit alias for callers that want to make the non-secret boundary
    # visible in their code.
    metadata_summaries = item_summaries

    def get_entry(self, entry_id: str, *, allow_locked: bool = False) -> dict[str, Any] | None:
        """The whole login (password included). Raises ``ItemLocked`` for a login waiting for Pro unless
        ``allow_locked`` (export, backups, transfer source, sync view, import matching, delete)."""
        for item in self._require_payload()["entries"]:
            if secrets.compare_digest(str(item.get("id", "")).encode("utf-8"), str(entry_id).encode("utf-8")):
                if not allow_locked:
                    waiting_items.refuse(self, item.get("id", ""))
                return cast(dict[str, Any], copy.deepcopy(item))
        return None

    def credential_detail(self, entry_id: str, *, allow_locked: bool = False) -> dict[str, Any] | None:
        """Return credential details without password or password history.

        ``revision`` is this credential's conflict token (``entry_revision``):
        it changes only when this credential changes, so sync bookkeeping and
        saves of other items do not invalidate an open window.  Callers present
        it again before asking for the password or saving.  A login waiting for
        Pro raises ``ItemLocked`` (its notes, 2FA key and fields are secrets too).
        """
        payload = self._require_payload()
        for item in payload["entries"]:
            if not secrets.compare_digest(str(item.get("id", "")).encode("utf-8"), str(entry_id).encode("utf-8")):
                continue
            if not allow_locked:
                waiting_items.refuse(self, item.get("id", ""))
            detail = copy.deepcopy(item)
            detail.pop("password", None)
            detail.pop("password_history", None)
            detail["revision"] = self._entry_revision(item)
            return cast(dict[str, Any], detail)
        return None

    get_credential_detail = credential_detail

    def credential_secret(self, entry_id: str, *, expected_revision: int | None = None,
                          allow_locked: bool = False) -> str:
        """Return only the requested current password after a per-credential revision check."""
        payload = self._require_payload()
        for item in payload["entries"]:
            if secrets.compare_digest(str(item.get("id", "")).encode("utf-8"), str(entry_id).encode("utf-8")):
                if not allow_locked:
                    waiting_items.refuse(self, item.get("id", ""))
                if expected_revision is not None and not _same_revision(expected_revision, self._entry_revision(item)):
                    raise VaultError(t("vault.err.changedBeforeReveal"))
                return str(item.get("password", ""))
        raise VaultError(t("vault.err.credentialGone"))

    def entry_revision(self, entry_id: str) -> int:
        """This credential's conflict token (see ``credential_detail``); VaultError if it is gone."""
        item = next((e for e in self._require_payload()["entries"] if e.get("id") == entry_id), None)
        if item is None:
            raise VaultError(t("vault.err.credentialGone"))
        return self._entry_revision(item)

    def site_pair_id(self, page_origin: str, saved_origin: str) -> str:
        """Opaque id of a (page origin, saved origin) pair for the phishing shield.

        HMAC-SHA256 with a subkey of this vault's data key, so the id the browser
        extension stores for a "same account" answer cannot be matched against a
        list of popular sites by anyone who reads the browser profile.
        """
        key = self._key
        if key is None:
            raise VaultLockedError(t("vault.err.locked"))
        subkey = _hkdf(key, SITE_PAIR_INFO)
        try:
            return hmac.new(bytes(subkey), f"{page_origin}\n{saved_origin}".encode(), hashlib.sha256).hexdigest()[:32]
        finally:
            _zero(subkey)

    def _entry_revision(self, item: Mapping[str, Any]) -> int:
        """Per-credential token: the first 60 bits of ``_entry_token`` as an int (fits JSON and int checks)."""
        return int(self._entry_token(item)[:15], 16)

    get_credential_secret = credential_secret

    def find_web(self, origin: str, *, allow_locked: bool = False) -> list[dict[str, Any]]:
        """Logins for ``origin``, newest first. Logins waiting for Pro are left out unless ``allow_locked``."""
        wanted = canonicalize_origin(origin)
        waiting = frozenset() if allow_locked else waiting_items.waiting_set(self)
        matches = []
        for item in self._require_payload()["entries"]:
            if item.get("kind") != "web" or (waiting and str(item.get("id")) in waiting):
                continue
            stored = item.get("scope", {}).get("origin")
            if isinstance(stored, str) and secrets.compare_digest(stored, wanted):
                matches.append(copy.deepcopy(item))
        return sorted(matches, key=lambda entry: int(entry.get("updated_at", 0)), reverse=True)

    def find_desktop(self, exe_path: str, *, allow_locked: bool = False) -> list[dict[str, Any]]:
        """Desktop logins for ``exe_path``; those waiting for Pro are left out unless ``allow_locked``."""
        normalized = os.path.normcase(os.path.abspath(exe_path))
        from .uia import _is_discord_executable

        is_discord = _is_discord_executable(exe_path)
        waiting = frozenset() if allow_locked else waiting_items.waiting_set(self)
        matches = []
        for item in self._require_payload()["entries"]:
            if item.get("kind") != "desktop" or (waiting and str(item.get("id")) in waiting):
                continue
            stored = item.get("scope", {}).get("exe_path")
            if not isinstance(stored, str):
                continue
            stored_normalized = os.path.normcase(os.path.abspath(stored))
            same_path = secrets.compare_digest(
                stored_normalized.encode("utf-8"), normalized.encode("utf-8")
            )
            # Discord installs each update below a new app-* directory. Its
            # desktop login is intentionally stable across those directories;
            # all other applications remain exact-path scoped.
            same_discord_app = (
                is_discord
                and str(item.get("scope", {}).get("binding_mode", "")).casefold() == "discord_stable"
                and _is_discord_executable(stored)
            )
            if same_path or same_discord_app:
                matches.append(copy.deepcopy(item))
        return sorted(matches, key=lambda entry: int(entry.get("updated_at", 0)), reverse=True)

    def _validated_web_login(self, origin: str, username: str, password: str,
                             label: str | None) -> tuple[str, str, str, str, str | None]:
        """Validate website-login input exactly as ``upsert_web`` always has."""
        canonical = canonicalize_origin(origin)
        username = _vault._validated_text(username, "username", 512, allow_empty=True)
        password = _vault._validated_text(password, "password", 4096, allow_empty=False)
        explicit_label = label
        label = _vault._validated_text(label or friendly_origin_label(canonical), "label", 512, allow_empty=False)
        return canonical, username, password, label, explicit_label

    def _web_login_match(self, canonical: str, username: str, *,
                         exclude_id: str | None = None) -> dict[str, Any] | None:
        """Return the live website login with this canonical origin and username.

        This is the one duplicate rule for website logins: same kind, same
        canonical ``scope.origin`` and the exact same username.  A login waiting
        for Pro is never a match (it is hidden): a save never overwrites its password.
        """
        waiting = waiting_items.waiting_set(self)
        for item in self._require_payload()["entries"]:
            if (
                item.get("kind") == "web"
                and item.get("scope", {}).get("origin") == canonical
                and item.get("username") == username
                and (exclude_id is None or item.get("id") != exclude_id)
                and not (waiting and str(item.get("id")) in waiting)
            ):
                return cast(dict[str, Any], item)
        return None

    def _append_web_entry(self, canonical: str, username: str, password: str, label: str, now: int) -> str:
        """Append a new website login to the in-memory payload without saving."""
        entry_id = str(uuid.uuid4())
        self._require_payload()["entries"].append(
            {
                "id": entry_id,
                "kind": "web",
                "label": label,
                "username": username,
                "password": password,
                "scope": {"origin": canonical},
                "created_at": now,
                "updated_at": now,
            }
        )
        self._require_payload()["updated_at"] = now
        return entry_id

    def upsert_web(
        self,
        *,
        origin: str,
        username: str,
        password: str,
        label: str | None = None,
    ) -> str:
        canonical, username, password, label, explicit_label = self._validated_web_login(
            origin, username, password, label)
        now = int(time.time())
        item = self._web_login_match(canonical, username)
        if item is not None:
            if item.get("password") != password:
                item["password_history"] = push_password_history(
                    item.get("password_history"), item.get("password", ""), now)
            item.update({"password": password, "updated_at": now})
            # Keep a name the user chose; only an explicit label renames it.
            if explicit_label:
                item["label"] = label
            self._require_payload()["updated_at"] = now
            self.save()
            return str(item["id"])

        self._check_can_create()
        entry_id = self._append_web_entry(canonical, username, password, label, now)
        self.save()
        return entry_id

    def find_web_login(self, origin: str, username: str) -> str | None:
        """Return the id of the website login ``upsert_web`` would update, if any.

        ``origin`` may also be a full URL; it is reduced to its origin first.
        """
        canonical = canonicalize_origin(origin_of(origin))
        username = _vault._validated_text(username, "username", 512, allow_empty=True)
        item = self._web_login_match(canonical, username)
        return str(item["id"]) if item is not None else None

    def create_web_login(
        self,
        *,
        urls: list[dict[str, Any]],
        username: str,
        password: str,
        label: str | None = None,
        favorite: bool = False,
        tags: Sequence[str] = (),
        notes: str = "",
        totp: dict[str, Any] | None = None,
        recovery_codes: Sequence[str] = (),
        custom_fields: Sequence[dict[str, Any]] = (),
        policy: dict[str, Any] | None = None,
        _allow_kept_totp: bool = False,
    ) -> str:
        """Create a new website login with its details and URL rows in one commit.

        Unlike ``upsert_web`` this never updates an existing login: a login
        with the same site and username raises ``DuplicateLoginError``.
        ``_allow_kept_totp`` goes to ``set_details`` (importer only).
        """
        from .item_schema import migrate_web_scope

        if not isinstance(urls, list) or not urls or not isinstance(urls[0], dict):
            raise VaultError(t("vault.err.loginNeedsUrl"))
        try:
            existing = self.find_web_login(urls[0].get("url", ""), username)
        except OriginError as exc:
            raise VaultError(f"url is malformed: {exc}") from None
        if existing is not None:
            raise DuplicateLoginError(existing)
        self._check_can_create()
        # The stored origin is derived from the URL rows exactly as set_web_urls
        # will store it, so the new entry starts on the right site.
        try:
            origin = migrate_web_scope({"urls": urls})["origin"]
        except ItemSchemaError as exc:
            raise VaultError(str(exc)) from exc
        canonical, username, password, label, _explicit = self._validated_web_login(
            origin, username, password, label)
        with self.transaction(snapshot=False):  # an import's outer block holds the only copy
            entry_id = self._append_web_entry(canonical, username, password, label, int(time.time()))
            self.set_details(entry_id, favorite=favorite, tags=list(tags), notes=notes, totp=totp,
                             recovery_codes=list(recovery_codes), policy=policy,
                             custom_fields=list(custom_fields), _allow_kept_totp=_allow_kept_totp)
            self.item_service.set_web_urls(entry_id, list(urls))
        return entry_id

    def add_desktop(
        self,
        *,
        label: str,
        username: str,
        password: str,
        exe_path: str,
        exe_sha256: str,
        window_title: str,
        control_fingerprint: list[dict[str, Any]],
        username_selector: dict[str, Any] | None,
        password_selector: dict[str, Any] | None,
        signer: dict[str, Any] | None = None,
        binding_mode: str = "strict",
    ) -> str:
        label = _vault._validated_text(label, "label", 512, allow_empty=False)
        username = _vault._validated_text(username, "username", 512, allow_empty=True)
        password = _vault._validated_text(password, "password", 4096, allow_empty=False)
        exe_path = os.path.abspath(_vault._validated_text(exe_path, "exe_path", 32768, allow_empty=False))
        exe_sha256 = _vault._validated_sha256(exe_sha256)
        window_title = _vault._validated_text(window_title, "window_title", 1024, allow_empty=False)
        if not isinstance(control_fingerprint, list) or not control_fingerprint:
            raise VaultError("control_fingerprint must contain at least one control")
        if not all(isinstance(item, dict) for item in control_fingerprint):
            raise VaultError("control_fingerprint is malformed")
        binding_mode = str(binding_mode).casefold()
        if binding_mode not in {"strict", "embedded_web_volatile", "dynamic_layout", "discord_stable"}:
            raise VaultError("Unsupported desktop binding mode")
        self._check_can_create()
        now = int(time.time())
        entry_id = str(uuid.uuid4())
        scope: dict[str, Any] = {
            "exe_path": exe_path,
            "exe_sha256": exe_sha256,
            "window_title": window_title,
            "control_fingerprint": copy.deepcopy(control_fingerprint),
            "username_selector": username_selector,
            "password_selector": password_selector,
            "binding_mode": binding_mode,
        }
        if signer:
            scope["signer"] = copy.deepcopy(signer)
        self._require_payload()["entries"].append(
            {
                "id": entry_id,
                "kind": "desktop",
                "label": label,
                "username": username,
                "password": password,
                "scope": scope,
                "created_at": now,
                "updated_at": now,
            }
        )
        self._require_payload()["updated_at"] = now
        self.save()
        return entry_id

    def update_entry_fields(
        self,
        entry_id: str,
        *,
        label: str | None = None,
        username: str | None = None,
        password: str | None = None,
        expected_revision: int | None = None,
    ) -> bool:
        if label is not None: label = _vault._validated_text(label, "label", 512, allow_empty=False)
        if username is not None: username = _vault._validated_text(username, "username", 512, allow_empty=True)
        if password is not None: password = _vault._validated_text(password, "password", 4096, allow_empty=False)
        payload = self._require_payload()
        if expected_revision is not None:
            # Per-credential check: sync metadata saves and edits of other items do not count.
            item = next((e for e in payload["entries"] if e.get("id") == entry_id), None)
            if item is not None and not _same_revision(expected_revision, self._entry_revision(item)):
                raise VaultError(t("vault.err.changedBeforeSave"))
        if self._apply_entry_fields(entry_id, label=label, username=username, password=password):
            self.save()
            return True
        return False

    def _apply_entry_fields(self, entry_id: str, *, label: str | None, username: str | None,
                            password: str | None) -> bool:
        """Apply label/username/password to one credential in memory, without saving.

        Shared by ``update_entry_fields`` and ``save_login``; a changed password
        is pushed onto the password history (``push_password_history``).
        """
        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id:
                continue
            if username is not None and username != item.get("username") and item.get("kind") == "web":
                if any(other.get("id") != entry_id and other.get("kind") == "web" and
                       other.get("scope", {}).get("origin") == item.get("scope", {}).get("origin") and
                       other.get("username") == username for other in payload["entries"]):
                    raise VaultError(t("vault.err.usernameExists"))
            if label is not None:
                item["label"] = _vault._validated_text(label, "label", 512, allow_empty=False)
            if username is not None:
                item["username"] = _vault._validated_text(username, "username", 512, allow_empty=True)
            if password is not None:
                validated_password = _vault._validated_text(password, "password", 4096, allow_empty=False)
                previous = str(item.get("password", ""))
                if previous and not secrets.compare_digest(previous.encode("utf-8"), validated_password.encode("utf-8")):
                    item["password_history"] = push_password_history(
                        item.get("password_history"), previous, int(time.time()))
                item["password"] = validated_password
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            return True
        return False

    def login_edit_token(self, entry_id: str) -> str:
        """Return an opaque token for the current content of one login.

        The token is an HMAC-SHA256 under a per-unlock key over the entry's
        canonical JSON, minus ``_EDIT_TOKEN_IGNORED_KEYS``.  It changes only
        when this login (fields, details, password or URL rows) changes, so
        saves of other items and background icon updates do not invalidate an
        open editor.  Tokens never survive lock().
        """
        payload = self._require_payload()
        if self._edit_token_key is None:
            raise VaultLockedError(t("vault.err.locked"))
        item = next((e for e in payload["entries"] if e.get("id") == entry_id), None)
        if item is None:
            raise VaultError(t("vault.err.credentialNotFound"))
        return self._entry_token(item)

    def _entry_token(self, item: Mapping[str, Any]) -> str:
        """HMAC-SHA256 (per-unlock key) over one credential's canonical JSON minus ignored keys."""
        key = self._edit_token_key
        if key is None:
            raise VaultLockedError(t("vault.err.locked"))
        content = {name: value for name, value in item.items() if name not in _EDIT_TOKEN_IGNORED_KEYS}
        # Fed in small pieces: no immutable copy of the whole login (password
        # included) is built just to compute the token.
        mac = hmac.new(key, digestmod=hashlib.sha256)
        for chunk in _canonical_json_chunks(content, ensure_ascii=False):
            mac.update(chunk.encode("utf-8", "surrogatepass"))
        return mac.hexdigest()

    def save_login(
        self,
        entry_id: str,
        *,
        expected_token: str,
        label: str,
        username: str,
        password: str | None,
        favorite: bool,
        tags: list[str],
        notes: str,
        totp: dict[str, Any] | None,
        recovery_codes: list[str],
        custom_fields: list[dict[str, Any]],
        policy: dict[str, Any],
        urls: list[dict[str, Any]] | None,
    ) -> str:
        """Save every editable field of one login in a single commit.

        Raises ``LoginChangedError`` when the login no longer matches
        ``expected_token`` and ``DuplicateLoginError`` when the result would
        collide with another login for the same site and username.
        ``password=None`` keeps the password; ``urls=None`` keeps the URL rows
        (desktop logins).  Returns the login's new edit token.
        """
        from .item_schema import migrate_web_scope

        try:
            current = self.login_edit_token(entry_id)
        except VaultLockedError:
            raise
        except VaultError:
            raise LoginChangedError() from None
        if not isinstance(expected_token, str) or not hmac.compare_digest(
                current.encode("ascii"), expected_token.encode("utf-8", "surrogatepass")):
            raise LoginChangedError()
        item = next(e for e in self._require_payload()["entries"] if e.get("id") == entry_id)
        if item.get("kind") == "web":
            origin = item.get("scope", {}).get("origin")
            if urls is not None:
                try:
                    origin = migrate_web_scope({"urls": urls})["origin"]
                except ItemSchemaError as exc:
                    raise VaultError(str(exc)) from exc
            final_username = _vault._validated_text(username, "username", 512, allow_empty=True)
            duplicate = self._web_login_match(origin, final_username, exclude_id=entry_id)
            if duplicate is not None:
                raise DuplicateLoginError(str(duplicate["id"]))
        with self.transaction():
            # URL rows first, so the username duplicate check below runs
            # against the login's final site.
            if urls is not None:
                self.item_service.set_web_urls(entry_id, list(urls))
            self._apply_entry_fields(entry_id, label=label, username=username, password=password)
            self.set_details(entry_id, favorite=favorite, tags=list(tags), notes=notes, totp=totp,
                             recovery_codes=list(recovery_codes), policy=policy,
                             custom_fields=list(custom_fields))
        return self.login_edit_token(entry_id)

    def update_desktop_binding(
        self,
        entry_id: str,
        *,
        exe_path: str,
        exe_sha256: str,
        window_title: str,
        control_fingerprint: list[dict[str, Any]],
        username_selector: dict[str, Any] | None,
        password_selector: dict[str, Any] | None,
        signer: dict[str, Any] | None = None,
        binding_mode: str = "strict",
    ) -> bool:
        binding_mode = str(binding_mode).casefold()
        if binding_mode not in {"strict", "embedded_web_volatile", "dynamic_layout", "discord_stable"}:
            raise VaultError("Unsupported desktop binding mode")
        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id or item.get("kind") != "desktop":
                continue
            if not control_fingerprint or not all(isinstance(value, dict) for value in control_fingerprint):
                raise VaultError("control_fingerprint is malformed")
            scope: dict[str, Any] = {
                "exe_path": os.path.abspath(_vault._validated_text(exe_path, "exe_path", 32768, allow_empty=False)),
                "exe_sha256": _vault._validated_sha256(exe_sha256),
                "window_title": _vault._validated_text(window_title, "window_title", 1024, allow_empty=False),
                "control_fingerprint": copy.deepcopy(control_fingerprint),
                "username_selector": copy.deepcopy(username_selector),
                "password_selector": copy.deepcopy(password_selector),
                "binding_mode": binding_mode,
            }
            if signer:
                scope["signer"] = copy.deepcopy(signer)
            # Rebinding changes the target identity, so remembered embedded-web
            # approval must be granted again for the new binding.
            item["scope"] = scope
            policy = normalized_policy(item.get("policy"))
            policy["sign_in"] = "never"
            item["policy"] = policy
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            self.save()
            return True
        return False

    def accept_desktop_update(
        self,
        entry_id: str,
        *,
        exe_sha256: str,
        window_title: str,
        control_fingerprint: list[dict[str, Any]],
    ) -> bool:
        """Record an updated binary for an existing binding, keeping its selectors and policy."""
        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id or item.get("kind") != "desktop":
                continue
            if not control_fingerprint or not all(isinstance(value, dict) for value in control_fingerprint):
                raise VaultError("control_fingerprint is malformed")
            scope = item.setdefault("scope", {})
            scope["exe_sha256"] = _vault._validated_sha256(exe_sha256)
            scope["window_title"] = _vault._validated_text(window_title, "window_title", 1024, allow_empty=False)
            scope["control_fingerprint"] = copy.deepcopy(control_fingerprint)
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            self.save()
            return True
        return False

    def set_desktop_embedded_fill_approval(self, entry_id: str, approved: bool) -> bool:
        """Persist whether a desktop binding may fill embedded web content without re-prompting.

        The flag lives inside the encrypted entry scope. It does not relax any executable,
        signer, window-title, control-layout, or selector verification performed during fill.
        """
        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id or item.get("kind") != "desktop":
                continue
            scope = item.get("scope")
            if not isinstance(scope, dict):
                raise VaultError("Desktop entry scope is malformed")
            scope["embedded_web_fill_approved"] = bool(approved)
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            self.save()
            return True
        return False

    def set_ai_agent_use(self, entry_id: str, allowed: bool) -> bool:
        """Store "AI agents may use this login" (``scope.ai_agents``, agent_gate) on a website login.

        Off removes the key, so a login that was never opted in and one turned off look the same. The flag
        syncs with the scope; returns False when nothing changed.
        """
        from .agent_gate import AGENT_SCOPE_KEY

        if type(allowed) is not bool:
            raise VaultError("ai_agents is malformed")
        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id:
                continue
            if item.get("kind") != "web":
                raise VaultError("Only website logins can be used by AI agents")
            scope = item.get("scope")
            if not isinstance(scope, dict):
                raise VaultError("Website login scope is malformed")
            if (scope.get(AGENT_SCOPE_KEY) is True) == allowed:
                return False
            if allowed:
                scope[AGENT_SCOPE_KEY] = True
            else:
                scope.pop(AGENT_SCOPE_KEY, None)
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            self.save()
            return True
        return False

    def set_entry_extras(
        self,
        entry_id: str,
        *,
        totp: dict[str, Any] | None = None,
        custom_fields: list[dict[str, Any]] | None = None,
        policy: dict[str, Any] | None = None,
        notes: str | None = None,
    ) -> bool:
        """Update optional encrypted metadata on one credential."""
        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id:
                continue
            if totp is not None:
                item["totp"] = copy.deepcopy(totp)
            if custom_fields is not None:
                if not isinstance(custom_fields, list) or not all(isinstance(value, dict) for value in custom_fields):
                    raise VaultError("custom_fields is malformed")
                item["custom_fields"] = copy.deepcopy(custom_fields[:50])
            if policy is not None:
                if not isinstance(policy, dict):
                    raise VaultError("policy is malformed")
                item["policy"] = normalized_policy(policy)
            if notes is not None:
                item["notes"] = _vault._validated_text(notes, "notes", 20000, allow_empty=True)
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            self.save()
            return True
        return False

    def all_entries(self, *, allow_locked: bool = False) -> list[dict[str, Any]]:
        """Every login, passwords included. Logins waiting for Pro are left out unless ``allow_locked``
        (export, CXF, transfer source, import matching)."""
        entries = self._require_payload()["entries"]
        waiting = frozenset() if allow_locked else waiting_items.waiting_set(self)
        if waiting:
            return [copy.deepcopy(item) for item in entries if str(item.get("id")) not in waiting]
        return copy.deepcopy(entries)

    def live_item_count(self) -> int:
        """Live logins plus live typed items; trash never counts."""
        payload = self._require_payload()
        entries = payload.get("entries")
        items = payload.get("items")
        return (len(entries) if isinstance(entries, list) else 0) + (len(items) if isinstance(items, list) else 0)

    def usable_item_count(self) -> int:
        """Items that use free places: live items not waiting for Pro, plus the user's other vaults
        (``item_limit_offset``). With nothing waiting this is today's live count plus the offset."""
        return waiting_items.usable_count(self)

    def _check_can_create(self, n: int = 1) -> None:
        """Raise ``ItemLimitReached`` before any mutation if ``n`` new items exceed the limit.

        ``locked_items.may_add``: waiting items take no free place. Items an import or phone restore creates as
        waiting (``waiting_items.arriving``) are not checked here; they go into the list in the same save.
        """
        limit = self.item_limit
        if limit is None:
            return
        if waiting_items.arriving_now(self):
            return
        count = self.usable_item_count()
        if count + n > limit:
            raise ItemLimitReached(limit, count)

    def password_history(self, entry_id: str) -> list[dict[str, Any]]:
        entry = self.get_entry(entry_id)
        if not entry:
            return []
        history = entry.get("password_history")
        result = []
        if isinstance(history, list):
            for item in history:
                if isinstance(item, dict) and isinstance(item.get("password"), str):
                    changed_at = int(cast(Any, item.get("changed_at", item.get("replaced_at", 0))))
                    result.append({"password": item["password"], "changed_at": changed_at})
                    if len(result) == PASSWORD_HISTORY_READ_LIMIT:
                        break
        entry.clear()
        return result

    def add_password_history(self, entry_id: str, passwords: Iterable[str]) -> int:
        """Push older passwords onto a login's history without changing its current password.

        ``passwords`` come oldest first, so the last one ends up newest (first) in the history. Same rules
        as a password change (``push_password_history``: ``changed_at`` now, write limit, age-out); a
        password that is the current one or already in the history is skipped. Returns how many of them
        are in the history afterwards (an import conflict keeps the other passwords this way).
        """
        payload = self._require_payload()
        item = next((e for e in payload["entries"] if e.get("id") == entry_id), None)
        if item is None:
            raise VaultError(t("vault.err.credentialNotFound"))
        now = int(time.time())
        history: Any = item.get("password_history")
        pushed: list[str] = []
        for value in passwords:
            password = _vault._validated_text(value, "password", 4096, allow_empty=False)
            rows = history if isinstance(history, list) else []
            known = [str(item.get("password", ""))] + [str(row.get("password", "")) for row in rows
                                                       if isinstance(row, dict)]
            if any(secrets.compare_digest(k.encode("utf-8"), password.encode("utf-8")) for k in known):
                continue
            history = push_password_history(history, password, now)
            pushed.append(password)
        if not pushed:
            return 0
        item["password_history"] = history
        item["updated_at"] = now
        payload["updated_at"] = now
        self.save()
        kept = {str(row.get("password", "")) for row in history if isinstance(row, dict)}
        return sum(1 for password in pushed if password in kept)

    def restore_password_history(self, entry_id: str, history: Any) -> None:
        """Put back a login's earlier password history (import undo); ``None`` or empty removes it."""
        payload = self._require_payload()
        item = next((e for e in payload["entries"] if e.get("id") == entry_id), None)
        if item is None:
            raise VaultError(t("vault.err.credentialNotFound"))
        rows = [copy.deepcopy(row) for row in (history if isinstance(history, list) else [])
                if isinstance(row, dict) and isinstance(row.get("password"), str)][:PASSWORD_HISTORY_READ_LIMIT]
        if rows == (item.get("password_history") or []):
            return
        if rows:
            item["password_history"] = rows
        else:
            item.pop("password_history", None)
        now = int(time.time())
        item["updated_at"] = now
        payload["updated_at"] = now
        self.save()

    def set_entry_created_at(self, entry_id: str, created_at: int) -> None:
        """Set a credential's ``created_at`` (seconds; import keeps it equal to the source date of the password).

        Must be an int >= 0; a date in the future is clamped to now. ``updated_at`` becomes now.
        """
        if type(created_at) is not int or created_at < 0:
            raise VaultError("created_at must be a non-negative integer")
        payload = self._require_payload()
        item = next((e for e in payload["entries"] if e.get("id") == entry_id), None)
        if item is None:
            raise VaultError(t("vault.err.credentialNotFound"))
        now = int(time.time())
        value = min(created_at, now)
        if item.get("created_at") == value:
            return
        item["created_at"] = value
        item["updated_at"] = now
        payload["updated_at"] = now
        self.save()

    def add_entry_tags(self, entry_id: str, tags: Iterable[str]) -> bool:
        """Add tags to a credential, keeping the 20-tag cap: a tag that does not fit is left out, never an error."""
        payload = self._require_payload()
        item = next((e for e in payload["entries"] if e.get("id") == entry_id), None)
        if item is None:
            raise VaultError(t("vault.err.credentialNotFound"))
        current = [str(tag) for tag in (item.get("tags") or [])]
        added = False
        for tag in tags:
            text = str(tag).strip()
            if not text or len(text) > 40 or text in current or len(current) >= 20:
                continue
            current.append(_vault._validated_text(text, "tag", 40, allow_empty=False))
            added = True
        if not added:
            return False
        now = int(time.time())
        item["tags"] = current
        item["updated_at"] = now
        payload["updated_at"] = now
        self.save()
        return True

    @contextmanager
    def transaction(self, *, snapshot: bool = True) -> Iterator[Self]:
        """One atomic disk commit for a group of changes (including CSV imports).

        The session lock is held for the whole block and its commit, so a lock
        from another thread waits for it.  A lock from inside the block (same
        thread) leaves the session locked: no rollback, and the commit raises.

        ``snapshot=False`` is for a block that usually runs inside another one (each login an import
        writes): nested, it takes no copy of the payload of its own (a whole-payload copy per row made a
        large import quadratic).  If such a block fails, the outermost block rolls everything back and,
        if it would otherwise finish normally, raises instead of saving: a payload in which a nested
        block failed half way is never saved.  The outermost block always takes its copy.
        """
        with self._state_lock:
            outermost = self._batch_depth == 0
            original = copy.deepcopy(self._require_payload()) if outermost or snapshot else None
            failed_before = self._batch_failed
            self._batch_depth += 1
            try:
                yield self
            except BaseException:
                if original is None:
                    self._batch_failed = True  # the outermost block rolls back
                else:
                    if self._key is not None:
                        self._payload = original
                    self._batch_failed = failed_before if not outermost else False
                if self._batch_depth == 1:
                    self._history_marks = {}  # the labelled changes were rolled back with the block
                raise
            finally:
                self._batch_depth -= 1
            if outermost and self._batch_failed:
                self._batch_failed = False
                if self._key is not None:
                    self._payload = original
                self._history_marks = {}
                raise VaultError("A change inside this save failed, so nothing was saved")
            if self._batch_depth == 0:
                self.save()

    @contextmanager
    def sync_metadata_save(self) -> Iterator[None]:
        """Saves that commit inside the block skip the rolling backup.

        For changes that touch only sync metadata, so routine sync bookkeeping
        cannot rotate the user's last rolling backups away.  A save that commits
        later (an outer transaction) keeps its backup.
        """
        previous = self._suppress_rolling_backup
        self._suppress_rolling_backup = True
        try:
            yield
        finally:
            self._suppress_rolling_backup = previous

    def fill_and_sign_in_enabled(self) -> bool:
        prefs = self._require_payload().get("preferences", {})
        return isinstance(prefs, dict) and prefs.get("fill_and_sign_in") is True

    def set_fill_and_sign_in_enabled(self, enabled: bool) -> None:
        if not isinstance(enabled, bool):
            raise VaultError("Fill & sign in must be an explicit boolean preference")
        payload = self._require_payload()
        prefs = payload.setdefault("preferences", {})
        if not isinstance(prefs, dict):
            raise VaultError("Vault preferences are malformed")
        prefs["fill_and_sign_in"] = enabled
        self.save()

    def set_favorite(self, entry_id: str, favorite: bool) -> None:
        payload = self._require_payload()
        from .row_index import find_by_id

        item = find_by_id(self, payload["entries"], entry_id)
        if item is None: raise VaultError(t("vault.err.credentialNotFound"))
        previous = (item.get("favorite", False), item.get("updated_at"))
        item.update(favorite=bool(favorite), updated_at=int(time.time()))
        try:
            self.save()
        except BaseException:
            item["favorite"], item["updated_at"] = previous
            raise

    def set_details(self, entry_id: str, *, favorite: bool = False, tags: list[str] | None = None,
                    notes: str = "", totp: dict[str, Any] | None = None,
                    recovery_codes: list[str] | None = None, policy: dict[str, Any] | None = None,
                    custom_fields: list[dict[str, Any]] | None = None, _allow_kept_totp: bool = False) -> None:
        """``_allow_kept_totp`` is for the importer only: a free-plan login whose key cannot be kept as a
        field keeps it as its two-factor key (Ruling B); the editor never passes it."""
        payload = self._require_payload()
        item = next((e for e in payload["entries"] if e["id"] == entry_id), None)
        if item is None: raise VaultError(t("vault.err.credentialNotFound"))
        tags = list(dict.fromkeys(_vault._validated_text(t.strip(), "tag", 40, allow_empty=False) for t in (tags or []) if t.strip()))
        if len(tags) > 20: raise VaultError(t("vault.err.tooManyTags"))
        codes = [_vault._validated_text(c, "recovery code", 512, allow_empty=False) for c in (recovery_codes or [])]
        if len(codes) > 100: raise VaultError(t("vault.err.tooManyRecoveryCodes"))
        if custom_fields is not None and (not isinstance(custom_fields, list) or not all(isinstance(f, dict) for f in custom_fields)):
            raise VaultError(t("vault.err.customFieldsList"))
        fields = []
        for field in (custom_fields or []):
            fields.append({"name": _vault._validated_text(field.get("name", ""), "field name", 100, allow_empty=False),
                           "value": _vault._validated_text(field.get("value", ""), "field value", 4096, allow_empty=True),
                           "hidden": field.get("hidden", True) is True})
        if len(fields) > 50: raise VaultError(t("vault.err.tooManyCustomFields"))
        if totp and is_sealed(totp):
            # A sealed 2FA key (2FA lock) is stored exactly as given: the editor keeps the saved one, an import
            # or merge copies one.  It is never re-normalized; only its shape is checked.  In a shared
            # collection it is opened instead (TotpLocked while 2FA is locked): the others cannot open it.
            totp = _sealed_totp(totp)
            if totp != item.get("totp") and not _allow_kept_totp:
                require_pro_feature(self, "totp")
            totp = self.totp_for_store(totp, item.get("totp"), record=item)
        elif totp:
            totp = {"secret": normalize_secret(str(totp.get("secret", ""))),
                    "algorithm": str(totp.get("algorithm", "SHA1")).upper(),
                    "digits": int(totp.get("digits", 6)), "period": int(totp.get("period", 30))}
            generate_totp(**totp)
            if not _same_totp(totp, item.get("totp")) and not _allow_kept_totp:
                # Removing a code or keeping the saved one is always allowed.
                require_pro_feature(self, "totp")
            # While the 2FA lock is on the new key is sealed (TotpLocked while 2FA is locked); the same key as
            # a sealed saved one keeps its exact sealed string.
            totp = self.totp_for_store(totp, item.get("totp"), record=item)
        item.update(favorite=bool(favorite), tags=tags,
                    notes=_vault._validated_text(notes, "notes", 20000, allow_empty=True),
                    totp=copy.deepcopy(totp) if totp else None, recovery_codes=codes,
                    custom_fields=fields, policy=normalized_policy(policy), updated_at=int(time.time()))
        self.save()

    def set_entry_icon(self, entry_id: str, png: bytes) -> bool:
        """Store a small, already-validated PNG icon with a website login.

        Returns False (and writes nothing) when the icon is unchanged.
        """
        if not isinstance(png, (bytes, bytearray)) or not png.startswith(PNG_SIGNATURE) or len(png) > MAX_SITE_ICON_BYTES:
            raise VaultError(t("vault.err.iconMustBePng"))
        item = next((e for e in self._require_payload()["entries"] if e["id"] == entry_id), None)
        if item is None or item.get("kind") != "web":
            raise VaultError(t("vault.err.credentialNotFound"))
        encoded = base64.b64encode(bytes(png)).decode("ascii")
        if item.get("site_icon") == encoded:
            return False
        item["site_icon"] = encoded
        self.save()
        return True

    def entry_icon(self, entry_id: str) -> bytes | None:
        item = next((e for e in self._require_payload()["entries"] if e["id"] == entry_id), None)
        return _decode_site_icon(item.get("site_icon") if item else None)

    def has_entry_icon(self, entry_id: str) -> bool:
        item = next((e for e in self._require_payload()["entries"] if e["id"] == entry_id), None)
        return bool(item and item.get("site_icon"))

    def captured_site_icons(self) -> dict[str, bytes]:
        """Icons captured from the browser, keyed by exact origin."""
        icons: dict[str, bytes] = {}
        for item in self._require_payload()["entries"]:
            if item.get("kind") != "web":
                continue
            data = _decode_site_icon(item.get("site_icon"))
            if data:
                icons.setdefault(item["scope"]["origin"], data)
        return icons

    def consume_recovery_code(self, entry_id: str, index: int) -> str:
        entry = next((e for e in self._require_payload()["entries"] if e["id"] == entry_id), None)
        if entry is None: raise VaultError(t("vault.err.credentialNotFound"))
        codes = entry.get("recovery_codes", [])
        if not 0 <= index < len(codes): raise VaultError(t("vault.err.recoveryCodeGone"))
        code: str = codes.pop(index)
        self.save()
        return code

    def trash_summaries(self) -> list[dict[str, Any]]:
        # No passwords in the management list. Deleted typed items share the
        # trash list; item_service.trash_summaries() reports those.
        waiting = waiting_items.waiting_set(self)
        rows = [{"id": x["entry"]["id"], "label": x["entry"]["label"],
                 "username": x["entry"]["username"], "deleted_at": x["deleted_at"]}
                for x in self._require_payload().get("trash", [])
                if x["entry"].get("kind") in ("web", "desktop")]
        for row in rows:
            if str(row["id"]) in waiting:
                row["locked"] = True  # comes back waiting when restored
        return rows

    def restore_deleted(self, entry_id: str) -> None:
        payload = self._require_payload()
        record = next((x for x in payload.get("trash", []) if x["entry"]["id"] == entry_id), None)
        if not record: raise VaultError(t("vault.err.deletedNotFound"))
        restored = record["entry"]
        if any(e["id"] == entry_id or (restored["kind"] == "web" and e["kind"] == "web" and
                    e["username"] == restored["username"] and e["scope"] == restored["scope"])
               for e in payload["entries"]):
            raise VaultError(t("vault.err.liveExists"))
        if str(entry_id) not in waiting_items.stored_ids(self):
            # A waiting login always comes back (still waiting): it takes no free place (``may_restore``).
            self._check_can_create()
        policy = normalized_policy(restored.get("policy"))
        policy["sign_in"] = "never"
        restored["policy"] = policy
        if restored["kind"] == "desktop": restored["scope"]["embedded_web_fill_approved"] = False
        # Its collections come back with it, those this vault still holds (as a typed item's do).
        known = cast(set[str], {row.get("id") for row in payload.get("collections", []) if isinstance(row, dict)})
        _normalize_entry_collections(restored, known)
        payload["entries"].append(restored)
        payload["trash"].remove(record)
        self.save()

    def purge_deleted(self, entry_id: str) -> None:
        self.purge_deleted_many([entry_id])

    def purge_deleted_many(self, entry_ids: Iterable[str]) -> int:
        """Permanently remove trash records (logins and typed items) in one save."""
        payload = self._require_payload()
        wanted = {str(value) for value in entry_ids}
        before = payload.get("trash", [])
        kept = [x for x in before if x["entry"]["id"] not in wanted]
        removed = len(before) - len(kept)
        if removed:
            payload["trash"] = kept
            try:
                self.save()
            except BaseException:
                payload["trash"] = before
                raise
        return removed

    def delete(self, entry_id: str) -> bool:
        payload = self._require_payload()
        from .row_index import find_by_id

        entry = find_by_id(self, payload["entries"], entry_id)
        if entry is None: return False
        payload.setdefault("trash", []).append({"entry": entry, "deleted_at": int(time.time())})
        payload["entries"].remove(entry)
        from .item_icon_choice import forget_icon

        forget_icon(payload, entry_id)
        payload["updated_at"] = int(time.time())
        self.save()
        return True

    # --- Login history (feature pack 2026-11-15, section 1): device-local, never synced -------------
    def mark_history_change(self, entry_ids: Iterable[str], change_type: str) -> None:
        """Label the next captured snapshot of these logins (``sync``, ``restore``, ``import``, ``merge``)."""
        marks = getattr(self, "_history_marks", None)
        if not isinstance(marks, dict):
            marks = self._history_marks = {}
        for entry_id in entry_ids:
            marks[str(entry_id)] = str(change_type)

    def entry_history_rows(self, entry_id: str, *, allow_locked: bool = False) -> list[dict[str, Any]]:
        """This login's stored snapshots, newest first (copies). ``ItemLocked`` for a login waiting for Pro."""
        from . import item_history

        if not allow_locked:
            waiting_items.refuse(self, entry_id)
        rows = self._require_payload().get(item_history.ENTRY_HISTORY_KEY)
        if not isinstance(rows, list):
            return []
        mine = [copy.deepcopy(r) for r in rows if item_history.valid_row(r) and r["item_id"] == str(entry_id)]
        mine.sort(key=lambda r: (-int(r["created_at"]), str(r["snapshot_id"])))
        return mine

    def _capture_entry_history(self, payload: dict[str, Any]) -> None:
        """Snapshot every login whose synced content differs from the last committed version.

        Runs on every save, after the trash auto-purge: rows of logins that are neither live nor in the
        trash (deleted forever by any path) are dropped, and the age limit is applied (W-M5), so a purged
        password does not live on in history and old rows go even when no login is edited.
        """
        from . import item_history

        committed = getattr(self, "_committed_payload", None)
        now = int(time.time())
        self._drop_stale_entry_history(payload, now)
        if not isinstance(committed, dict):
            return
        before = {str(e.get("id")): e for e in committed.get("entries", []) if isinstance(e, dict)}
        marks = getattr(self, "_history_marks", None) or {}
        added: list[dict[str, Any]] = []
        for entry in payload.get("entries", []):
            if not isinstance(entry, dict):
                continue
            old = before.get(str(entry.get("id")))
            if old is None or old == entry or old.get("kind") != entry.get("kind"):
                continue
            if item_history.comparable(old) == item_history.comparable(entry):
                continue
            added.append(item_history.make_row(old, ns="entry", now=now,
                                               change_type=marks.get(str(entry.get("id")), "update")))
        if not added:
            return
        existing = payload.get(item_history.ENTRY_HISTORY_KEY)
        rows = [r for r in existing if item_history.valid_row(r)] if isinstance(existing, list) else []
        payload[item_history.ENTRY_HISTORY_KEY] = item_history.prune(rows + added, now,
                                                                     self._entry_history_limits())

    def _entry_history_limits(self) -> dict[str, int]:
        from . import item_history

        allowed = getattr(self, "pro_features", None)
        pro = allowed is None or "item_history_long" in allowed
        return item_history.limits_for(pro, max_bytes=item_history.WINDOWS_ENTRY_HISTORY_BYTES)

    def _drop_stale_entry_history(self, payload: dict[str, Any], now: int) -> None:
        """Cheap per-save clean-up of ``entry_history``: no row of a login that is neither live nor in the
        trash, and none older than the age limit.  Leaves the key untouched when nothing goes."""
        from . import item_history

        rows = payload.get(item_history.ENTRY_HISTORY_KEY)
        if not isinstance(rows, list) or not rows:
            return
        known = {str(e.get("id")) for e in payload.get("entries", []) if isinstance(e, dict)}
        known.update(str(r["entry"].get("id")) for r in payload.get("trash", [])
                     if isinstance(r, dict) and isinstance(r.get("entry"), dict))
        cutoff = now - int(self._entry_history_limits()["max_age_days"]) * 86400
        kept = [r for r in rows if item_history.valid_row(r) and r["item_id"] in known
                and int(r["created_at"]) >= cutoff]
        if len(kept) != len(rows):
            payload[item_history.ENTRY_HISTORY_KEY] = kept

    def set_entry_access(self, entry_id: str, access: dict[str, Any] | None) -> bool:
        """Write a login's ``scope.access`` (contract 4.1 write form; ``None`` removes it). False when unchanged."""
        from .access_policy import ACCESS_SCOPE_KEY

        payload = self._require_payload()
        for item in payload["entries"]:
            if item.get("id") != entry_id:
                continue
            scope = item.get("scope")
            if not isinstance(scope, dict):
                raise VaultError("Login scope is malformed")
            if scope.get(ACCESS_SCOPE_KEY) == access or (access is None and ACCESS_SCOPE_KEY not in scope):
                return False
            original = copy.deepcopy(item)
            if access is None:
                scope.pop(ACCESS_SCOPE_KEY, None)
            else:
                scope[ACCESS_SCOPE_KEY] = copy.deepcopy(access)
            now = int(time.time())
            item["updated_at"] = now
            payload["updated_at"] = now
            try:
                self.save()
            except BaseException:
                item.clear()
                item.update(original)
                raise
            return True
        raise VaultError(t("vault.err.deletedNotFound"))
