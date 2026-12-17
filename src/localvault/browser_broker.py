"""Protocol v2: metadata first, explicit selected release, revocable session grants."""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from typing import TYPE_CHECKING, Any, cast

from .access_policy import enforced_policy, may_sign_in, normalized_policy
from .agent_gate import agents_may_use, site_passkeys
from .app.ui_port import safe_confirm
from .bridge_status import record_warning
from .i18n import t
from .identity_fill import (
    CARD_FILL_LABELS,
    CARD_FILL_PROTOCOL,
    CARD_PROTECTED_TOKENS,
    IDENTITY_FIELDS,
    IDENTITY_FILL_PROTOCOL,
    CardReleaseManager,
    IdentityReleaseManager,
    card_fill_metadata,
    normalize_selected_card_fields,
    normalize_selected_fields,
    validate_identity_context,
)
from .origin import (
    MATCH_MODES,
    OriginError,
    _split_url,
    base_domain,
    canonicalize_browser_origin,
    entry_urls,
    has_trailing_dot_host,
    match_rank,
    matches,
    normalize_url,
    origin_of,
)
from .passkey_broker import (
    PASSKEY_ACTIONS,
    PASSKEY_PROTOCOL,
    PasskeyBrokerMixin,
    validate_passkey_context,
)
from .passkey_system import SystemPasskeyMixin
from .session_guard import StaleSession
from .totp_lock import TotpLocked, has_totp, is_sealed
from .vault import ItemLimitReached, ItemLocked, VaultError
from .version import APP_VERSION, PROTOCOL_VERSION


class BrowserBroker(PasskeyBrokerMixin, SystemPasskeyMixin):
    if TYPE_CHECKING:  # provided by the host class (Api)
        active_profile: Any
        settings: Any
        session: Any
        guard: Any
        run_on_ui: Any
        require_lease: Any

    # Broker-issued gesture nonces: 16 random bytes (32 hex chars), single use,
    # bound to origin + browser context, expiring after GESTURE_NONCE_TTL seconds.
    GESTURE_NONCE_TTL = 30
    GESTURE_NONCE_MAX = 64
    # Requests that must prove continuity from a user gesture. "grant" actions
    # already hold a grant from a gestured begin_*; "gesture" actions are
    # stand-alone saves. Legacy ``user_gesture: true`` is honoured only while
    # settings.legacy_gesture_compat is true (off by default; the extension
    # always presents a nonce).
    _GESTURE_GATES = {"get_browser": "grant", "get_totp_browser": "grant",
                      "release_card_browser": "grant",
                      "save_browser": "gesture", "save_pending_browser": "gesture",
                      "save_generated_browser": "gesture"}

    def dispatch_remote(self, request: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(request, dict): return {"ok": False, "error": "invalid_request"}
        # A page's passkey confirm/discard counts from the moment it arrives, not when the vault lock frees up.
        self._passkey_note_outcome(request)
        stamp = self.guard.stamp()
        until = time.monotonic() + 90
        def run() -> dict[str, Any]:
            if self.guard.stamp() != stamp or time.monotonic() > until:
                return {"ok": False, "error": "session_changed"}
            action: Any = request.get("action")
            if request.get("protocol") == PROTOCOL_VERSION:
                self.last_extension_seen = time.monotonic()
                self.last_extension_version = str(request.get("extension_version", "unknown"))[:30]
            if action == "ping":
                # Polling is NOT user activity and never extends a timeout, and
                # it is unauthenticated metadata: no lease, profile or settings.
                return {"ok": True, "version": APP_VERSION, "locked": not self._session_available()}
            if request.get("protocol") != PROTOCOL_VERSION:
                return {"ok": False, "error": "version_mismatch",
                        "message": "Update and reload both the extension and desktop app (protocol 2)."}
            self.last_extension_seen = time.monotonic()
            self.last_extension_version = str(request.get("extension_version", "unknown"))[:30]
            if not self.settings.browser_enabled:
                return {"ok": False, "error": "integration_disabled"}
            try:
                # The extension's timeout cancel carries only origin/context/session/grant fields: a cancel
                # releases nothing, so it is accepted without the identity/card protocol fields.
                timeout_cancel = action in {"cancel_identity_browser", "cancel_card_browser"}
                identity_action = isinstance(action, str) and action.endswith("_identity_browser") and not timeout_cancel
                if identity_action and request.get("identity_protocol") != IDENTITY_FILL_PROTOCOL:
                    return {"ok": False, "error": "version_mismatch",
                            "message": "Update and reload the identity-fill extension."}
                card_action = isinstance(action, str) and action.endswith("_card_browser") and not timeout_cancel
                if card_action and request.get("card_protocol") != CARD_FILL_PROTOCOL:
                    return {"ok": False, "error": "version_mismatch",
                            "message": "Update and reload the card-fill extension."}
                passkey_action = action in PASSKEY_ACTIONS
                if passkey_action and request.get("passkey_protocol") != PASSKEY_PROTOCOL:
                    return {"ok": False, "error": "version_mismatch",
                            "message": "Update and reload the passkey extension."}
                # A trailing-dot host is a different browser origin (EXT-1): refused, never folded.
                if action == "record_generated_browser" and request.get("origin") is None:
                    # A popup copy on a tab that is not a web page has no origin (and no context): G6.
                    origin, context = "", ""
                    if request.get("context") is not None:
                        raise ValueError("A browser context without an origin")
                else:
                    origin = canonicalize_browser_origin(request.get("origin", ""))
                    context = request.get("context", "")
                    if not isinstance(context, str) or not 16 <= len(context) <= 8192:
                        raise ValueError("Missing browser document context")
                if passkey_action:
                    # The same four-element context, plus the browser-read
                    # top origin for a get from a cross-origin frame.
                    validate_passkey_context(request, context, origin)
                elif identity_action or card_action:
                    # Identity and card release have a stricter, structured
                    # context than the legacy credential actions. The
                    # extension's sender metadata is the source of
                    # tab/document identity; direct callers must not
                    # substitute an arbitrary binding string.
                    validate_identity_context(context, origin)
                handlers = {"begin_browser": self._begin_browser, "get_browser": self._release_browser,
                            "begin_gesture_browser": self._begin_gesture_browser,
                            "validate_browser": self._validate_browser, "submit_browser": self._submit_browser,
                            "cancel_browser": self._cancel_browser, "check_browser": self._check_browser,
                            "save_browser": self._save_browser, "capture_browser": self._capture_browser,
                            "pending_browser": self._pending_browser, "save_pending_browser": self._save_pending_browser,
                            "discard_pending_browser": self._discard_pending_browser,
                            "clear_pending_browser": self._clear_pending_browser,
                            "begin_identity_browser": self._begin_identity_browser,
                            "approve_identity_browser": self._approve_identity_browser,
                            "release_identity_browser": self._release_identity_browser,
                            "cancel_identity_browser": self._cancel_identity_browser,
                            "begin_card_browser": self._begin_card_browser,
                            "approve_card_browser": self._approve_card_browser,
                            "release_card_browser": self._release_card_browser,
                            "cancel_card_browser": self._cancel_card_browser,
                            "begin_totp_browser": self._begin_totp_browser,
                            "get_totp_browser": self._release_totp_browser,
                            "passkey_create_browser": self._passkey_create_browser,
                            "passkey_get_browser": self._passkey_get_browser,
                            "passkey_confirm_browser": self._passkey_confirm_browser,
                            "passkey_discard_browser": self._passkey_discard_browser,
                            "classify_site_browser": self._classify_site_browser,
                            "new_site_username_browser": self._new_site_username_browser,
                            "fill_grant_browser": self._fill_grant_browser,
                            "site_logins_browser": self._site_logins_browser,
                            "passkey_hint_browser": self._passkey_hint_browser,
                            "record_generated_browser": self._record_generated_browser,
                            "generated_offer_browser": self._generated_offer_browser,
                            "save_generated_browser": self._save_generated_browser,
                            "unlock_browser": self._unlock_browser}
                handler = handlers.get(action)
                if handler is None: return {"ok": False, "error": "unsupported_action"}
                gate = self._GESTURE_GATES.get(action)
                if gate is not None:
                    denied = self._check_gesture(request, origin, context, grant_bound=gate == "grant")
                    if denied is not None: return denied
                interactive = action in {"begin_browser", "get_browser", "save_browser", "save_pending_browser",
                                         "begin_identity_browser", "approve_identity_browser",
                                         "release_identity_browser", "begin_card_browser",
                                         "approve_card_browser", "release_card_browser",
                                         "begin_totp_browser", "get_totp_browser",
                                         "passkey_create_browser", "passkey_get_browser",
                                         "save_generated_browser"}
                if interactive and self._remote_busy:
                    return {"ok": False, "error": "busy", "message": "Finish the open LocalGateKeys prompt first."}
                if interactive: self._remote_busy = True
                try:
                    return handler(request, origin, context)
                finally:
                    if interactive: self._remote_busy = False
            except StaleSession:
                return {"ok": False, "error": "session_changed", "message": "Vault/profile changed or the request expired. Click Fill again."}
            except ItemLimitReached as exc:
                return self._item_limit_reply(exc.limit)
            except ItemLocked:
                # An item waiting for Pro is never released to a page (L4); the extension only shows the message.
                return {"ok": False, "error": "item_locked", "message": "This item waits for LocalGateKeys Pro."}
            except (ValueError, TypeError, VaultError):
                return {"ok": False, "error": "invalid_request", "message": "The operation could not be validated."}
        return self.run_on_ui(run, timeout=95)

    def _identity_release_manager(self) -> IdentityReleaseManager:
        manager = getattr(self, "_identity_release", None)
        if manager is None or manager.guard is not self.guard:
            manager = IdentityReleaseManager(self.guard)
            self._identity_release = manager
        return manager

    def _card_release_manager(self) -> CardReleaseManager:
        manager = getattr(self, "_card_release", None)
        if manager is None or manager.guard is not self.guard:
            manager = CardReleaseManager(self.guard)
            self._card_release = manager
        return manager

    @staticmethod
    def _page_url(request, origin: str) -> str:
        """Return the page URL used for multi-URL matching.

        The optional ``url`` must belong to the already-validated request
        origin; anything else fails closed as ``invalid_request``.  Without a
        ``url`` the origin itself is matched, which satisfies ``exact_origin``,
        ``host`` and ``base_domain`` rows but never a path-scoped
        ``starts_with`` row.
        """
        url = request.get("url")
        if url is None:
            return origin
        if not isinstance(url, str) or not url or len(url) > 4096:
            raise ValueError("Invalid page URL")
        if has_trailing_dot_host(url) or origin_of(url) != origin:
            raise ValueError("Page URL does not belong to the request origin")
        return normalize_url(url)

    def _session_available(self) -> bool:
        try:
            self.require_lease(self.guard.lease())
            return True
        except StaleSession:
            return False

    # -- gesture nonces -----------------------------------------------------
    def _gesture_store(self) -> dict[str, dict[str, Any]]:
        store = getattr(self, "_gesture_nonces", None)
        if store is None:
            store = {}
            self._gesture_nonces = store
        now = time.monotonic()
        for nonce, item in list(store.items()):
            if now - float(item["created"]) > self.GESTURE_NONCE_TTL:
                store.pop(nonce, None)
        return store

    def _issue_gesture_nonce(self, origin: str, context: str) -> str:
        store = self._gesture_store()
        while len(store) >= self.GESTURE_NONCE_MAX:
            store.pop(next(iter(store)))
        nonce = secrets.token_hex(16)
        store[nonce] = {"origin": origin, "context": context, "created": time.monotonic()}
        return nonce

    def _gesture_fields(self, origin: str, context: str) -> dict[str, Any]:
        return {"gesture_nonce": self._issue_gesture_nonce(origin, context),
                "gesture_expires_in": self.GESTURE_NONCE_TTL}

    def _legacy_gesture_compat(self) -> bool:
        # Fails closed: without the setting a request must carry a broker nonce.
        return getattr(self.settings, "legacy_gesture_compat", False) is True

    def _check_gesture(self, request, origin, context, *, grant_bound: bool) -> dict[str, Any] | None:
        """Return an error reply, or None when the request carries gesture proof.

        A presented nonce must exist, be unexpired and match this origin and
        browser context; it is consumed only on success, so a request from the
        wrong tab cannot burn a nonce the right tab still needs.
        """
        nonce = request.get("gesture_nonce")
        if nonce is not None:
            store = self._gesture_store()
            item = store.get(nonce) if isinstance(nonce, str) else None
            if item is None or item["origin"] != origin or item["context"] != context:
                return {"ok": False, "error": "gesture_nonce_invalid",
                        "message": "The gesture expired or belongs to another page. Click again."}
            store.pop(nonce, None)
            return None
        if not grant_bound and request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self._legacy_gesture_compat():
            return {"ok": False, "error": "gesture_nonce_required",
                    "message": "Update the browser extension: this action needs a fresh gesture nonce."}
        record_warning("legacy_gesture_compat_used")
        return None

    def _begin_gesture_browser(self, request, origin, context):
        """Mint a nonce for stand-alone save flows (no vault access, no lease)."""
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        return {"ok": True, **self._gesture_fields(origin, context)}

    # -- the popup's Unlock button (unlock_browser) ------------------------
    # At most UNLOCK_PROMPT_LIMIT prompts in UNLOCK_PROMPT_WINDOW seconds, and none for UNLOCK_PROMPT_COOLDOWN
    # seconds after a prompt that ended without an unlock (cancel, timeout).
    UNLOCK_PROMPT_LIMIT = 4
    UNLOCK_PROMPT_WINDOW = 60.0
    UNLOCK_PROMPT_COOLDOWN = 5.0

    def unlock_prompt_available(self) -> bool:
        """Whether ``ensure_unlocked`` may show its prompt now; the host narrows it (e.g. while the app starts)."""
        return True

    def _unlock_prompt_allowed(self) -> bool:
        """Count one prompt when it is within the budget and past the cool-down."""
        log = getattr(self, "_unlock_prompt_log", None)
        if log is None:
            log = []
            self._unlock_prompt_log = log
        now = time.monotonic()
        if now < float(getattr(self, "_unlock_prompt_quiet_until", 0.0)):
            return False
        log[:] = [stamp for stamp in log if 0 <= now - stamp < self.UNLOCK_PROMPT_WINDOW]
        if len(log) >= self.UNLOCK_PROMPT_LIMIT:
            return False
        log.append(now)
        return True

    def _unlock_browser(self, request, origin, context):
        """The popup's Unlock button: the same unlock prompt a fill shows (``ensure_unlocked``), nothing else.

        Reply: ``{"ok": True, "unlocked": True}`` or ``{"ok": False, "unlocked": False, "error": code}`` with code
        ``user_gesture_required``, ``busy`` (another prompt is open), ``not_available`` (the app cannot prompt now),
        ``rate_limited`` or ``cancelled``. No item, count, name or lease ever; nothing is filled, copied or touched.
        """
        def refused(error: str) -> dict[str, Any]:
            return {"ok": False, "unlocked": False, "error": error}
        if request.get("user_gesture") is not True:
            return refused("user_gesture_required")
        if self._session_available():
            return {"ok": True, "unlocked": True}
        if self._remote_busy:
            return refused("busy")
        if not self.unlock_prompt_available():
            return refused("not_available")
        if not self._unlock_prompt_allowed():
            return refused("rate_limited")
        self._remote_busy = True
        try:
            unlocked = self.ensure_unlocked() is True and self._session_available()
        finally:
            self._remote_busy = False
        if unlocked:
            return {"ok": True, "unlocked": True}
        self._unlock_prompt_quiet_until = time.monotonic() + self.UNLOCK_PROMPT_COOLDOWN
        return refused("cancelled")

    def _begin_browser(self, request, origin, context):
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self.ensure_unlocked(): return {"ok": False, "error": "user_cancelled"}
        page_url = self._page_url(request, origin)
        lease = self.guard.lease()
        choices = []
        # Candidates come from the login's URL rows (exact_origin / host /
        # base_domain / starts_with), ranked exact-origin first.  The service
        # strips passwords, history, TOTP and recovery codes before returning.
        for entry in self.session.items.find_web_candidates(page_url):
            policy = enforced_policy(entry)
            if policy["fill"] == "never":
                continue
            rank = match_rank(entry_urls(entry), page_url)
            if rank is None:
                continue
            choices.append({"entry_id": str(entry["id"]), "username": str(entry.get("username", "")),
                            "label": str(entry.get("label", "")), "favorite": bool(entry.get("favorite", False)),
                            "require_master_password": policy["require_master_password"],
                            "match": MATCH_MODES[rank]})
        choices.sort(key=lambda e: (MATCH_MODES.index(e["match"]), not e["favorite"],
                                    e["label"].casefold(), e["username"].casefold()))
        if not choices: return {"ok": False, "error": "not_found"}
        self.require_lease(lease)
        grant = self.guard.grant(origin, context, [e["entry_id"] for e in choices], kind="login")
        return {"ok": True, "choices": choices, "grant": grant, "origin": origin,
                "session_id": lease.token, "profile": {"name": self.active_profile.name, "color": self.active_profile.color},
                **self._gesture_fields(origin, context)}

    def _fill_grant_browser(self, request, origin, context):
        """An AI agent's approved sign-in (agent_gate): the sign-in page asks whether a grant is armed for it.

        The extension asks only after the user clicked the LocalGateKeys icon in a sign-in field. Only an armed,
        unexpired, unused grant whose approved hosts include this page's exact host takes effect; it is used up
        here. The reply is a normal login offer (choices, broker grant, gesture nonce) limited to the logins the
        user approved for the agent; the user picks one in the picker and the page fills through ``get_browser``.
        Strict logins (master password every time) and fill-never logins are never offered, nor a login the owner
        stopped allowing for agents, nor one that has a passkey for the site by now (its password is never filled
        for an agent). A passkey grant fills nothing: the page is told to use the site's passkey sign-in.
        """
        service = getattr(self, "agent_gate_service", None)
        gate = getattr(service, "gate", None)
        if gate is None or not self._session_available():
            return {"ok": False, "error": "not_found"}
        page_url = self._page_url(request, origin)
        grant = gate.take_for_origin(origin)
        if grant is None:
            if gate.passkey_pending(origin):
                return {"ok": False, "error": "agent_passkey", "message": t("agents.page.usePasskey")}
            return {"ok": False, "error": "not_found"}
        lease = self.guard.lease()
        passkeys = self.session.item_service.passkey_metadata()
        choices = []
        for entry in self.session.items.find_web_candidates(page_url):
            if str(entry.get("id")) not in grant.entry_ids or not agents_may_use(entry):
                continue
            if site_passkeys(entry.get("username"), grant.hosts, grant.domain, passkeys):
                continue
            policy = enforced_policy(entry)
            if policy["fill"] == "never" or policy["require_master_password"]:
                continue
            rank = match_rank(entry_urls(entry), page_url)
            if rank is None:
                continue
            choices.append({"entry_id": str(entry["id"]), "username": str(entry.get("username", "")),
                            "label": str(entry.get("label", "")), "favorite": bool(entry.get("favorite", False)),
                            "require_master_password": False, "match": MATCH_MODES[rank]})
        choices.sort(key=lambda e: (MATCH_MODES.index(e["match"]), not e["favorite"],
                                    e["label"].casefold(), e["username"].casefold()))
        if not choices:
            gate.finish(grant, "none")
            return {"ok": False, "error": "not_found"}
        self.require_lease(lease)
        login_grant = self.guard.grant(origin, context, [e["entry_id"] for e in choices], kind="login")
        # The broker grant the page uses to fetch the picked password: that release is logged with the login's id.
        fills = self.__dict__.setdefault("_agent_fill_grants", {})
        fills[login_grant] = grant
        while len(fills) > 16:
            fills.pop(next(iter(fills)))
        gate.finish(grant, "picker")  # the user picks the login with a click in the picker
        return {"ok": True, "agent": True, "choices": choices, "grant": login_grant, "origin": origin,
                "session_id": lease.token,
                "profile": {"name": self.active_profile.name, "color": self.active_profile.color},
                **self._gesture_fields(origin, context)}

    def _permission(self, request, origin, context, *, release=False, submit=False, kind="login"):
        # The grant kind is checked on every use: a 2FA grant never releases a
        # password (get_browser) and a login grant never releases a code.
        grant, entry_id = request.get("grant"), request.get("entry_id")
        if not isinstance(grant, str) or not isinstance(entry_id, str): raise StaleSession()
        lease = self.guard.permission(grant, origin, context, entry_id, release=release, submit=submit, kind=kind)
        self.require_lease(lease)
        return lease

    def _release_browser(self, request, origin, context):
        lease = self._permission(request, origin, context)
        if request["entry_id"] in self._travel_hidden():
            # A grant made before travel mode was turned on releases nothing while the login is hidden.
            raise StaleSession()
        page_url = self._page_url(request, origin)
        entry = self.session.get_entry(request["entry_id"])
        if not entry or entry["kind"] != "web" or not matches(entry_urls(entry), page_url):
            if entry: entry.clear()
            raise StaleSession()
        policy = enforced_policy(entry)
        if policy["fill"] == "never": return {"ok": False, "error": "fill_disabled"}
        if policy["require_master_password"] and not self.reauthenticate(t("broker.confirmMasterCredential"), lease):
            return {"ok": False, "error": "user_cancelled"}
        self._permission(request, origin, context, release=True)
        username_only = request.get("username_only") is True
        if not entry.get("site_icon"):
            # Fill is a good moment to pick up icons for logins saved earlier.
            self._store_site_icon(entry["id"], request)
        credential = {"entry_id": entry["id"], "username": entry["username"], "origin": origin}
        if not username_only: credential["password"] = entry["password"]
        agent_grant = None if username_only else self.__dict__.get("_agent_fill_grants", {}).pop(request["grant"], None)
        if agent_grant is not None:
            gate = getattr(getattr(self, "agent_gate_service", None), "gate", None)
            if gate is not None:
                gate.password_filled(agent_grant, str(entry["id"]))
        result = {"ok": True, "credential": credential,
                  "sign_in": not username_only and may_sign_in(entry, self.settings.fill_and_sign_in)}
        entry.clear()
        self._touch_secret()
        if not username_only:
            for hook in list(getattr(getattr(self, "_controller", None), "on_login_fill", None) or []):
                try:
                    hook()
                except Exception:  # a counter must never break a fill
                    pass
        return result

    def _travel_hidden(self) -> frozenset[str]:
        """Ids travel mode hides on this device: never offered or released to a page (contract 2.3).

        Items waiting for Pro are left out the same way (L4): no fill, code, card, identity or site check."""
        from . import waiting_items
        from .travel import hidden_id_set

        return frozenset(hidden_id_set(self.session)) | waiting_items.waiting_set(self.session)

    def _begin_totp_browser(self, request, origin, context):
        """List exact-origin logins that have 2FA; metadata only, no codes."""
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self.ensure_unlocked(): return {"ok": False, "error": "user_cancelled"}
        lease = self.guard.lease()
        choices = []
        hidden = self._travel_hidden()
        for summary in self.session.summaries():  # type: ignore[attr-defined]  # host attribute
            if summary.kind != "web" or summary.scope.get("origin") != origin: continue
            if str(summary.id) in hidden: continue
            entry = self.session.get_entry(summary.id)
            try:
                if not has_totp(entry.get("totp")): continue
                if enforced_policy(entry)["fill"] == "never": continue
                choices.append({"entry_id": summary.id, "username": summary.username, "label": summary.label,
                                "favorite": summary.favorite})
            finally:
                entry.clear()
        choices.sort(key=lambda e: (not e["favorite"], e["label"].casefold(), e["username"].casefold()))
        if not choices: return {"ok": False, "error": "totp_not_found"}
        self.require_lease(lease)
        grant = self.guard.grant(origin, context, [e["entry_id"] for e in choices], kind="totp")
        return {"ok": True, "choices": choices, "grant": grant, "origin": origin,
                "session_id": lease.token, "profile": {"name": self.active_profile.name, "color": self.active_profile.color},
                **self._gesture_fields(origin, context)}

    def _release_totp_browser(self, request, origin, context):
        """Release one code (plus the next one) for a one-time grant; never the secret.

        The secret is decoded once into a bytearray, both codes are derived from
        it, and the buffer is wiped before this method returns (also on error).
        The response and any error carry only the codes and remaining seconds;
        nothing on this path logs or echoes the secret or the entry's totp dict.
        """
        from .totp import (
            TotpError,
            decode_secret,
            generate_totp_from_key,
            requires_totp_confirmation,
            wipe,
        )
        lease = self._permission(request, origin, context, kind="totp")
        entry = self.session.get_entry(request["entry_id"])
        key = None
        opened = None
        try:
            if not entry or entry["kind"] != "web" or entry["scope"].get("origin") != origin:
                raise StaleSession()
            if str(entry.get("id")) in self._travel_hidden():
                raise StaleSession()
            totp = entry.get("totp")
            if not has_totp(totp):
                return {"ok": False, "error": "totp_not_found"}
            policy = enforced_policy(entry)
            if policy["fill"] == "never": return {"ok": False, "error": "fill_disabled"}
            if is_sealed(totp) and not self.session.totp_can_open(totp):  # type: ignore[attr-defined]
                # 2FA locked (2FA lock spec section 4): no prompt, no code, and the grant is not used up, so a
                # click after unlocking in the app works.
                return {"ok": False, "error": "totp_locked"}
            if policy["require_master_password"] and not self.reauthenticate(t("broker.confirmMasterCode"), lease):
                return {"ok": False, "error": "user_cancelled"}
            if requires_totp_confirmation(self.settings):
                # Same trusted desktop prompt as identity/password-update
                # approvals: metadata only, never the secret or a code.
                approved = safe_confirm(self.ui, "Release 2FA code?",
                    f"Profile: {self.active_profile.name}\nOrigin: {origin}\n"
                    f"Login: {entry.get('username', '')}\n\n"
                    "One code will be typed into this page.",
                )
                self.require_lease(lease)
                if not approved:
                    return {"ok": False, "error": "user_cancelled"}
            try:
                if is_sealed(totp):
                    opened = self.session.totp_plain(totp)  # type: ignore[attr-defined]
                    totp = opened
                key = decode_secret(totp["secret"])
                algorithm = str(totp.get("algorithm", "SHA1"))
                digits, period = int(totp.get("digits", 6)), int(totp.get("period", 30))
            except TotpLocked:
                return {"ok": False, "error": "totp_locked"}
            except (TotpError, TypeError, ValueError, VaultError):
                return {"ok": False, "error": "totp_not_found"}
            self._permission(request, origin, context, release=True, kind="totp")
            now = int(time.time())
            code, remaining = generate_totp_from_key(key, timestamp=now, digits=digits, period=period,
                                                     algorithm=algorithm, wipe_key=False)
            # The next code lets the page wait out a nearly expired one instead of failing.
            next_code, _ = generate_totp_from_key(key, timestamp=now + remaining, digits=digits, period=period,
                                                  algorithm=algorithm)
        finally:
            if key is not None: wipe(key)
            if opened is not None: opened.clear()
            if entry: entry.clear()
        self._touch_secret()
        return {"ok": True, "code": code, "next_code": next_code, "remaining": remaining, "session_id": lease.token}

    def _begin_identity_browser(self, request, origin, context):
        """Return identity metadata only; no identity values leave the agent."""
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self.ensure_unlocked():
            return {"ok": False, "error": "user_cancelled"}
        lease = self.guard.lease()
        choices = []
        hidden = self._travel_hidden()
        for summary in self.session.item_service.metadata_summaries(kinds={"identity"}):
            if str(summary.id) in hidden:
                continue
            view = self.session.item_service.identity_release_view(summary.id)
            choices.append({
                "entry_id": summary.id,
                "title": summary.title,
                "favorite": summary.favorite,
                "revision": view["revision"],
                "fields": sorted(field for field in view["fields"] if field in IDENTITY_FIELDS),
            })
        choices.sort(key=lambda item: (not item["favorite"], item["title"].casefold(), item["entry_id"]))
        if not choices:
            return {"ok": False, "error": "identity_not_found"}
        self.require_lease(lease)
        return {
            "ok": True,
            "identity_protocol": IDENTITY_FILL_PROTOCOL,
            "choices": choices,
            "origin": origin,
            "session_id": lease.token,
            "profile": {"name": self.active_profile.name, "color": self.active_profile.color},
        }

    @staticmethod
    def _session_id_matches(supplied: Any, lease: Any) -> bool:
        """The extension's ``session_id`` names this lease (constant-time compare).

        A missing, empty or non-string value never matches: it cannot pass a
        check that a real but stale session id would fail.
        """
        if not isinstance(supplied, str) or not supplied:
            return False
        token = getattr(lease, "token", "")
        if not isinstance(token, str) or not token:
            return False
        return hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))

    def _identity_request(self, request, origin, context) -> tuple[Any, dict[str, Any], tuple[str, ...], Any]:
        entry_id = request.get("entry_id")
        revision = request.get("revision")
        if not isinstance(entry_id, str) or type(revision) is not int:
            raise StaleSession("The identity selection is malformed")
        fields = normalize_selected_fields(request.get("fields"))
        lease = self.guard.lease()
        if entry_id in self._travel_hidden():
            raise StaleSession("The identity is hidden by travel mode")
        view = self.session.item_service.identity_release_view(entry_id, expected_revision=revision)
        if set(fields) - set(view["fields"]):
            raise StaleSession("The selected identity fields changed")
        if not self._session_id_matches(request.get("session_id"), lease):
            raise StaleSession("The identity session changed")
        return lease, view, fields, entry_id

    def _approve_identity_browser(self, request, origin, context):
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self.ensure_unlocked():
            return {"ok": False, "error": "user_cancelled"}
        lease, view, fields, entry_id = self._identity_request(request, origin, context)
        lines = []
        for field in fields:
            # Values are shown only in trusted desktop review UI, never in
            # metadata, extension summaries, logs, or the approval response.
            value = str(view["fields"][field]).replace("\r", " ").replace("\n", " ")
            lines.append(f"{field}: {value}")
        approved = safe_confirm(self.ui, "Approve identity fill?",
            f"Profile: {self.active_profile.name}\nOrigin: {origin}\n\n"
            "Selected fields:\n" + "\n".join(lines) +
            "\n\nOnly these fields will be released once to this page.",
        )
        self.require_lease(lease)
        if not approved:
            return {"ok": False, "error": "user_cancelled"}
        token = self._identity_release_manager().issue(
            identity_id=entry_id, revision=view["revision"], origin=origin,
            context=context, fields=fields,
        )
        return {
            "ok": True,
            "identity_protocol": IDENTITY_FILL_PROTOCOL,
            "approval": token,
            "entry_id": entry_id,
            "revision": view["revision"],
            "fields": list(fields),
            "session_id": lease.token,
        }

    def _release_identity_browser(self, request, origin, context):
        token = request.get("approval")
        entry_id = request.get("entry_id")
        revision = request.get("revision")
        if not isinstance(token, str) or not isinstance(entry_id, str) or type(revision) is not int:
            return {"ok": False, "error": "invalid_request"}
        manager = self._identity_release_manager()

        def resolve() -> dict[str, Any]:
            if entry_id in self._travel_hidden():
                raise StaleSession("The identity is hidden by travel mode")
            return self.session.item_service.identity_release_view(
                entry_id, expected_revision=revision,
            )

        values = manager.release(
            token,
            identity_id=entry_id,
            revision=revision,
            origin=origin,
            context=context,
            fields=request.get("fields"),
            resolver=resolve,
        )
        self.guard.lease()  # still unlocked; the final reply carries no lease
        self._touch_secret()
        return {
            "ok": True,
            "identity_protocol": IDENTITY_FILL_PROTOCOL,
            "entry_id": entry_id,
            "revision": revision,
            "fields": list(values),
            "values": values,
        }

    def _cancel_identity_browser(self, request, origin, context):
        token = request.get("approval")
        if isinstance(token, str):
            self._identity_release_manager().revoke(token)
        return {"ok": True}

    # -- card fill (mirrors the identity flow) ------------------------------
    def _begin_card_browser(self, request, origin, context):
        """Return card metadata only; no number, CVV or PIN leaves the agent."""
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self.ensure_unlocked():
            return {"ok": False, "error": "user_cancelled"}
        lease = self.guard.lease()
        choices = []
        items = self.session.item_service
        hidden = self._travel_hidden()
        for summary in items.metadata_summaries(kinds={"card"}):
            if str(summary.id) in hidden:
                continue
            view = items.card_fill_view(summary.id)
            try:
                metadata = card_fill_metadata(view)
            finally:
                view["fields"].clear()
            safe = items.get_item(summary.id) or {}
            payload = safe.get("payload", {}) if isinstance(safe.get("payload"), dict) else {}
            choices.append({
                "entry_id": summary.id,
                "title": summary.title,
                "favorite": summary.favorite,
                "revision": view["revision"],
                "brand": str(payload.get("brand", "")),
                "last4": str(payload.get("last4", "")),
                "fields": metadata,
            })
        choices.sort(key=lambda item: (not item["favorite"], item["title"].casefold(), item["entry_id"]))
        if not choices:
            return {"ok": False, "error": "card_not_found"}
        self.require_lease(lease)
        return {
            "ok": True,
            "card_protocol": CARD_FILL_PROTOCOL,
            "choices": choices,
            "origin": origin,
            "session_id": lease.token,
            "profile": {"name": self.active_profile.name, "color": self.active_profile.color},
            **self._gesture_fields(origin, context),
        }

    def _card_request(self, request, origin, context) -> tuple[Any, dict[str, Any], tuple[str, ...], Any]:
        entry_id = request.get("entry_id")
        revision = request.get("revision")
        if not isinstance(entry_id, str) or type(revision) is not int:
            raise StaleSession("The card selection is malformed")
        fields = normalize_selected_card_fields(request.get("fields"))
        lease = self.guard.lease()
        if entry_id in self._travel_hidden():
            raise StaleSession("The card is hidden by travel mode")
        view = self.session.item_service.card_fill_view(entry_id, expected_revision=revision)
        if any(not view["fields"].get(field) for field in fields):
            raise StaleSession("The selected card fields changed")
        if not self._session_id_matches(request.get("session_id"), lease):
            raise StaleSession("The card session changed")
        return lease, view, fields, entry_id

    @staticmethod
    def _card_review_line(field: str, value: str) -> str:
        """Render one review line; protected tokens are masked, never shown."""
        value = str(value).replace("\r", " ").replace("\n", " ")
        if field == "cc-number":
            value = "•••• " + value[-4:] if len(value) >= 4 else "••••"
        elif field in CARD_PROTECTED_TOKENS:
            value = "•" * max(3, min(len(value), 4))
        return f"{CARD_FILL_LABELS.get(field, field)}: {value}"

    def _approve_card_browser(self, request, origin, context):
        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        if not self.ensure_unlocked():
            return {"ok": False, "error": "user_cancelled"}
        lease, view, fields, entry_id = self._card_request(request, origin, context)
        try:
            lines = [self._card_review_line(field, view["fields"][field]) for field in fields]
        finally:
            view["fields"].clear()
        approved = safe_confirm(self.ui, "Approve card fill?",
            f"Profile: {self.active_profile.name}\nOrigin: {origin}\nCard: {view['title']}\n\n"
            "Selected fields:\n" + "\n".join(lines) +
            "\n\nOnly these fields will be released once to this page. The PIN is never released.",
        )
        self.require_lease(lease)
        if not approved:
            return {"ok": False, "error": "user_cancelled"}
        token = self._card_release_manager().issue(
            identity_id=entry_id, revision=view["revision"], origin=origin,
            context=context, fields=fields,
        )
        return {
            "ok": True,
            "card_protocol": CARD_FILL_PROTOCOL,
            "approval": token,
            "entry_id": entry_id,
            "revision": view["revision"],
            "fields": list(fields),
            "session_id": lease.token,
            **self._gesture_fields(origin, context),
        }

    def _release_card_browser(self, request, origin, context):
        # Gesture proof (nonce or legacy user_gesture) is checked by dispatch_remote.
        token = request.get("approval")
        entry_id = request.get("entry_id")
        revision = request.get("revision")
        if not isinstance(token, str) or not isinstance(entry_id, str) or type(revision) is not int:
            return {"ok": False, "error": "invalid_request"}
        manager = self._card_release_manager()

        def resolve() -> dict[str, Any]:
            if entry_id in self._travel_hidden():
                raise StaleSession("The card is hidden by travel mode")
            return self.session.item_service.card_fill_view(entry_id, expected_revision=revision)

        values = manager.release(
            token,
            identity_id=entry_id,
            revision=revision,
            origin=origin,
            context=context,
            fields=request.get("fields"),
            resolver=resolve,
        )
        self.guard.lease()  # still unlocked; the final reply carries no lease
        self._touch_secret()
        return {
            "ok": True,
            "card_protocol": CARD_FILL_PROTOCOL,
            "entry_id": entry_id,
            "revision": revision,
            "fields": list(values),
            "values": values,
        }

    def _cancel_card_browser(self, request, origin, context):
        token = request.get("approval")
        if isinstance(token, str):
            self._card_release_manager().revoke(token)
        return {"ok": True}

    def _validate_browser(self, request, origin, context):
        self._permission(request, origin, context)
        return {"ok": True}

    def _submit_browser(self, request, origin, context):
        self._permission(request, origin, context, submit=True)
        entry = self.session.get_entry(request["entry_id"])
        if not entry or not may_sign_in(entry, self.settings.fill_and_sign_in):
            return {"ok": False, "error": "sign_in_disabled"}
        entry.clear()
        return {"ok": True, "submit": True}

    def _cancel_browser(self, request, origin, context):
        self.guard.revoke_grant(str(request.get("grant", "")))
        return {"ok": True}

    # A save candidate (a captured sign-in waiting for the user's Save) lives at most this long in RAM.
    PENDING_SAVE_TTL = 90.0
    # Builds the expiry timer; a test swaps in a fake it fires by hand.
    _pending_timer_factory = threading.Timer
    _pending_lock_guard = threading.Lock()

    def _pending_lock(self) -> Any:
        """The lock for the pending store. Handlers run under the vault lock; the expiry timer does not."""
        lock = getattr(self, "_browser_pending_lock", None)
        if lock is None:
            with BrowserBroker._pending_lock_guard:
                lock = getattr(self, "_browser_pending_lock", None)
                if lock is None:
                    lock = threading.RLock()
                    self._browser_pending_lock = lock
        return lock

    def _pending_store(self) -> dict[tuple[int, str], dict[str, Any]]:
        with self._pending_lock():
            store = getattr(self, "_browser_pending_saves", None)
            if store is None:
                store = {}
                self._browser_pending_saves = store
            self._expire_pending(store)
            return store

    def _expire_pending(self, store: dict[tuple[int, str], dict[str, Any]]) -> None:
        now = time.monotonic()
        for key, item in list(store.items()):
            if now - float(item.get("created", 0.0)) >= self.PENDING_SAVE_TTL:
                item["password"] = ""
                store.pop(key, None)

    def _arm_pending_expiry(self) -> None:
        """Run a timer to the next candidate's expiry, so it is erased even if no other request comes in."""
        with self._pending_lock():
            old = getattr(self, "_browser_pending_timer", None)
            if old is not None:
                old.cancel()
                self._browser_pending_timer = None
            store = getattr(self, "_browser_pending_saves", None) or {}
            if not store:
                return
            first = min(float(item.get("created", 0.0)) for item in store.values())
            delay = max(0.0, first + self.PENDING_SAVE_TTL - time.monotonic()) + 0.05
            timer = self._pending_timer_factory(delay, self._pending_expiry_due)
            timer.daemon = True
            self._browser_pending_timer = timer
            timer.start()

    def _pending_expiry_due(self) -> None:
        with self._pending_lock():
            store = getattr(self, "_browser_pending_saves", None)
            if store:
                self._expire_pending(store)
            self._browser_pending_timer = None
            self._arm_pending_expiry()

    def discard_all_pending_browser(self) -> None:
        """Erase every save candidate and stop the expiry timer (app shutdown, vault switch)."""
        with self._pending_lock():
            store = getattr(self, "_browser_pending_saves", None) or {}
            for item in store.values():
                item["password"] = ""
            store.clear()
            self._arm_pending_expiry()

    @staticmethod
    def _browser_tab_id(context: str) -> int:
        try:
            value = json.loads(context)
            tab_id = value[0]
            if isinstance(tab_id, int) and tab_id >= 0:
                return tab_id
        except Exception:
            # Best-effort optional step: it must never break the caller, so any error is ignored.
            pass
        raise ValueError("Invalid browser tab context")

    @staticmethod
    def _browser_document_id(context: str) -> str:
        try:
            value = json.loads(context)
            document_id = value[1]
            if isinstance(document_id, str) and 1 <= len(document_id) <= 256:
                return document_id
        except Exception:
            # Best-effort optional step: it must never break the caller, so any error is ignored.
            pass
        raise ValueError("Invalid browser document context")

    PENDING_REDIRECT_GRACE = 12.0

    @staticmethod
    def _same_site(origin: str, other: str) -> bool:
        """Two different origins with the same scheme and port on one registrable domain (Public Suffix List).

        ``https://login.paddle.com`` and ``https://vendors.paddle.com`` are; two tenants of a shared
        hosting suffix (``a.github.io``, ``b.github.io``), IP addresses and other sites are not. Without
        a usable suffix list every host is its own base domain, so different hosts never match.
        """
        if origin == other:
            return False
        try:
            a_scheme, a_host, a_port, _, _ = _split_url(origin)
            b_scheme, b_host, b_port, _, _ = _split_url(other)
        except OriginError:
            return False
        if a_scheme != b_scheme or a_port != b_port:
            return False
        a_base = base_domain(a_host)
        return a_base == base_domain(b_host) and "." in a_base

    def _pending_for_context(self, origin: str, context: str) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        """The pending capture this document may act on, and its store key.

        Its own origin's first; else, within the redirect grace, one from the same tab on
        another origin of the same site (a sign-in that lands on another subdomain). The
        capture keeps its own origin: that is where it is saved.
        """
        tab_id = self._browser_tab_id(context)
        document_id = self._browser_document_id(context)
        with self._pending_lock():
            return self._pending_lookup(origin, tab_id, document_id)

    def _pending_lookup(self, origin: str, tab_id: int,
                        document_id: str) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        store = self._pending_store()
        key = (tab_id, origin)
        item = store.get(key)
        if item is None:
            now = time.monotonic()
            handoffs = [(k, v) for k, v in store.items()
                        if k[0] == tab_id and now - float(v.get("created", 0.0)) <= self.PENDING_REDIRECT_GRACE
                        and self._same_site(origin, k[1])]
            if not handoffs:
                return None, None
            key, item = max(handoffs, key=lambda kv: float(kv[1].get("created", 0.0)))
        if item.get("document_id") != document_id:
            # A redirect normally creates a new document. Allow a short grace
            # period for that transition, then erase the secret instead of
            # making it recoverable by any later same-origin document.
            if time.monotonic() - float(item.get("created", 0.0)) > self.PENDING_REDIRECT_GRACE:
                item["password"] = ""
                store.pop(key, None)
                return None, None
            item["document_id"] = document_id
        return item, key

    def _clear_pending_for_context(self, origin: str, context: str) -> None:
        try:
            key = (self._browser_tab_id(context), origin)
        except ValueError:
            return
        store = self._pending_store()
        item = store.pop(key, None)
        if item:
            item["password"] = ""

    def _capture_browser(self, request, origin, context):
        """Keep a submitted login in process RAM briefly so redirects cannot lose the save prompt.

        A locked vault cannot classify the submitted account yet.  Keep the
        candidate in the same bounded pending store, but make that state
        explicit so the extension does not present it as an already-classified
        new account before the user unlocks and the broker rechecks it.
        """
        username = self._validate_remote_text(request.get("username"), "username", 512, True)
        password = self._validate_remote_text(request.get("password"), "password", 4096, False)
        tab_id = self._browser_tab_id(context)
        status = "deferred"
        if not username:
            # A password-only step (a change-password form) does not say which account changed. It is kept like
            # any capture (same store, 90 s expiry, one per tab and origin) but only as "update_only": the page
            # offers this site's saved logins and the save must name one of them (entry_id). It never creates a
            # login (see _save_pending_browser) and the chosen login keeps its own username.
            if self._session_available() and not self._probe_allowed(origin):
                password = ""
                return self._probe_limited()
            status = "update_only"
        elif self._session_available():
            if not self._probe_allowed(origin):
                password = ""
                return self._probe_limited()
            entries = self.session.find_web(origin)
            try:
                status = self._account_status(entries, username)
                prompt = all(normalized_policy(e.get("policy"))["save_prompts"]
                             for e in entries if e["username"] == username)
            finally:
                for entry in entries:
                    entry.clear()
            # Not whether the password matches (audit M-3): the page gets the
            # same reply, and the same prompt, for a right and a wrong guess.
            if not prompt:
                password = ""
                return {"ok": True, "stored": False, "status": status}
        token = secrets.token_urlsafe(24)
        document_id = self._browser_document_id(context)
        with self._pending_lock():
            store = self._pending_store()
            old = store.pop((tab_id, origin), None)
            if old:
                old["password"] = ""
            store[(tab_id, origin)] = {
                "token": token, "origin": origin, "username": username, "password": password,
                "status": status, "created": time.monotonic(), "document_id": document_id,
            }
            self._arm_pending_expiry()
        return {"ok": True, "stored": True, "pending_token": token, "token": token, "status": status}

    def _pending_browser(self, request, origin, context):
        item, key = self._pending_for_context(origin, context)
        if not item:
            return {"ok": True, "pending": False}
        age_ms = max(0, int((time.monotonic() - float(item["created"])) * 1000))
        reply = {"ok": True, "pending": True, "pending_token": item["token"], "token": item["token"],
                 "status": item["status"], "age_ms": age_ms}
        if key[1] != origin:
            # A same-site handoff: this document is on another origin than the
            # one the login was typed on, and the broker cannot see whether the
            # browser really redirected from there. It learns only that a login
            # for that origin is waiting; the username is shown in the trusted
            # desktop confirmation, never to this page.
            reply["origin"] = key[1]  # the site it was typed on, where it is saved
            reply["handoff"] = True
        else:
            reply["username"] = item["username"]
        return reply

    def _discard_pending_browser(self, request, origin, context):
        item, key = self._pending_for_context(origin, context)
        store = self._pending_store()
        token = request.get("pending_token")
        if item and isinstance(token, str) and secrets.compare_digest(item["token"], token):
            item["password"] = ""
            store.pop(key, None)
        return {"ok": True}

    def _clear_pending_browser(self, request, origin, context):
        """Clear an automatic-save candidate when the page is logging out."""
        self._clear_pending_for_context(origin, context)
        return {"ok": True}

    @staticmethod
    def _account_status(entries: list[dict[str, Any]], username: str) -> str:
        """``exists`` when a login with this username is saved for the origin, else ``new``.

        All a page may learn about a submitted login (audit M-3, the Safari
        model): never whether its password matches the stored one. That
        comparison runs only in ``_submission_status``, after the user clicked
        Save in the page, and its answer is shown only in the desktop app.
        """
        wanted = username.encode("utf-8")
        found = False
        for entry in entries:
            if hmac.compare_digest(str(entry.get("username", "")).encode("utf-8"), wanted):
                found = True
        return "exists" if found else "new"

    def _already_saved(self, origin: str, username: str, request: dict[str, Any]) -> dict[str, Any]:
        """The Save click sent a login that is stored unchanged: say so in the app, write nothing.

        The page gets the same ``ok`` reply as after a save, so the panel
        closes the same way for a right and a wrong password.
        """
        entries = self.session.find_web(origin)
        try:
            missing_icon = [str(e["id"]) for e in entries
                            if e.get("username") == username and e.get("id") and not e.get("site_icon")]
        finally:
            for entry in entries:
                entry.clear()
        for entry_id in missing_icon:
            # Signing in with an already-saved login is the moment to pick up its site icon.
            self._store_site_icon(entry_id, request)
        try:
            self.ui.notify("info", "Already saved",
                           f"{username or '(no username)'} on {origin} is already saved with this password "
                           f"in profile {self.active_profile.name}. Nothing was changed.")
        except Exception as exc:  # noqa: BLE001 - a missing notice must not fail the reply
            from .error_log import log_exception
            log_exception("browser-save", exc)
        return {"ok": True, "status": "existing"}

    def _submission_status(self, origin: str, username: str, password: str) -> str:
        """exact / password_changed / new for a submitted login, without keeping decrypted entries around."""
        from .app.catalog import _classify_browser_submission

        entries = self.session.find_web(origin)
        try:
            return cast(str, _classify_browser_submission(entries, username, password)["status"])
        finally:
            for entry in entries:
                entry.clear()

    def _write_browser_save(self, origin: str, username: str, password: str,
                            request: dict[str, Any]) -> dict[str, Any] | str:
        """After the approval: classify again (another request may have saved meanwhile), then write.

        Returns the reply for an exact match or a full vault, else the status to report.
        """
        status = self._submission_status(origin, username, password)
        if status == "exact":
            return {"ok": True, "status": "existing"}
        if status != "password_changed":
            full = self._item_limit_full()
            if full is not None:
                return full
        entry_id = self.session.upsert_web(origin=origin, username=username, password=password)
        self._store_site_icon(entry_id, request)
        return "updated" if status == "password_changed" else "created"

    def _save_pending_browser(self, request, origin, context):
        # Gesture proof (nonce or legacy user_gesture) is checked by dispatch_remote.
        item, key = self._pending_for_context(origin, context)
        store = self._pending_store()
        token = request.get("pending_token")
        if not item or not isinstance(token, str) or not secrets.compare_digest(item["token"], token):
            return {"ok": False, "error": "session_changed"}
        # Saved for the origin it was typed on, also when the sign-in landed on
        # another subdomain of the same site; the confirmation names that origin.
        origin = key[1]
        # Save panel extras: the username the user edited (replaces the captured one) and the existing
        # login to update instead of the one the app would pick. Both are checked before any vault access.
        edited = request.get("username")
        if edited is not None and (not isinstance(edited, str) or len(edited) > 512 or "\0" in edited):
            return {"ok": False, "error": "invalid_credential"}
        target = request.get("entry_id")
        if target is not None and (not isinstance(target, str) or not target or len(target) > 128):
            return {"ok": False, "error": "invalid_entry_id"}
        if not self.ensure_unlocked():
            return {"ok": False, "error": "user_cancelled"}
        if self._pending_store().get(key) is not item:
            # It expired (or was dismissed) while the unlock prompt was open: its password is already erased.
            return {"ok": False, "error": "session_changed"}
        lease = self.guard.lease()
        refusal, lookalike_host = self._lookalike_save_refusal(origin, request)
        if refusal is not None:
            return refusal  # the capture stays pending for the confirmed retry
        username, password = (item["username"] if edited is None else edited), item["password"]
        if not item["username"]:
            # A password-only capture updates a login the user picked; it never creates one (nameless or named by
            # the page), and the chosen login keeps its own username whatever the page sends.
            if target is None:
                return {"ok": False, "error": "entry_required"}
            return self._save_pending_into(item, key, origin, target, None, password, lease, lookalike_host)
        if target is not None:
            return self._save_pending_into(item, key, origin, target, username, password, lease, lookalike_host)
        status = self._submission_status(origin, username, password)
        if status == "exact":
            item["password"] = ""
            store.pop(key, None)
            return self._already_saved(origin, username, request)
        updating = status == "password_changed"
        if not updating:
            full = self._item_limit_full()
            if full is not None:
                return full
        target = self._update_target(origin, username) if updating else None
        approved = self._confirm_browser_save(origin, username, updating=updating, lookalike_host=lookalike_host,
                                              target=target)
        self.require_lease(lease)
        if not approved:
            return {"ok": False, "error": "user_cancelled"}
        written = self._write_browser_save(origin, username, password, request)
        if isinstance(written, dict) and not written.get("ok"):
            return written  # the vault filled up meanwhile: keep the pending save for after an upgrade
        item["password"] = ""
        store.pop(key, None)
        if isinstance(written, dict):
            return written
        self.refresh_entries()
        self._touch_secret()
        return {"ok": True, "status": written}

    def _site_login_ids(self, origin: str) -> set[str]:
        """Ids of the website logins whose URL rows match ``origin`` (the capture's or the tab's)."""
        ids: set[str] = set()
        for entry in self.session.items.find_web_candidates(origin):
            if match_rank(entry_urls(entry), origin) is not None:
                ids.add(str(entry["id"]))
        return ids

    def _save_pending_into(self, item, key, origin, entry_id, username, password, lease, lookalike_host):
        """Update the login the user chose in the save panel with the pending capture.

        The login must match the capture's origin, as the fill candidates do; anything else is refused with
        ``entry_not_for_site`` and the capture stays pending. The desktop confirmation still asks.
        ``username`` None (a password-only capture) keeps the login's own username."""
        if entry_id not in self._site_login_ids(origin):
            return {"ok": False, "error": "entry_not_for_site"}
        entry = self.session.get_entry(entry_id)
        keep_username = username is None
        try:
            if keep_username:
                username = str(entry.get("username") or "") if entry else ""
            same = bool(entry) and entry.get("username") == username and entry.get("password") == password
            target = (str(entry.get("label") or ""), str(entry.get("username") or "")) if entry else ("", "")
        finally:
            if entry:
                entry.clear()
        store = self._pending_store()
        if same:
            item["password"] = ""
            store.pop(key, None)
            return {"ok": True, "status": "existing"}
        approved = self._confirm_browser_save(origin, username, updating=True, lookalike_host=lookalike_host,
                                              target=target)
        self.require_lease(lease)
        if not approved:
            return {"ok": False, "error": "user_cancelled"}
        if entry_id not in self._site_login_ids(origin):  # deleted or changed while the dialog was open
            return {"ok": False, "error": "entry_not_for_site"}
        if not self.session.update_entry_fields(entry_id, username=None if keep_username else username,
                                                password=password):
            return {"ok": False, "error": "entry_not_for_site"}
        item["password"] = ""
        store.pop(key, None)
        self.refresh_entries()
        self._touch_secret()
        return {"ok": True, "status": "updated", "entry_id": entry_id}

    def _passkey_hint_browser(self, request, origin, context):
        """Popup hint: ``supported`` = the site is in the bundled passkey directory, ``has_passkey`` = the vault
        already holds a passkey for the origin's registrable domain. Unlocked only (never prompts), no secrets."""
        from . import site_features

        if not self._session_available():
            return {"ok": False, "error": "locked"}
        if not self._probe_allowed(origin):  # a content script could ask it repeatedly (finding W-L2)
            return self._probe_limited()
        host = _split_url(origin)[1]
        try:
            domain = base_domain(host)
        except (OriginError, ValueError):
            domain = ""
        return {"ok": True, "supported": site_features.load().supports(host, "passkey"),
                "has_passkey": bool(domain) and domain in site_features.passkey_domains(self.session)}

    def _site_logins_browser(self, request, origin, context):
        """The popup's list for the active tab's top-frame origin: titles and usernames, never secrets.

        Only while unlocked (it never prompts); at most 20; fill-never logins are left out, as in the in-page
        picker. Filling a chosen login reuses ``begin_browser`` + ``get_browser`` from the tab's own frame."""
        if not self._session_available():
            return {"ok": False, "error": "locked"}
        # Any top-frame content script can send this (the native host cannot tell the popup from a page), so it
        # shares the per-site probe budget of check_browser: no unbounded username listing (finding W-L2).
        if not self._probe_allowed(origin):
            return self._probe_limited()
        page_url = self._page_url(request, origin)
        rows = []
        for entry in self.session.items.find_web_candidates(page_url):
            if enforced_policy(entry)["fill"] == "never":
                continue
            rank = match_rank(entry_urls(entry), page_url)
            if rank is None:
                continue
            rows.append((rank, not entry.get("favorite", False), {
                "entry_id": str(entry["id"]), "title": str(entry.get("label", ""))[:256],
                "username": str(entry.get("username", ""))[:512]}))
        rows.sort(key=lambda r: (r[0], r[1], r[2]["title"].casefold(), r[2]["username"].casefold()))
        return {"ok": True, "logins": [row for _rank, _fav, row in rows[:20]]}

    @staticmethod
    def _item_limit_reply(limit: int) -> dict[str, Any]:
        """Structured refusal for a new login on a full free vault (the extension shows ``message``)."""
        return {"ok": False, "error": "item_limit", "limit": int(limit),
                "message": f"Your free LocalGateKeys holds {int(limit)} items. Upgrade to Pro for unlimited."}

    def _item_limit_full(self) -> dict[str, Any] | None:
        """The item-limit reply when a new login cannot be added; checked before the desktop confirmation."""
        session = self.session
        limit = getattr(session, "item_limit", None)
        if limit is None:
            return None
        # Same count as the create gate: waiting items take no place, the user's other vaults do (L6.7).
        counter = getattr(session, "usable_item_count", None)
        count = counter() if callable(counter) else session.live_item_count()
        if count >= limit:
            return self._item_limit_reply(limit)
        return None

    def _lookalike_save_refusal(self, origin: str, request: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        """Review R1: classify the save origin in the app, after unlock, before any write.

        A capture made while the vault was locked had no verdict, so the page
        showed no guard. On a lookalike the save is refused with the verdict
        (``lookalike_site``) until the extension has asked the guard question and
        sends ``lookalike_confirmed``; an older extension simply cannot save there.
        Returns (refusal or None, imitated host for the desktop confirmation;
        "" for a mixed-script address that imitates no saved site).
        """
        verdict = self._site_verdict(origin)
        if verdict.get("kind") != "lookalike":
            return None, None
        host = verdict.get("matched") or ""
        if request.get("lookalike_confirmed") is True:
            return None, host
        refusal = {key: value for key, value in verdict.items() if key != "ok"}
        return {"ok": False, "error": "lookalike_site", **refusal}, None

    def _update_target(self, origin: str, username: str) -> tuple[str, str] | None:
        """``(title, current username)`` of the login an automatic password update replaces."""
        entries = self.session.find_web(origin)
        try:
            for entry in entries:
                if entry.get("username") == username:
                    return str(entry.get("label") or ""), str(entry.get("username") or "")
        finally:
            for entry in entries:
                entry.clear()
        return None

    @staticmethod
    def _target_lines(target: tuple[str, str] | None, username: str) -> str:
        """The login being overwritten, named in the trusted dialog (finding W-L1): the page picks ``entry_id``."""
        if target is None:
            return ""
        title, current = (" ".join(str(part).split())[:200] for part in target)
        lines = f"Login to update: {title or '(untitled)'}\nIts current username: {current or '(none)'}\n"
        if current != username:
            lines += f"The username will change from {current or '(none)'} to {username or '(none)'}.\n"
        return lines

    def _confirm_browser_save(self, origin: str, username: str, *, updating: bool,
                              lookalike_host: str | None = None, target: tuple[str, str] | None = None) -> bool:
        """The trusted desktop confirmation for every browser save (SECURITY.md).

        The in-page Save button lives in a page the site controls (it can be
        imitated or clickjacked), so a new login is confirmed here with the
        canonical origin and username, exactly like a replaced password. An update names the login it
        overwrites (``target``: title and current username).
        """
        if lookalike_host is not None:
            # The user already answered the in-page guard; the trusted dialog says it again.
            profile = self.active_profile.name  # type: ignore[attr-defined]  # host attribute
            warning = (f"Warning: {origin} looks like {lookalike_host}, which you saved, but it is a different site."
                       if lookalike_host else
                       f"Warning: {origin} mixes letters from different alphabets, a common phishing trick.")
            return bool(safe_confirm(self.ui, "Save login on a lookalike site?",
                f"Profile: {profile}\nOrigin: {origin}\nUsername: {username or '(none)'}\n"
                f"{self._target_lines(target, username)}\n"
                f"{warning} Save this login for it anyway?"))
        if updating:
            return bool(safe_confirm(self.ui, "Update password?",
                f"Profile: {self.active_profile.name}\nOrigin: {origin}\nUsername: {username}\n"
                f"{self._target_lines(target, username)}\n"
                "Replace the stored password? The previous password is kept in encrypted history."))
        return bool(safe_confirm(self.ui, "Save new login?",
            f"Profile: {self.active_profile.name}\nOrigin: {origin}\nUsername: {username or '(none)'}\n\n"
            "Save this login from the browser in LocalGateKeys?"))

    # -- password-guess oracle limits ---------------------------------------
    # check_browser / capture_browser need no gesture (they run on form
    # submit). They no longer compare the password (they answer only new /
    # exists, audit M-3), but they still reveal whether a username is saved
    # for the origin, so bound how often they answer.
    #
    # Limits are per origin and per registrable domain (one site with many
    # subdomains), so one site cannot use up the budget of the others. The
    # global cap is only a backstop against many sites at once, and even then
    # every site keeps a small reserved share (PROBE_RESERVE_PER_SITE) up to a
    # hard ceiling that bounds memory.
    PROBE_WINDOW = 60.0
    PROBE_LIMIT_PER_ORIGIN = 10
    PROBE_LIMIT_PER_SITE = 15
    PROBE_LIMIT_TOTAL = 60
    PROBE_RESERVE_PER_SITE = 3
    PROBE_HARD_LIMIT = 240

    @staticmethod
    def _probe_site(origin: str) -> str:
        """The registrable domain of an origin (scheme and port kept apart); the origin itself as a fallback."""
        try:
            scheme, host, port, _, _ = _split_url(origin)
            base = base_domain(host)
        except (OriginError, ValueError):
            return origin
        return f"{scheme}://{base}:{port}" if base and "." in base else origin

    def _probe_allowed(self, origin: str) -> bool:
        log = getattr(self, "_probe_log", None)
        if log is None:
            log = []
            self._probe_log = log
        now = time.monotonic()
        log[:] = [entry for entry in log if now - entry[0] < self.PROBE_WINDOW]
        site = self._probe_site(origin)
        same_origin = sum(1 for entry in log if entry[1] == origin)
        same_site = sum(1 for entry in log if entry[2] == site)
        if same_origin >= self.PROBE_LIMIT_PER_ORIGIN or same_site >= self.PROBE_LIMIT_PER_SITE:
            return False
        if len(log) >= self.PROBE_HARD_LIMIT:
            return False
        if len(log) >= self.PROBE_LIMIT_TOTAL and same_site >= self.PROBE_RESERVE_PER_SITE:
            return False
        log.append((now, origin, site))
        return True

    @staticmethod
    def _probe_limited() -> dict[str, Any]:
        return {"ok": False, "error": "rate_limited",
                "message": "Too many login checks from this site. Wait a minute and try again."}

    def _check_browser(self, request, origin, context):
        if not self._session_available(): return {"ok": True, "locked": True, "status": "locked", "match": False}
        if not self._probe_allowed(origin): return self._probe_limited()
        username = self._validate_remote_text(request.get("username"), "username", 512, True)
        # Validated like before, but never compared here (audit M-3): only the desktop save compares.
        self._validate_remote_text(request.get("password"), "password", 4096, False)
        entries = self.session.find_web(origin)
        try:
            status = self._account_status(entries, username)
            show = all(normalized_policy(e.get("policy"))["save_prompts"] for e in entries if e["username"] == username)
        finally:
            for entry in entries: entry.clear()
        # ``match`` stays in the reply for older extensions and is always false.
        return {"ok": True, "locked": False, "match": False, "status": status, "prompt": show}

    def _saved_web_origins(self) -> list[str]:
        """Every URL row of every saved web login (the legacy origin when a login has none)."""
        saved: dict[str, None] = {}  # insertion-ordered: the order breaks ties in lookalike.classify
        for summary in self.session.summaries():  # type: ignore[attr-defined]  # host attribute
            if summary.kind != "web" or getattr(summary, "locked", False):
                continue  # a login waiting for Pro takes no part in site checks (L4)
            for row in entry_urls({"scope": summary.scope}):
                saved.setdefault(row["url"], None)
        return list(saved)

    def _forget_site_verdicts(self) -> None:
        """Lock hook: drop every saved origin the phishing shield parsed and cached."""
        from . import lookalike

        lookalike.clear_cache()

    def _classify_site_browser(self, request, origin, context):
        """Verified / related / lookalike / new for the page origin (phishing shield).

        Computed here with the vault's saved origins, which never leave the app: the
        reply is the verdict, plus for a lookalike the host it imitates (the guard
        panel names it) and, for ``other-suffix``, an opaque id of the origin pair
        so the extension can remember a "same account" answer. A locked vault is
        never unlocked for this; the extension then shows no state.
        """
        from . import lookalike

        if not self._session_available():
            lookalike.clear_cache()
            return {"ok": True, "locked": True}
        return self._site_verdict(origin)

    def _site_verdict(self, origin: str) -> dict[str, Any]:
        """The classify_site_browser reply for an unlocked vault (see above)."""
        from . import lookalike

        verdict = lookalike.classify(origin, self._saved_web_origins())
        reply: dict[str, Any] = {"ok": True, "kind": verdict.kind, "reason": verdict.reason}
        if verdict.kind == "lookalike":
            matched = None
            if verdict.matched is not None:
                try:
                    raw = verdict.matched if "://" in verdict.matched else f"https://{verdict.matched}"
                    matched = _split_url(raw)[1]
                except OriginError:
                    matched = None
            reply["matched"] = matched
            if verdict.reason == "other-suffix" and verdict.matched is not None:
                # Keyed with the vault's data key: guessing pairs from a list of
                # popular sites tells a reader of the browser profile nothing.
                reply["pair"] = self.session.site_pair_id(origin, verdict.matched)
        return reply

    def _new_site_username_browser(self, request, origin, context):
        """Ruling T4b: is the username typed on a new site saved for another site?

        The extension asks only on the user's own submit of a username the user
        typed, once per page. The answer is a bare yes/no, never which site, and
        only for a page whose verdict is ``unknown`` (no saved or similar site).
        It is a username oracle in principle, so it needs the user-gesture flag,
        an unlocked vault (never prompts) and the per-site probe budget.
        """
        from . import lookalike

        if request.get("user_gesture") is not True:
            return {"ok": False, "error": "user_gesture_required"}
        username = request.get("username")
        if not isinstance(username, str) or not username.strip() or len(username) > 512 or "\x00" in username:
            raise ValueError("username is invalid")
        if not self._session_available():
            return {"ok": True, "elsewhere": False}
        if not self._probe_allowed(origin):
            return self._probe_limited()
        if lookalike.classify(origin, self._saved_web_origins()).kind != "unknown":
            return {"ok": True, "elsewhere": False}
        wanted = username.strip().casefold().encode("utf-8")
        found = False
        for summary in self.session.summaries():
            if summary.kind == "web" and not getattr(summary, "locked", False) and hmac.compare_digest(summary.username.strip().casefold().encode("utf-8"), wanted):
                found = True
        return {"ok": True, "elsewhere": found}

    def _store_site_icon(self, entry_id, request) -> None:
        """Keep the page icon the extension read from the browser's own cache.

        Best effort: a missing or invalid icon never affects saving or filling.
        """
        encoded = request.get("site_icon")
        if not isinstance(encoded, str) or not encoded or len(encoded) > 90_000:
            return
        try:
            import base64

            from .site_icon import normalize_site_icon
            png = normalize_site_icon(base64.b64decode(encoded, validate=True))
            if self.session.set_entry_icon(entry_id, png) and hasattr(self, "refresh_entries"):
                self.refresh_entries()
        except Exception as exc:
            from .error_log import log_exception
            log_exception("site-icon", exc)

    def _save_browser(self, request, origin, context):
        # Gesture proof (nonce or legacy user_gesture) is checked by dispatch_remote.
        username = self._validate_remote_text(request.get("username"), "username", 512, True)
        password = self._validate_remote_text(request.get("password"), "password", 4096, False)
        # A stale page save banner may not silently unlock another person's vault.
        # The extension's manual save sends no session_id; one that is sent,
        # even an empty one, must name the current lease.
        if request.get("session_id") is not None:
            if not self._session_id_matches(request.get("session_id"), self.guard.lease()): raise StaleSession()
        if not self.ensure_unlocked(): return {"ok": False, "error": "user_cancelled"}
        return self._save_browser_login(request, origin, context, username, password)

    def _save_browser_login(self, request, origin, context, username: str, password: str) -> dict[str, Any]:
        """The save path once the vault is open: lookalike guard, desktop confirmation, write (save_browser and
        save_generated_browser)."""
        lease = self.guard.lease()
        refusal, lookalike_host = self._lookalike_save_refusal(origin, request)
        if refusal is not None: return refusal
        status = self._submission_status(origin, username, password)
        if status == "exact":
            self._clear_pending_for_context(origin, context)
            return self._already_saved(origin, username, request)
        updating = status == "password_changed"
        if not updating:
            full = self._item_limit_full()
            if full is not None:
                return full
        target = self._update_target(origin, username) if updating else None
        approved = self._confirm_browser_save(origin, username, updating=updating, lookalike_host=lookalike_host,
                                              target=target)
        self.require_lease(lease)
        if not approved: return {"ok": False, "error": "user_cancelled"}
        written = self._write_browser_save(origin, username, password, request)
        if isinstance(written, dict) and not written.get("ok"):
            return written
        self._clear_pending_for_context(origin, context)
        if isinstance(written, dict):
            return written
        self.refresh_entries()
        self._touch_secret()
        return {"ok": True, "status": written}

    # -- recently generated passwords (contract 2026-12-01, G6/G7) ----------
    GENERATED_RECORD_WINDOW = 60.0
    GENERATED_RECORD_LIMIT = 30
    GENERATED_OFFER_SECONDS = 86400

    def _broker_clipboard(self) -> Any:
        """The app's clipboard guard (clears only what it wrote, after the app's timeout); None without one."""
        return getattr(self, "clipboard", None)

    def _generated_record_allowed(self) -> bool:
        """A bound on record requests (a page script can reach the worker): 30 a minute for all sites together."""
        log = getattr(self, "_generated_record_log", None)
        if log is None:
            log = []
            self._generated_record_log = log
        now = time.monotonic()
        log[:] = [stamp for stamp in log if now - stamp < self.GENERATED_RECORD_WINDOW]
        if len(log) >= self.GENERATED_RECORD_LIMIT:
            return False
        log.append(now)
        return True

    def _record_generated_browser(self, request, origin, context):
        """Keep a password the extension generated and the user took (page fill or popup copy); never prompts.

        With ``clear: true`` and ``via: "copy"`` the app writes the clipboard itself through its clipboard guard,
        which clears it after the app's timeout only if nothing else was copied since (G7). The reply never
        carries the value. A value already in the list is not recorded again and not copied (the popup copies)."""
        from . import generated_history as gh
        from .app import generated_store

        value = request.get("value")
        via = request.get("via")
        clear = request.get("clear", False)
        if not gh.valid_value(value) or via not in ("fill", "copy") or not isinstance(clear, bool):
            return {"ok": False, "error": "invalid"}
        if not self._session_available():
            return {"ok": False, "error": "locked"}
        if not self._generated_record_allowed():
            return self._probe_limited()
        session = self.session
        if any(entry["value"] == value for entry in generated_store.read(session)):
            return {"ok": True, "recorded": False}
        if not generated_store.record(session, value, origin=origin or None):
            return {"ok": True, "recorded": False}
        clipboard = self._broker_clipboard()
        seconds = int(getattr(clipboard, "timeout_seconds", 0) or 0) if clipboard is not None else 0
        if clear and via == "copy":
            if clipboard is None:
                return {"ok": True, "recorded": False}
            clipboard.copy(value)
        return {"ok": True, "recorded": True, "clear_seconds": seconds}

    def _origin_has_login(self, origin: str) -> bool:
        """Whether a saved web login matches ``origin`` (the popup list's rule), travel-hidden logins included,
        so the offer never tells that a hidden login exists (G8)."""
        entries = self.session.all_entries()
        try:
            return any(entry.get("kind", "web") == "web" and match_rank(entry_urls(entry), origin) is not None
                       for entry in entries if isinstance(entry, dict))
        finally:
            for entry in entries:
                if isinstance(entry, dict):
                    entry.clear()

    def _generated_offer_browser(self, request, origin, context):
        """The popup's "Save the password you generated here": yes when the list has an entry for exactly this
        origin from the last 24 hours and no saved login matches the origin. Never returns the value."""
        from .app import generated_store

        if not self._session_available():
            return {"ok": False, "error": "locked"}
        if not self._probe_allowed(origin):  # any top-frame script can ask (as for site_logins_browser)
            return self._probe_limited()
        now = int(time.time())
        entry = next((e for e in generated_store.read(self.session, now)
                      if e.get("origin") == origin and e["created_at"] >= now - self.GENERATED_OFFER_SECONDS), None)
        if entry is None or self._origin_has_login(origin):
            return {"ok": True, "offer": False}
        return {"ok": True, "offer": True, "entry_id": entry["id"]}

    def _save_generated_browser(self, request, origin, context):
        """Save a login for the tab's origin with a generated password from the list (gesture-gated, interactive,
        confirmed in the app like every browser save). The entry leaves the list once the login holds it (G2)."""
        from . import generated_history as gh
        from .app import generated_store

        entry_id = request.get("entry_id")
        if not isinstance(entry_id, str) or not gh.valid_id(entry_id):
            return {"ok": False, "error": "invalid_entry_id"}
        username = self._validate_remote_text(request.get("username", ""), "username", 512, True)
        if not self.ensure_unlocked():
            return {"ok": False, "error": "user_cancelled"}
        entry = generated_store.find(self.session, entry_id)
        if entry is None:
            return {"ok": False, "error": "not_found"}
        if entry.get("origin") != origin:
            return {"ok": False, "error": "entry_not_for_site"}
        return self._save_browser_login(request, origin, context, username, entry["value"])
