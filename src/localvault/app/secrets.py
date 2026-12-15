"""Secret actions for the WebView UI: re-authentication, reveal, copy, 2FA, favorite, trash, open website.

Every flow mirrors the Tk app (``agent._copy_selected_login_field``,
``detail_pane._toggle_password``, ``copy_selected_totp_clicked``,
``delete_selected_clicked``, ``runtime_actions.reauthenticate``): a lease is
taken first and re-checked after every prompt, and the credential ``revision``
pins the exact item the user selected.
"""
from __future__ import annotations

import time
import webbrowser
from typing import Any

from .. import waiting_items
from ..access_policy import enforced_policy
from ..api.result import ApiError, totp_locked_extra
from ..collections import display_name
from ..i18n import t
from ..item_schema import validate_bookmark_url, web_page_address
from ..session_guard import StaleSession
from ..shell.overview_model import age_text
from ..totp import TotpError, generate_totp
from ..totp_lock import TotpLocked, has_totp, is_sealed, locked_state
from ..travel import hidden_id_set, visible_collections
from ..vault import FactorMismatch, FactorRequired, InvalidMasterPassword, VaultError
from .catalog import _summary_title, kind_label
from .presentation import safe_typed_fields
from .setting_links import clipboard_result
from .ui_port import confirm_action

ROUTINE_REAUTH_GRACE_SECONDS = 120
REVEAL_SECONDS = 30
SESSION_CHANGED = "secrets.sessionChangedOrExpiredAction"
OPEN_WEBSITE_TEXT = ("secrets.thisOpensTheSelectedUrl")


def _format_code(code: str) -> str:
    half = len(code) // 2
    return f"{code[:half]} {code[half:]}"


def _locked_extra(session: Any, config: Any) -> dict[str, Any] | None:
    """The shared collection whose 2FA lock holds a sealed ``config`` that cannot be opened now."""
    finder = getattr(session, "totp_locked_collection", None)
    cid = finder(config) if finder is not None else None
    if not cid:
        return None
    return {"collection_id": cid, "collection_name": str(session.totp_collection_name(cid))}


def opened_config(session: Any, config: dict[str, Any]) -> dict[str, Any]:
    """``config`` with its plain secret: a sealed one is opened with the unlocked 2FA key (spec section 4);
    ``ApiError("totp_locked")`` while 2FA is locked. Clears ``config`` when it hands back an opened copy."""
    if not is_sealed(config):
        return config
    try:
        return session.totp_plain(config)
    except TotpLocked as exc:
        raise ApiError("totp_locked", t("totpLock.err.locked"), extra=totp_locked_extra(exc)) from None
    except VaultError:
        raise ApiError("invalid_totp", t("secrets.invalidSetupKey")) from None
    finally:
        config.clear()


def live_code(config: dict[str, Any]) -> dict[str, Any]:
    """The current code for a 2FA setup (shown, not copied); clears ``config``."""
    period = int(config.get("period", 30) or 30)
    try:
        code, remaining = generate_totp(config["secret"], digits=int(config.get("digits", 6)),
                                        period=period, algorithm=str(config.get("algorithm", "SHA1")))
    except (TotpError, ValueError):
        raise ApiError("invalid_totp", t("secrets.invalidSetupKey")) from None
    finally:
        config.clear()
    return {"code": _format_code(code), "remaining": remaining, "period": period}


COPY_ONCE_SECONDS = 10


def refuse_travel_hidden(session: Any, item_id: Any) -> None:
    """Item endpoints refuse an id travel mode hides on this device (a stale selection, a deep link, a palette
    entry kept from before travel mode was turned on), like list and search leave it out (contract 2.3)."""
    if str(item_id) in hidden_id_set(session):
        raise ApiError("not_found", t("travel.hiddenItem"))


def refuse_waiting(session: Any, item_id: Any) -> None:
    """Item endpoints that read a secret, edit, share or fill refuse an item waiting for Pro (``item_locked``).

    The primitives refuse it too (``ItemLocked``); this gives the page the same answer before any prompt."""
    if waiting_items.is_waiting(session, item_id):
        raise ApiError("item_locked", t("locked.itemWaits"))


def waiting_detail(session: Any, summary: Any, title: str, subtitle: str) -> dict[str, Any]:
    """The detail of an item waiting for Pro: metadata only (title, kind, website or app, username visible but not
    copyable, tags, favourite), the banner and the actions it allows (L4: use a free place or get Pro, export, delete).
    """
    kind = str(summary.kind)
    scope = summary.scope if isinstance(getattr(summary, "scope", None), dict) else {}
    origin = str(scope.get("origin") or "") if kind == "web" else ""
    target = web_page_address(scope) if kind == "web" else str(scope.get("exe_path") or "")
    places = waiting_items.free_places(session)
    can_use = waiting_items.may_use_free_place(session, summary.id)
    actions = ["use_free_place" if can_use else "get_pro", "export", "trash"]
    if can_use:
        actions.insert(1, "get_pro")
    return {
        "kind": kind, "title": title, "subtitle": subtitle, "locked": True,
        "username": str(getattr(summary, "username", "") or ""), "target": target, "origin": origin or None,
        "tags": [str(tag) for tag in getattr(summary, "tags", ()) or ()],
        "favorite": bool(getattr(summary, "favorite", False)), "fields": [], "has_password": False,
        "has_totp": False, "notes": None,
        "waiting": {"banner": t("locked.detailBanner"), "free_places": places or 0,
                    "limit": int(getattr(session, "item_limit", 0) or 0), "can_use": can_use,
                    "free_line": t("importWorkflow.freeSlotsLeft", count=places or 0) if can_use else "",
                    "no_place": "" if can_use else t("locked.noFreePlace",
                                                     limit=int(getattr(session, "item_limit", 0) or 0))},
        "actions": actions,
    }


def _copy_once_used(controller: Any) -> set[str]:
    """Logins whose secret was copied once in this unlock session (access rule "copy once"); cleared on lock."""
    used = getattr(controller, "_copy_once_used", None)
    if not isinstance(used, set):
        used = set()
        controller._copy_once_used = used
        hooks = getattr(controller, "on_lock", None)
        if isinstance(hooks, list):
            hooks.append(used.clear)
    return used

class SecretService:
    def __init__(self, controller: Any, port: Any, *, hello: Any = None) -> None:
        self._controller = controller
        self._port = port
        self._hello = hello  # the browser host passes Hello wrapped so the vault lock is free while it waits

    # -------------------------------------------------------------- helpers
    def _session_and_lease(self) -> tuple[Any, Any]:
        controller = self._controller
        if not controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        try:
            lease = controller.guard.lease()
            controller.require_lease(lease)
        except StaleSession:
            raise ApiError("session_changed", t(SESSION_CHANGED)) from None
        return controller.session, lease

    def _require(self, lease: Any) -> None:
        try:
            self._controller.require_lease(lease)
        except StaleSession:
            raise ApiError("session_changed", t(SESSION_CHANGED)) from None

    @staticmethod
    def _credential(session: Any, ref: dict[str, Any]) -> dict[str, Any]:
        if ref.get("source") != "credential":
            raise ApiError("not_login", t("secrets.selectALoginBeforeCopying"))
        refuse_travel_hidden(session, ref["id"])
        refuse_waiting(session, ref["id"])
        detail = session.credential_detail(ref["id"])
        if detail is None:
            raise ApiError("not_found", t("share.thisItemNoLongerExists"))
        if not isinstance(detail.get("revision"), int):
            detail.clear()
            raise ApiError("changed", t("secrets.thisCredentialCannotBeVerified"))
        return detail

    def reauthenticate(self, title: str, lease: Any, *, allow_hello: bool = False, fresh: bool = False) -> None:
        """Re-authentication; ``allow_hello`` lets Windows Hello stand in for the master password. Raises when not authorized.

        ``fresh`` always asks (Hello or password) and skips the routine grace another action left: a passkey's
        user-verification flag must come from a check made for that ceremony.
        """
        controller = self._controller
        self._require(lease)
        now = controller._clock()
        if allow_hello:
            stamp, until = controller.routine_reauth
            if not fresh and stamp == controller.guard.stamp() and now < until:
                controller.touch()
                return
            hello = self._hello or getattr(controller, "hello_reauth", None)
            if hello is not None and hello(title, lease):
                self._require(lease)
                controller.touch()
                controller.routine_reauth = (controller.guard.stamp(), now + ROUTINE_REAUTH_GRACE_SECONDS)
                return
        profile = controller.profiles.active_profile()
        # The port hands over a SecretText this method owns: it is wiped however the check ends.
        password = self._port.ask_password(
            title, t("secrets.profileEnterTheMasterPassword", v1=profile.name if profile else ''))
        try:
            self._require(lease)
            if password is None:
                raise ApiError("cancelled", t("error.cancelled"))
            from .factors import YubiKeyFailure, verify_password_with_factors

            try:
                # A v4 vault's key file / YubiKey are the ones the session holds since its unlock; a session
                # opened by Windows Hello, a security key or the camera holds none and asks for them now.
                verify_password_with_factors(controller, controller.session, password)
            except YubiKeyFailure as exc:
                raise exc.api_error() from None
            except (FactorRequired, FactorMismatch) as exc:
                self._port.notify("error", t("unlockMethods.notAuthorized"), str(exc))
                code = "factor_required" if isinstance(exc, FactorRequired) else "factor_mismatch"
                raise ApiError(code, str(exc)) from None
            except (InvalidMasterPassword, VaultError):
                self._port.notify("error", t("unlockMethods.notAuthorized"), t("unlockMethods.masterPasswordDidNotMatch"))
                raise ApiError("not_authorized", t("unlockMethods.masterPasswordDidNotMatch")) from None
        finally:
            if password is not None:
                password.wipe()
        self._require(lease)
        controller.touch()
        if allow_hello:
            controller.routine_reauth = (controller.guard.stamp(), now + ROUTINE_REAUTH_GRACE_SECONDS)

    def _clipboard_result(self, copied: str) -> dict[str, Any]:
        return clipboard_result(copied, self._controller.clipboard)

    def _copy_secret(self, value: str, lease: Any, *, once_id: str | None = None) -> None:
        self._require(lease)
        if once_id is not None:
            # Access rule "copy once": a short clipboard life, and the next copy of this login's secrets in
            # this unlock session asks for the master password (contract 4.1).
            copy_for = getattr(self._controller.clipboard, "copy_for", None)
            if callable(copy_for):
                copy_for(value, COPY_ONCE_SECONDS)
            else:
                self._controller.clipboard.copy(value)
            _copy_once_used(self._controller).add(once_id)
        else:
            self._controller.clipboard.copy(value)
        self._controller.touch()

    def _copy_once_gate(self, ref: dict[str, Any], copy_once: bool, lease: Any) -> bool:
        """Strict re-authentication for a further copy of a "copy once" login; True when the rule applies."""
        if not copy_once:
            return False
        if ref["id"] in _copy_once_used(self._controller):
            self.reauthenticate(t("access.copyAgain"), lease, allow_hello=False)
        return True

    # --------------------------------------------------------------- detail
    def detail(self, ref: dict[str, Any]) -> dict[str, Any]:
        session, _lease = self._session_and_lease()
        refuse_travel_hidden(session, ref["id"])
        summary = next((s for s in session.item_service.all_metadata_summaries() if str(s.id) == ref["id"]), None)
        if summary is None:
            raise ApiError("not_found", t("share.thisItemNoLongerExists"))
        title = _summary_title(summary) or "Untitled"
        subtitle = self._subtitle(session, summary)
        if getattr(summary, "locked", False):
            return waiting_detail(session, summary, title, subtitle)
        tags = [str(t) for t in getattr(summary, "tags", ()) or ()]
        if ref["source"] == "typed":
            item = session.item_service.get_item(ref["id"]) or {}
            fields = safe_typed_fields(str(summary.kind), item.get("payload"))
            return {"kind": str(summary.kind), "title": title, "subtitle": subtitle,
                    "fields": [list(row) for row in fields], "tags": tags,
                    "favorite": bool(getattr(summary, "favorite", False))}
        detail = self._credential(session, ref)
        try:
            policy = enforced_policy(detail)
            strict = bool(policy.get("require_master_password"))
            scope_raw = detail.get("scope")
            scope: dict[str, Any] = scope_raw if isinstance(scope_raw, dict) else {}
            kind = str(detail.get("kind", "web"))
            origin = str(scope.get("origin") or "") if kind == "web" else ""
            target = web_page_address(scope) if kind == "web" else str(scope.get("exe_path") or "")
            return {
                "kind": kind, "title": title, "subtitle": subtitle, "username": str(detail.get("username") or ""),
                "has_password": True, "has_totp": has_totp(detail.get("totp")),
                "totp_locked": locked_state(session, detail.get("totp")),
                "strict": strict, "notes": None if strict else str(detail.get("notes") or ""),
                "tags": tags, "target": target, "origin": origin or None,
                "favorite": bool(detail.get("favorite")),
                "actions": (["open_website"] if origin else []) + (["fill"] if kind == "desktop" else []) + ["edit"],
            }
        finally:
            detail.clear()

    @staticmethod
    def _subtitle(session: Any, summary: Any) -> str:
        parts = [kind_label(str(summary.kind))]
        ids = tuple(getattr(summary, "collection_ids", ()) or ())
        if ids:
            try:
                names = {str(c.get("id")): display_name(str(c.get("name", "")))
                         for c in visible_collections(session, session.collections.list())}
                if names.get(str(ids[0])):
                    parts.append(names[str(ids[0])])
            except Exception:  # noqa: BLE001
                pass
        updated = int(getattr(summary, "updated_at", 0) or 0)
        if updated:
            parts.append(t("detail.updatedAgo", age=age_text(max(0.0, time.time() - updated))))
        return " · ".join(parts)

    # --------------------------------------------------------------- reveal
    def reveal_password(self, ref: dict[str, Any]) -> dict[str, Any]:
        session, lease = self._session_and_lease()
        detail = self._credential(session, ref)
        revision = detail["revision"]
        rules = enforced_policy(detail)
        strict = bool(rules.get("require_master_password"))
        detail.clear()
        # "copy once" after its one copy: showing the password needs the master password, like copying again.
        once_used = rules.get("copy_once") is True and ref["id"] in _copy_once_used(self._controller)
        self.reauthenticate(t("secrets.confirmToRevealThisPassword"), lease, allow_hello=not (strict or once_used))
        self._require(lease)
        try:
            password = session.credential_secret(ref["id"], expected_revision=revision)
        except VaultError as exc:
            raise ApiError("changed", str(exc)) from None
        self._controller.touch()
        return {"password": password, "mask_after": REVEAL_SECONDS}

    # ----------------------------------------------------------------- copy
    def copy(self, ref: dict[str, Any], field: str) -> dict[str, Any]:
        if field == "totp":
            return self._copy_totp(ref)
        if field not in ("username", "password"):
            raise ApiError("invalid", t("secrets.unknownField"))
        session, lease = self._session_and_lease()
        detail = self._credential(session, ref)
        revision = detail["revision"]
        rules = enforced_policy(detail)
        strict = bool(rules.get("require_master_password"))
        username = str(detail.get("username") or "")
        detail.clear()
        once = field == "password" and rules.get("copy_once") is True
        if once and ref["id"] in _copy_once_used(self._controller):
            self._copy_once_gate(ref, True, lease)
        elif field == "password" or strict:
            title = t("secrets.confirmToCopyThisPassword") if field == "password" and not strict else t("loginExtras.openSensitiveCredential")
            self.reauthenticate(title, lease, allow_hello=not strict)
        self._require(lease)
        if field == "password":
            try:
                value = session.credential_secret(ref["id"], expected_revision=revision)
            except VaultError as exc:
                raise ApiError("changed", str(exc)) from None
        else:
            again = session.credential_detail(ref["id"]) or {}
            current = again.get("revision")
            again.clear()
            if current != revision:
                raise ApiError("changed", t("secrets.thisCredentialChangedSelectIt"))
            value = username
        if not value:
            raise ApiError("empty", t("secrets.noIsSavedForThis", field=field))
        if once:
            self._copy_secret(value, lease, once_id=ref["id"])
            return {"message": t("access.copyOnceCleared"), "clear_after": COPY_ONCE_SECONDS}
        self._copy_secret(value, lease)
        return self._clipboard_result(f"{field.capitalize()} copied.")

    def _totp_config(self, session: Any, ref: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
        config, strict, _once = self._totp_rules(session, ref)
        return config, strict

    def _totp_rules(self, session: Any, ref: dict[str, Any]) -> tuple[dict[str, Any] | None, bool, bool]:
        if ref.get("source") == "typed":
            # An app login holds its 2FA key in its payload; it has no access rules of its own.
            refuse_travel_hidden(session, ref["id"])
            refuse_waiting(session, ref["id"])
            item = session.item_service.get_item(ref["id"], include_protected=True)
            if item is None:
                raise ApiError("not_found", t("share.thisItemNoLongerExists"))
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            try:
                totp = payload.get("totp") if item.get("kind") == "app_login" else None
                return (dict(totp) if has_totp(totp) else None), False, False
            finally:
                payload.clear()
        detail = self._credential(session, ref)
        try:
            totp = detail.get("totp")
            rules = enforced_policy(detail)
            strict = bool(rules.get("require_master_password"))
            return ((dict(totp) if has_totp(totp) else None), strict,
                    rules.get("copy_once") is True)
        finally:
            detail.clear()

    def totp(self, ref: dict[str, Any]) -> dict[str, Any]:
        session, _lease = self._session_and_lease()
        config, strict = self._totp_config(session, ref)
        if config is None:
            raise ApiError("no_totp", t("security.notSetUp"))
        if strict:
            config.clear()
            raise ApiError("strict", t("detailPane.hiddenClick"))
        return live_code(opened_config(session, config))

    def _copy_totp(self, ref: dict[str, Any]) -> dict[str, Any]:
        session, lease = self._session_and_lease()
        if ref.get("source") not in ("credential", "typed"):
            raise ApiError("not_login", t("secrets.selectALoginBeforeCopying2"))
        config, strict, once = self._totp_rules(session, ref)
        if config is None:
            raise ApiError("no_totp", t("secrets.thisLoginHasNoTwo"))
        if is_sealed(config) and not session.totp_can_open(config):
            # Locked: no code and no copy-once or re-auth prompt spent on it (spec section 4).
            extra = _locked_extra(session, config)
            config.clear()
            raise ApiError("totp_locked", t("totpLock.err.locked"), extra=extra)
        try:
            if once and ref["id"] in _copy_once_used(self._controller):
                self._copy_once_gate(ref, True, lease)
            elif strict:
                self.reauthenticate(t("loginExtras.openSensitiveCredential"), lease, allow_hello=False)
            config = opened_config(session, config)
            try:
                code, remaining = generate_totp(config["secret"], digits=int(config.get("digits", 6)),
                                                period=int(config.get("period", 30)),
                                                algorithm=str(config.get("algorithm", "SHA1")))
            except (TotpError, ValueError):
                raise ApiError("invalid_totp",
                               t("secrets.theSavedTwoFactorSetup")) from None
        finally:
            config.clear()
        self._copy_secret(code, lease, once_id=ref["id"] if once else None)
        return self._clipboard_result(t("secrets.twoFactorCodeCopiedIt", remaining=remaining))

    # ------------------------------------------------------- item actions
    def set_favorite(self, ref: dict[str, Any], value: bool) -> dict[str, Any]:
        session, lease = self._session_and_lease()
        self._require(lease)
        self._favorite_one(session, ref, value)
        return {"message": t("secrets.addedToFavorites") if value else t("secrets.removedFromFavorites")}

    @staticmethod
    def _favorite_one(session: Any, ref: dict[str, Any], value: bool) -> None:
        refuse_travel_hidden(session, ref["id"])
        try:
            if ref["source"] == "typed":
                session.item_service.set_metadata(ref["id"], favorite=bool(value))
            else:
                session.set_favorite(ref["id"], bool(value))
        except VaultError as exc:
            raise ApiError("vault_error", str(exc)) from None

    def trash(self, ref: dict[str, Any]) -> dict[str, Any]:
        session, lease = self._session_and_lease()
        refuse_travel_hidden(session, ref["id"])  # before its title is shown in the confirm
        summary = next((s for s in session.item_service.all_metadata_summaries() if str(s.id) == ref["id"]), None)
        if summary is None:
            raise ApiError("not_found", t("share.thisItemNoLongerExists"))
        name = _summary_title(summary) or t("secrets.thisItem")
        if not confirm_action(self._port, t("secrets.moveToTrash"), t("secrets.moveToTheTrashYou", name=name), confirm_label=t("confirm.delete"), cancel_label=t("confirm.keep"), danger=False):
            raise ApiError("cancelled", t("error.cancelled"))
        self._require(lease)
        self._trash_one(session, ref)
        self._controller.touch()
        return {"message": t("secrets.movedToTrash", name=name), "undo": {"ids": [str(ref["id"])]}}

    @staticmethod
    def _trash_one(session: Any, ref: dict[str, Any]) -> None:
        refuse_travel_hidden(session, ref["id"])
        try:
            if ref["source"] == "typed":
                session.item_service.delete_item(ref["id"])
            else:
                session.delete(ref["id"])
        except VaultError as exc:
            raise ApiError("vault_error", str(exc)) from None

    # --------------------------------------------------------- bulk actions
    def _bulk(self, refs: list[dict[str, Any]], one: Any) -> list[dict[str, Any]]:
        """Run ``one(session, ref)`` for every ref inside one vault transaction: one save for the whole batch.

        A refusal for one item (an ApiError: gone, read-only, hidden) is reported for that item and the others
        go on. Any other failure, or a failed save, rolls the whole batch back and raises.
        """
        session, lease = self._session_and_lease()
        self._require(lease)
        results: list[dict[str, Any]] = []
        with session.transaction():
            for ref in refs:
                try:
                    one(session, ref)
                except ApiError as exc:
                    results.append({"id": ref["id"], "ok": False, "code": exc.code, "error": exc.message})
                else:
                    results.append({"id": ref["id"], "ok": True})
        if any(row["ok"] for row in results):
            self._controller.touch()
        return results

    def bulk_favorite(self, refs: list[dict[str, Any]], value: bool) -> dict[str, Any]:
        results = self._bulk(refs, lambda session, ref: self._favorite_one(session, ref, value))
        return {"results": results, "done": sum(1 for row in results if row["ok"])}

    def bulk_trash(self, refs: list[dict[str, Any]]) -> dict[str, Any]:
        session, _lease = self._session_and_lease()
        live = {str(s.id) for s in session.item_service.all_metadata_summaries()}
        count = len(refs)
        if not confirm_action(self._port, t("bulk.deleteTitle", count=count, number=str(count)),
                              t("bulk.deleteText"), confirm_label=t("confirm.delete"),
                              cancel_label=t("confirm.keep"), danger=False):
            raise ApiError("cancelled", t("error.cancelled"))

        def one(session: Any, ref: dict[str, Any]) -> None:
            if ref["id"] not in live:
                raise ApiError("not_found", t("share.thisItemNoLongerExists"))
            self._trash_one(session, ref)

        results = self._bulk(refs, one)
        ids = [row["id"] for row in results if row["ok"]]
        return {"results": results, "done": len(ids), "undo": {"ids": ids} if ids else None}

    def use_free_place(self, ref: dict[str, Any]) -> dict[str, Any]:
        """"Use this item": a waiting item takes a free place (with the 2FA conversion an import into one does)."""
        session, lease = self._session_and_lease()
        refuse_travel_hidden(session, ref["id"])
        self._require(lease)
        if not waiting_items.is_waiting(session, ref["id"]):
            raise ApiError("not_found", t("share.thisItemNoLongerExists"))
        try:
            result = waiting_items.use_free_place(session, ref["id"])
        except waiting_items.NoFreePlace as exc:
            raise ApiError("no_free_place", str(exc)) from None
        except VaultError as exc:
            raise ApiError("vault_error", str(exc)) from None
        self._controller.touch()
        message = t("locked.useThisItemDone", name=result["name"] or t("secrets.thisItem"))
        notes = [t("importWorkflow.twoFactorKeysKeptHidden", count=1)] if result["converted"] else []
        return {"message": message, "notes": notes}

    def open_website(self, ref: dict[str, Any]) -> dict[str, Any]:
        session, lease = self._session_and_lease()
        detail = self._credential(session, ref)
        try:
            scope_raw = detail.get("scope")
            scope: dict[str, Any] = scope_raw if isinstance(scope_raw, dict) else {}
            origin = web_page_address(scope)
        finally:
            detail.clear()
        if not origin:
            raise ApiError("no_website", t("secrets.thisLoginHasNoWebsite"))
        try:
            url = validate_bookmark_url(origin)
        except ValueError as exc:
            raise ApiError("invalid", str(exc)) from None
        if not self._port.confirm(t("secrets.openWebsite"), t(OPEN_WEBSITE_TEXT).format(url=url)):
            raise ApiError("cancelled", t("error.cancelled"))
        self._require(lease)
        webbrowser.open(url)
        return {"message": ""}
