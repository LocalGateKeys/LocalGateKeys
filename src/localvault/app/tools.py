"""Password generator and command palette for the WebView UI (no UI toolkit)."""
from __future__ import annotations

import math
import threading
from collections import deque
from typing import Any

from .. import generated_history as gh
from ..api.result import ApiError
from ..i18n import t
from ..password_tools import (
    estimate_strength,
    generate_from_options,
    generate_username,
    load_wordlist,
    normalize_generator_options,
    strength_label,
)
from ..shell.commands import COMMANDS, group_label, palette_results, registered_section_commands
from . import generated_store
from .setting_links import clipboard_result

# How many values the generator made in this unlock are remembered, so ``generator_copy`` records only those
# (contract 2026-12-01, G3: the page cannot plant entries). Cleared on lock.
GENERATED_MEMORY = 50


def generated_this_unlock(controller: Any) -> deque[str]:
    """Values ``GeneratorService.generate`` returned since the last unlock (newest last); cleared on lock."""
    memory = getattr(controller, "_generated_this_unlock", None)
    if not isinstance(memory, deque):
        memory = deque(maxlen=GENERATED_MEMORY)
        controller._generated_this_unlock = memory
        hooks = getattr(controller, "on_lock", None)
        if isinstance(hooks, list):
            hooks.append(memory.clear)
    return memory


class GeneratorService:
    def __init__(self, controller: Any, port: Any = None) -> None:
        self._controller = controller
        # With the page's port, showing or copying a kept generated password asks first (Hello or password).
        self._port = port
        self._lock = threading.Lock()
        generated_this_unlock(controller)

    def _session(self) -> Any:
        """The open vault (its own list: the duress vault's in a duress session), or the usual ``locked``."""
        controller = self._controller
        if not controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        from ..session_guard import StaleSession
        from .secrets import SESSION_CHANGED

        try:
            controller.require_lease(controller.guard.lease())
        except StaleSession:
            raise ApiError("session_changed", t(SESSION_CHANGED)) from None
        return controller.session

    def get(self) -> dict[str, Any]:
        options = normalize_generator_options(self._controller.settings.generator_preferences)
        return {"options": options.as_dict()}

    def generate(self, options: dict[str, Any]) -> dict[str, Any]:
        settings = self._controller.settings
        normalized = normalize_generator_options({**(settings.generator_preferences or {}), **dict(options or {})})
        try:
            value = generate_from_options(normalized)
        except ValueError as exc:
            raise ApiError("invalid", str(exc)) from None
        settings.generator_preferences = normalized.as_dict()
        try:
            settings.save()
        except Exception:  # noqa: BLE001, S110 - preferences are a convenience
            pass
        if self._controller.is_unlocked():
            with self._lock:
                generated_this_unlock(self._controller).append(value)
        return {"value": value, "health": self._health(value, normalized), "options": normalized.as_dict()}

    @staticmethod
    def _health(value: str, options: Any) -> str:
        estimate = estimate_strength(value)
        label = strength_label(estimate.score)
        if options.mode in ("passphrase", "answer"):
            words = options.words if options.mode == "passphrase" else options.answer_words
            bits = round(words * math.log2(max(2, len(load_wordlist()))))
            return t("generator.healthPassphrase", words=words, bits=bits, label=label,
                     time=estimate.crack_time_display)
        return t("generator.healthRandom", label=label, time=estimate.crack_time_display)

    def username(self, style: str) -> dict[str, Any]:
        try:
            return {"value": generate_username("alias" if style == "alias" else "word")}
        except ValueError as exc:
            raise ApiError("invalid", str(exc)) from None

    def copy(self, value: str) -> dict[str, Any]:
        value = str(value)
        clipboard = self._controller.clipboard
        clipboard.copy(value)
        self._record_copied(value)
        return self._copy_result()

    def _copy_result(self) -> dict[str, Any]:
        clipboard = self._controller.clipboard
        # The generator shows a live "clears in N s" countdown from this (0 = auto-clear is off).
        return {**clipboard_result(t("generator.copied"), clipboard),
                "clear_seconds": int(getattr(clipboard, "timeout_seconds", 0) or 0)}

    def _record_copied(self, value: str) -> None:
        """G3: a copy is kept only when the app generated this value in this unlock (never a typed value)."""
        controller = self._controller
        if not controller.is_unlocked():
            return
        with self._lock:
            made_here = value in generated_this_unlock(controller)
        if not made_here:
            return
        try:
            generated_store.record(self._session(), value)
        except Exception as exc:  # noqa: BLE001 - keeping the list must never fail the copy
            from ..error_log import log_exception

            log_exception("generated-history", exc)

    # ------------------------------------------------ recently generated (G5)
    def history(self) -> dict[str, Any]:
        entries = generated_store.read(self._session())
        return {"entries": [gh.public_row(entry) for entry in entries]}

    def _entry(self, entry_id: str) -> dict[str, Any]:
        entry = generated_store.find(self._session(), entry_id)
        if entry is None:
            raise ApiError("not_found", t("genHistory.gone"))
        return entry

    def _confirm_secret(self, title: str) -> None:
        if self._port is None:
            return
        from .secrets import SecretService

        controller = self._controller
        lease = controller.guard.lease()
        SecretService(controller, self._port).reauthenticate(title, lease, allow_hello=True)

    def history_reveal(self, entry_id: str) -> dict[str, Any]:
        self._entry(entry_id)  # a gone row says so before any prompt
        self._confirm_secret(t("secrets.confirmToRevealThisPassword"))
        entry = self._entry(entry_id)
        self._controller.touch()
        return {"value": entry["value"]}

    def history_copy(self, entry_id: str) -> dict[str, Any]:
        self._entry(entry_id)
        self._confirm_secret(t("secrets.confirmToCopyThisPassword"))
        entry = self._entry(entry_id)
        self._controller.clipboard.copy(entry["value"])
        self._controller.touch()
        return self._copy_result()

    def history_delete(self, entry_id: str) -> dict[str, Any]:
        generated_store.remove(self._session(), entry_id)
        return {}

    def history_clear(self) -> dict[str, Any]:
        generated_store.clear(self._session())
        return {}


# Commands the classic window has but this window has no page for.
NOT_IN_WINDOW = frozenset({"safe-workspace", "typed-items"})

_NAVIGATE = {
    "generate-password": {"navigate": "generator"},
    "new-item": {"navigate": "new-item"},
    "scan-qr": {"navigate": "scan-qr"},
    "settings": {"navigate": "settings"},
    "security-center": {"navigate": "security"},
    "security-check": {"navigate": "health"},
    "sync-status": {"navigate": "sync-status"},
    "show-setup": {"navigate": "onboarding"},
    "change-master": {"navigate": "master"},
    "backup-now": {"navigate": "recovery", "initial": "create"},
    "backup-verify": {"navigate": "recovery", "initial": "verify"},
    "backup-restore": {"navigate": "recovery", "initial": "restore"},
    "recovery-kit": {"navigate": "recovery", "initial": "kit"},
    "share-item": {"navigate": "share-item"},
    "receive-share": {"navigate": "receive-share"},
}


class PaletteService:
    def __init__(self, controller: Any) -> None:
        self._controller = controller

    def _all_commands(self) -> dict[str, Any]:
        return {c.id: c for c in (*COMMANDS, *registered_section_commands())}

    def query(self, query: str, scope: str) -> dict[str, Any]:
        controller = self._controller
        unlocked = controller.is_unlocked()
        text = str(query or "").strip()
        scope = str(scope or "everything")
        collection_ids: set[str] | None = None
        if text.startswith(">"):
            scope, text = "actions", text[1:].strip()
        elif text.startswith("#"):
            scope, text = "items", f"tag:{text[1:].strip()}"
        elif text.startswith("@") and unlocked:
            needle = text[1:].strip().casefold()
            scope, text = "items", ""
            try:
                from ..travel import visible_collections

                collection_ids = {str(c["id"]) for c in visible_collections(
                                      controller.session, controller.session.collections.list())
                                  if needle in str(c.get("name", "")).casefold()}
            except Exception:  # noqa: BLE001
                collection_ids = set()
        summaries: list[Any] = []
        if unlocked:
            try:
                from ..travel import hidden_id_set

                hidden = hidden_id_set(controller.session)
                # The palette copies and fills: items waiting for Pro are not offered (L4).
                summaries = [s for s in controller.session.item_service.all_metadata_summaries()
                             if str(s.id) not in hidden and not getattr(s, "locked", False)]
            except Exception:  # noqa: BLE001
                summaries = []
        if collection_ids is not None:
            matched = [s for s in summaries if set(map(str, getattr(s, "collection_ids", ()) or ())) & collection_ids]
            rows = [{"kind": "item", "title": str(getattr(s, "title", "")), "subtitle": "", "group": group_label("Items"),
                     "ref": self._ref(s)} for s in matched[:12]]
            return {"rows": rows, "vault": self._vault_name()}
        out = []
        for row in palette_results(text, summaries, unlocked=unlocked, scope=scope):
            ref: Any = row.ref  # a Command or an item summary; both have .id
            if row.kind != "item" and ref.id in NOT_IN_WINDOW:
                continue  # no page for it in this window yet: don't offer a dead end
            entry: dict[str, Any] = {"kind": row.kind, "title": row.title, "subtitle": row.subtitle,
                                     "group": group_label(row.group)}
            if row.kind == "item":
                entry["ref"] = self._ref(ref)
            else:
                entry["command_id"] = ref.id
            out.append(entry)
        return {"rows": out, "vault": self._vault_name()}

    def _vault_name(self) -> str:
        """The open vault's (profile's) name, shown in the palette so several vaults are not mixed up."""
        try:
            active = self._controller.profiles.active_profile()
        except Exception:  # noqa: BLE001 - a label only
            return ""
        return str(getattr(active, "name", "") or "")

    @staticmethod
    def _ref(summary: Any) -> dict[str, str]:
        kind = str(summary.kind)
        return {"source": "credential" if kind in ("web", "desktop") else "typed", "id": str(summary.id), "kind": kind}

    def run(self, command_id: str) -> dict[str, Any]:
        command = self._all_commands().get(str(command_id))
        if command is None:
            raise ApiError("not_found", t("error.unknownCommand"))
        if command.requires_unlock and not self._controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        if command.id == "lock-now":
            self._controller.lock()
            return {"done": t("palette.vaultLocked")}
        if command.id == "emergency-lock":
            from .lockmodes import LockModes

            LockModes(self._controller).emergency_lock()
            return {"done": t("palette.emergencyLock")}
        if command.id in _NAVIGATE:
            return dict(_NAVIGATE[command.id])
        kwargs = dict(command.kwargs)
        if command.method == "settings_clicked" and "section" in kwargs:
            return {"navigate": "settings", "section": str(kwargs["section"])}
        return {"navigate": command.id}
