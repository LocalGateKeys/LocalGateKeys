"""The developer switches in the vault's encrypted preferences (owner decision D11).

Command line access and its item list, the SSH agent and its keys, "Allow AI agents", "Require Windows Hello for
agents" and the per-item "AI agents may use this item" list (``settings.VAULT_SWITCHES``) are stored in the open
vault's encrypted, never-synced preferences under ``PREF_KEY``. A same-user process that edits the plain settings
file therefore cannot turn any of them on.

``controller.settings`` keeps an in-memory copy for the services that read them (command line, AI agents, SSH
agent): it is loaded from the vault at unlock, before every other unlock hook, and set back to off at lock, before
every other lock hook, so while the vault is locked every switch reads as off. A vault that never stored the
switches reads them all as off.

Migration: older versions kept the switches in the plain settings file. The first unlock of a (non-duress) vault
that has no stored switches copies them into the vault (all off when the file has none), and the plain copies are
then removed from the file. From then on that vault never takes a switch from the file. A record stored before
"Allow commands that receive secrets" existed reads that switch as its "Allow AI agents" value
(``settings.agent_switch_upgrade``), so a configured run keeps working and nothing else is turned on.
Backups never carry the switches (``backup_single.strip_device_local_preferences``).

Unlock prompt hints: while locked every switch reads as off, so a request on the command line, SSH agent or agent
channel could not tell that the user turned that channel on. ``settings.developer_prompt_hints`` (plain, this
device only) names the channels whose switch the last non-duress vault had on, written at every unlock and every
save here. A hint only lets a locked-vault request open the unlock prompt; it is never read as a switch, and once
the vault is open the request is judged again by the switches loaded from it. A duress session never writes it.
"""
from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any

from ..settings import (
    VAULT_SWITCHES,
    agent_switch_upgrade,
    drop_legacy_vault_switches,
    legacy_vault_switches,
    validated_prompt_hints,
    validated_vault_switches,
)

_log = logging.getLogger(__name__)
PREF_KEY = "developer_switches"
SCHEMA = 1
# The switch behind each unlock prompt hint (``settings.PROMPT_HINT_CHANNELS``).
HINT_SWITCHES = (("developer_cli", "cli"), ("developer_ssh_agent", "ssh_agent"), ("agents_enabled", "agents"))
# The session whose switches ``controller.settings`` holds (set by ``load``, cleared by ``clear``).
_LOADED_FOR = "_developer_switches_session"


def off() -> dict[str, Any]:
    """Every switch off and every list empty (a locked vault, or one that never stored them)."""
    return validated_vault_switches({name: [] if name.endswith(("_items", "_keys")) else False
                                     for name in VAULT_SWITCHES})


def stored(session: Any) -> dict[str, Any] | None:
    """The switches stored in ``session``'s preferences (missing ones off), or None when it never stored any."""
    value = session._read_prefs().get(PREF_KEY)
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        return None
    return {**off(), **validated_vault_switches(value), **agent_switch_upgrade(value)}


def _is_decoy(session: Any) -> bool:
    from ..duress import is_decoy

    return is_decoy(session)


def _mirror_hints(controller: Any, session: Any) -> None:
    """Set ``settings.developer_prompt_hints`` to the channels switched on in ``controller.settings`` and save it
    when it changed. Never for a duress session (nor when that cannot be told). A failed write is only logged: the
    hint is a convenience, and the in-memory value still follows the vault."""
    try:
        if session is None or _is_decoy(session):
            return
    except Exception:  # noqa: BLE001 - unknown session kind: leave the hints alone
        return
    settings = controller.settings
    hints = [channel for name, channel in HINT_SWITCHES if getattr(settings, name, False) is True]
    if validated_prompt_hints(getattr(settings, "developer_prompt_hints", None)) == hints:
        return
    candidate = replace(settings, developer_prompt_hints=hints)
    try:
        candidate.save()
    except (OSError, ValueError, TypeError):
        _log.warning("Unlock prompt hints could not be saved")
    controller.settings = candidate


def ready(controller: Any) -> bool:
    """Whether ``controller.settings`` holds the switches of the vault that is open now: an unlock publishes the
    session just before its hooks run, so a request that waited for the unlock checks this before it reads them."""
    session = controller.session
    return session is not None and controller.is_unlocked() and getattr(controller, _LOADED_FOR, None) is session


def load(controller: Any) -> None:
    """Unlock hook: copy the open vault's switches into ``controller.settings`` (migrating old plain values)."""
    values = off()
    session = None
    try:
        if controller.is_unlocked():
            session = controller.session
            found = stored(session)
            if found is not None:
                values = found
            elif not _is_decoy(session):
                # Stored even when every switch is off: once a vault holds the record, the settings file is never
                # read for it again, so values written to that file later are not adopted at a later unlock.
                legacy = legacy_vault_switches()
                values = {**off(), **legacy, **agent_switch_upgrade(legacy)}
                session._commit_prefs({PREF_KEY: {"schema": SCHEMA, **values}})
            if not _is_decoy(session):
                try:
                    drop_legacy_vault_switches()
                except OSError:  # the vault has them; the plain copies go at the next unlock
                    _log.warning("Old developer switches could not be removed from the settings file")
    except Exception:  # noqa: BLE001 - an unreadable preference or a failed save: the switches stay off
        _log.warning("Developer switches could not be loaded", exc_info=True)
        values = off()
    controller.settings = replace(controller.settings, **values)
    _mirror_hints(controller, session)
    setattr(controller, _LOADED_FOR, session)


def clear(controller: Any) -> None:
    """Lock hook: every switch reads as off while the vault is locked (the unlock prompt hints stay)."""
    setattr(controller, _LOADED_FOR, None)
    controller.settings = replace(controller.settings, **off())


def save(controller: Any, **changes: Any) -> None:
    """Store changed switches in the open vault, then in ``controller.settings``.

    Raises ``VaultError`` when the vault cannot save them and ``RuntimeError`` when it is locked; nothing changes
    then.
    """
    unknown = set(changes) - set(VAULT_SWITCHES)
    if unknown:
        raise ValueError(f"not a vault switch: {sorted(unknown)}")
    if not controller.is_unlocked():
        raise RuntimeError("the vault is locked")
    session = controller.session
    current = {name: getattr(controller.settings, name) for name in VAULT_SWITCHES}
    values = {**current, **validated_vault_switches(changes)}
    session._commit_prefs({PREF_KEY: {"schema": SCHEMA, **values}})
    controller.settings = replace(controller.settings, **values)
    _mirror_hints(controller, session)


def attach(controller: Any) -> None:
    """Load at unlock before any other unlock hook, and switch off at lock before any other lock hook."""
    controller.on_unlock.insert(0, lambda: load(controller))
    controller.on_lock.insert(0, lambda: clear(controller))


__all__ = ["PREF_KEY", "attach", "clear", "load", "off", "ready", "save", "stored"]
