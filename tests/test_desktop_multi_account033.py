import ast
from pathlib import Path

from test_app_desktop import EXE, _bind, env  # noqa: F401 - env is a fixture

from localvault import uia as real_uia


def test_account_chooser_happens_before_binding_match():
    text = Path("src/localvault/app/desktop.py").read_text(encoding="utf-8")
    chooser = text.index('t("desktop.chooseAccountForThisApp")')
    validation = text.index("desktop_entry_matches_snapshot(entry, snapshot)", chooser)
    assert chooser < validation
    assert "len(entries) > 1" in text


def _record_order(env):
    """Logs the chooser and the binding match in the order the fill path calls them."""
    order = []
    choose = env.port.choose

    def chooser(title, message, options):
        order.append(("choose", sorted(o["detail"] for o in options)))
        return choose(title, message, options)

    def matches(entry, snap):
        order.append(("match", entry["username"]))
        return real_uia.desktop_entry_matches_snapshot(entry, snap)

    env.port.choose = chooser
    env.service._uia.desktop_entry_matches_snapshot = matches
    return order


def test_several_accounts_are_chosen_before_only_the_chosen_one_is_matched(env):
    _bind(env, username="ann")
    _bind(env, username="bob", label="Example 2")
    bob = next(e for e in env.controller.session.find_desktop(EXE) if e["username"] == "bob")["id"]
    order = _record_order(env)
    env.port.choice = bob
    env.service.fill_foreground()
    # The fill re-checks the chosen binding right before it writes; the other account is never matched.
    assert order == [("choose", ["ann", "bob"]), ("match", "bob"), ("match", "bob")]
    assert env.filled == ["bob"]


def test_cancelled_chooser_matches_and_fills_nothing(env):
    _bind(env, username="ann")
    _bind(env, username="bob", label="Example 2")
    order = _record_order(env)
    env.port.choice = None
    env.service.fill_foreground()
    assert order == [("choose", ["ann", "bob"])]
    assert env.filled == []
    assert ("toast", {"kind": "info", "message": "Desktop fill cancelled."}) in env.bus.events


def test_one_account_is_matched_without_asking(env):
    _bind(env, username="ann")
    order = _record_order(env)
    env.service.fill_foreground()
    assert order == [("match", "ann"), ("match", "ann")]
    assert env.filled == ["ann"]


def test_agent_parses():
    ast.parse(Path("src/localvault/agent.py").read_text(encoding="utf-8"))
