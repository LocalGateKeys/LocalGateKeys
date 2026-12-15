"""One sync run shared by every transport: local view -> merge peer views -> one apply.

``run_merge`` is the only place that turns peer views into vault changes.  The
cloud-folder transport (``folder_transport``) and the LAN transport both call
it, so an edit that arrives through both routes is merged by the same code and
is idempotent (the second arrival is dominated or identical).

Order and determinism
---------------------
Peer views are merged one after another in ``device_id`` order (a stable sort,
so the same view passed twice is harmless) into a working copy of the local
view, and the combined outcome is applied in one ``apply`` call (one vault
transaction).  A conflict copy produced earlier in the run that a later peer
view already carries is replaced by the peer's stored version before that view
is merged: this is the engine's own rule for a copy the remote batch carries,
extended across views, so a copy never conflicts with itself.

Failure handling
----------------
* A peer state whose version vector is implausible next to the local state of
  that id (``engine.implausible_vv``: a counter far beyond anything honest
  edits produce, audit M-6) is quarantined before the merge and reported as
  ``SyncIssue("implausible-vv", "<device_id>:<item_id>")``; the rest of that
  view merges.  Known devices for that rule are this device, the peers whose
  views are merged, and the stored group's members, last-seen peers and LAN
  peers (or *known_devices* when the caller passes them).
* A peer view the engine rejects as a whole (malformed batch, duplicate ids)
  is dropped with ``SyncIssue("bad-peer-data", device_id)``; the run continues
  with the other views.
* A single peer record the bridge refuses to store (``bad-remote``: for
  example a field a newer app version added) is quarantined: only that record
  is removed from that peer's view, reported once as
  ``SyncIssue("bad-peer-record", "<device_id>:<item_id>")``, and the rest of
  the view is merged again.  The local copy of that id is left exactly as it
  is (never tombstoned or overwritten because of the bad record; a peer view
  without a record never deletes it).  When the failing id cannot be traced
  to one record of that view, the whole view is dropped (``bad-peer-data``).
  A record whose wrapper ``schema`` is newer than this app understands
  (reason ``update-needed``) takes the same path and is reported as
  ``SyncIssue("update-needed", "<device_id>:<item_id>")``.  A document whose file
  has not been imported yet (reason ``attachment-missing``) is set aside the same
  way as ``SyncIssue("attachment-missing", "<device_id>:<item_id>")``; the next
  run tries again.
* ``apply`` refusing because a record changed locally after the view was taken
  (reason ``vault-changed``) is retried once with a fresh ``local_view``; a
  second refusal gives ``SyncIssue("busy")``.
* ``trash-full`` and ``history-quota`` become issues of that kind; any other
  bridge failure while applying gives ``apply-failed``.  Nothing is applied in
  these cases, but ``own_states`` still carries the local view so a transport
  can publish this device's own edits.
* A local vault that cannot be read for sync gives ``local-data`` and
  ``own_states`` None (publish nothing).
* Lock/lease errors propagate unchanged: the run stops without writing.
* A peer view whose dates show a clock far off (``_clock_skew``) adds
  ``SyncIssue("clock-skew", device_id)``; it merges as before.

Personal collections (sub-plan 07 Task 4): with ``collections=True`` (every peer of the run reads
them, see the transports) the collection states are merged and published too; without, the peers'
collection states are dropped before the merge and none of this device's are built.

Custom item icons (contract 2026-11-30): ``icons=True`` likewise for the ``ic:`` icon states (every peer of
the run reads them); without, the peers' icon states are dropped before the merge, never reported.

Field merge (contract 2026-12-01): each attempt loads the scope's sync base store and the bridge's ``accept``
(``vault_bridge.merge_inputs``); ``_combine`` passes every merge the base candidates of the id (the store, the
local state at the start of the run and every live state the fold held for it before the current view) and
this device's id, so two concurrent edits of different fields become one item.  ``RunReport.merged`` counts
the distinct entries and items merged without a conflict copy.  ``field_merge=False`` merges as before.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any, cast

from . import vault_bridge_siblings as siblings
from .engine import (
    EngineError,
    ItemState,
    MergeOutcome,
    _content_digest,
    compare,
    conflict_copy_id,
    implausible_vv,
    is_valid_id,
    merge,
)
from .group import View
from .vault_bridge import (
    TOMBSTONE_MAX_AGE_DAYS,
    BridgeError,
    LocalView,
    apply,
    is_collection_state_id,
    is_icon_state_id,
    load_sync_state,
    local_view,
    merge_inputs,
)

USER_FIXABLE = frozenset({"trash-full", "history-quota"})
#: Field merge of concurrent edits (contract 2026-12-01) for every run; False is the kill switch.
FIELD_MERGE = True
#: A peer view written further ahead of this device's clock than this: one of the two dates is wrong.
CLOCK_SKEW_SECONDS = 7 * 86400


@dataclass(frozen=True)
class SyncIssue:
    """Something a run skipped or refused; ``kind`` is a stable code, ``detail`` free text."""

    kind: str
    detail: str = ""


@dataclass(frozen=True)
class RunReport:
    """Result of one run.

    ``own_states`` is this device's post-apply view (sorted by id) for the
    transport to publish, or None when nothing should be published.
    ``wrote`` is set by a transport that wrote its own file or message.
    ``licenses`` are the licence bundles received in this run that verified;
    the sync service offers them to ``licensing.adopt_synced_license``.
    """

    applied: int = 0
    deleted: int = 0
    conflicts: int = 0
    skipped: tuple[tuple[str, str], ...] = ()
    issues: tuple[SyncIssue, ...] = ()
    own_states: tuple[ItemState, ...] | None = None
    wrote: bool = False
    licenses: tuple[dict[str, Any], ...] = ()
    #: Entries and items whose concurrent versions were combined into one without a conflict copy.
    merged: int = 0


def _peer_id(view: Any) -> str | None:
    header = getattr(view, "header", None)
    if not isinstance(view, View) or not isinstance(header, Mapping):
        return None
    dev = header.get("device_id")
    return dev if is_valid_id(dev) else None


def _sorted_states(view: LocalView) -> tuple[ItemState, ...]:
    return tuple(view[k] for k in sorted(view))


Candidates = Mapping[str, list[tuple[dict[str, int], Any]]]


def _combine(local: Mapping[str, ItemState], views: list[View], issues: list[SyncIssue], *,
             bases: Candidates | None = None, device_id: str | None = None,
             accept: Callable[[dict[str, Any]], bool] | None = None,
             sibling_state: Mapping[str, dict[str, Any]] | None = None,
             sibling_witnesses: list[dict[str, Any]] | None = None,
             ) -> tuple[MergeOutcome, dict[str, tuple[str, str]], list[View]]:
    """Merge *views* in order into a working copy of *local*; returns the combined outcome.

    Also returns, per changed id, the peer it came from and the id of that
    peer's record that caused it (a conflict copy maps to the record it
    conflicted with), and the views that merged.

    With *bases* and *device_id* (field merge on), each merge gets as base candidates of an id: *bases*
    (the store), the state of *local* and every live state the fold held for the id before that view.
    """
    working: dict[str, ItemState] = dict(local)
    pending: set[str] = set()  # conflict copies created in this run, not yet stored anywhere
    origin: dict[str, tuple[str, str]] = {}
    conflicts: list[tuple[ItemState, ItemState]] = []
    merged: list[tuple[ItemState, ItemState]] = []
    used: list[View] = []
    field_on = bases is not None and device_id is not None
    held: dict[str, list[tuple[dict[str, int], Any]]] = {}  # live states the fold produced, per id
    # Exact witnesses from this vault plus clashes observed earlier in this fold. The latter make a same-run
    # tombstone safe to resolve before apply persists the witness with the new physical copy.
    witnessed = dict(sibling_state or {})
    new_witnesses: dict[str, dict[str, Any]] = {}
    if field_on:
        accept = _refuse_rolled_back(_rolled_back_ids(local, views, cast(str, device_id)), accept)
    for view in views:
        dev = view.header["device_id"]
        trial, trial_pending = dict(working), set(pending)
        for item_id in {s.item_id for s in view.states} & trial_pending:
            # The peer already stores this copy: take its version, as merge() does for one batch.
            del trial[item_id]
            trial_pending.discard(item_id)
        promoted_ids: set[str] = set()
        for remote_state in view.states:
            witness = witnessed.get(remote_state.item_id)
            if witness is None or not remote_state.deleted:
                continue
            current = trial.get(remote_state.item_id)
            copy_state = trial.get(witness["copy_id"])
            if copy_state is None:
                copy_state = next((state for state in view.states if state.item_id == witness["copy_id"]), None)
            peer_copy = next((state for state in view.states if state.item_id == witness["copy_id"]), None)
            if not _can_promote_sibling(current, copy_state, remote_state, witness, peer_copy):
                continue
            # Compare the tomb with the exact surviving branch, not the joined winner. Ordinary merge then
            # produces the joined VV and preserves the existing physical conflict copy unchanged.
            trial[remote_state.item_id] = ItemState(
                remote_state.item_id, witness["loser_vv"], False, None, witness["loser_item"])
            promoted_ids.add(remote_state.item_id)
            # A copy generated only in this fold has never become a user record. Omit it
            # when the exact branch is restored, provided no peer supplied that copy.
            cid = witness["copy_id"]
            if (remote_state.item_id in new_witnesses and cid in trial_pending
                    and cid not in local and peer_copy is None):
                trial.pop(cid, None)
                trial_pending.discard(cid)
        # A peer's wire state cannot carry private in-memory proof. Strip it
        # from directly constructed views as well, so peer-supplied copies
        # cannot be mistaken for copies generated by this fold.
        peer_states = tuple(
            replace(state, _siblings=None, _generated_for=None)
            if state._siblings is not None or state._generated_for is not None else state
            for state in view.states
        )
        try:
            if field_on:
                out = merge(trial, peer_states, bases=_candidates(bases or {}, local, held, peer_states),
                            device_id=device_id, accept=accept)
            else:
                out = merge(trial, peer_states)
        except EngineError:
            issues.append(SyncIssue("bad-peer-data", dev))
            continue
        # The pure engine can retire an exact generated copy even when the item
        # has no namespace eligible for a persisted witness. Only copies still
        # pending in this fold may be omitted from the final apply.
        peer_ids = {state.item_id for state in view.states}
        for state in out.retired_copies:
            cid = state.item_id
            if (cid in trial_pending and cid not in local and cid not in peer_ids
                    and trial.get(cid) is state):
                trial.pop(cid)
                trial_pending.discard(cid)
                origin.pop(cid, None)
        copy_cause: dict[str, str] = {}
        for loc, remote in out.conflicts:
            for side in (loc, remote):
                if side.item is not None:
                    copy_cause[conflict_copy_id(remote.item_id, _content_digest(side.item))] = remote.item_id
        for state in (*out.upserts, *out.deletes):
            trial[state.item_id] = state
            trial_pending.discard(state.item_id)
            origin[state.item_id] = (dev, state.item_id)
        for state in out.copies:
            trial[state.item_id] = state
            trial_pending.add(state.item_id)
            origin[state.item_id] = (dev, copy_cause.get(state.item_id, state.item_id))
        for loc, remote in out.conflicts:
            candidate = _sibling_witness(loc, remote, trial, out.copies)
            if candidate is not None:
                witnessed[loc.item_id] = candidate
                new_witnesses[loc.item_id] = candidate
        for item_id in promoted_ids:
            witnessed.pop(item_id, None)
            new_witnesses.pop(item_id, None)
        working, pending = trial, trial_pending
        conflicts.extend(out.conflicts)
        merged.extend(out.merged)
        if field_on:
            for state in out.upserts:
                if not state.deleted:
                    held.setdefault(state.item_id, []).append((state.vv, state.item))
        used.append(view)

    upserts: list[ItemState] = []
    deletes: list[ItemState] = []
    copies: list[ItemState] = []
    for item_id in sorted(working):
        state = working[item_id]
        if local.get(item_id) == state:
            continue
        if item_id in pending:
            copies.append(state)
        elif state.deleted:
            deletes.append(state)
        else:
            upserts.append(state)
    outcome = MergeOutcome(tuple(upserts), tuple(deletes), tuple(conflicts), tuple(copies), tuple(merged))
    if sibling_witnesses is not None:
        # A later view may have changed either side during this fold. Never bind a witness to
        # a physical copy or original that no longer contains the exact state that caused it.
        for key in sorted(new_witnesses):
            witness = new_witnesses[key]
            original = working.get(key)
            physical_copy = working.get(witness["copy_id"])
            if (original is not None and not original.deleted and original.vv == witness["joined_vv"]
                    and siblings.digest(original.item) == witness["joined_digest"]
                    and physical_copy is not None and not physical_copy.deleted
                    and physical_copy.vv == witness["copy_vv"]
                    and siblings.digest(physical_copy.item) == witness["copy_item_digest"]):
                sibling_witnesses.append(witness)
    return outcome, origin, used


def _sibling_witness(loc: ItemState, remote: ItemState, working: Mapping[str, ItemState],
                     copies: Iterable[ItemState]) -> dict[str, Any] | None:
    """A witness only when a real live/live clash stored one exact branch under the joined original id."""
    if (loc.deleted or remote.deleted or loc.item is None or remote.item is None
            or not isinstance(loc.item, dict) or not isinstance(remote.item, dict)):
        return None
    if loc.item.get("ns") not in ("entry", "item") or remote.item.get("ns") != loc.item.get("ns"):
        return None
    joined = working.get(loc.item_id)
    if joined is None or joined.deleted or joined.item is None:
        return None
    if siblings.digest(joined.item) == siblings.digest(loc.item):
        winner, loser = loc, remote
    elif siblings.digest(joined.item) == siblings.digest(remote.item):
        winner, loser = remote, loc
    else:  # field merge produced new content rather than retaining either exact branch
        return None
    loser_item = cast("dict[str, Any]", loser.item)
    cid = conflict_copy_id(loc.item_id, _content_digest(loser_item))
    copy_state = next((state for state in copies if state.item_id == cid), None)
    if copy_state is None or copy_state.deleted or copy_state.item is None:
        return None
    row: dict[str, Any] = {
        "id": loc.item_id,
        "joined_vv": dict(joined.vv),
        "joined_digest": siblings.digest(joined.item),
        "winner_vv": dict(winner.vv),
        "winner_digest": siblings.digest(winner.item),
        "loser_vv": dict(loser.vv),
        "loser_digest": siblings.digest(loser_item),
        "loser_item": loser_item,
        "copy_id": cid,
        "copy_vv": dict(copy_state.vv),
        "copy_item_digest": siblings.digest(copy_state.item),
        "physical_copy": None,
        "at": 0,
    }
    return siblings.valid_witness(row)


def _can_promote_sibling(current: ItemState | None, copy_state: ItemState | None, tomb: ItemState,
                         witness: Mapping[str, Any], peer_copy: ItemState | None = None) -> bool:
    if (current is None or current.deleted or current.item is None or copy_state is None or copy_state.deleted
            or copy_state.item is None):
        return False
    if (current.item_id != witness.get("id") or current.vv != witness.get("joined_vv")
            or siblings.digest(current.item) != witness.get("joined_digest")):
        return False
    if copy_state.item_id != witness.get("copy_id"):
        return False
    physical = witness.get("physical_copy")
    if isinstance(physical, Mapping):
        if copy_state.vv != physical.get("vv") or siblings.digest(copy_state.item) != physical.get("digest"):
            return False
    elif (copy_state.vv != witness.get("copy_vv")
          or siblings.digest(copy_state.item) != witness.get("copy_item_digest")):
        return False
    if peer_copy is not None:
        if (peer_copy.deleted or peer_copy.item is None or peer_copy.vv != copy_state.vv
                or siblings.digest(peer_copy.item) != siblings.digest(copy_state.item)):
            return False
    try:
        if siblings.digest(witness.get("loser_item")) != witness.get("loser_digest"):
            return False
        if compare(tomb.vv, witness["winner_vv"]) != "a":
            return False
        return compare(tomb.vv, witness["loser_vv"]) == "concurrent"
    except (KeyError, TypeError, ValueError):
        return False


def _rolled_back_ids(local: Mapping[str, ItemState], views: Iterable[View], device_id: str) -> frozenset[str]:
    """Ids for which some view holds a later change by *device_id* than *local* does (a rolled-back vault)."""
    out: set[str] = set()
    for view in views:
        for state in view.states:
            mine = local.get(state.item_id)
            if state.vv.get(device_id, 0) > (mine.vv.get(device_id, 0) if mine is not None else 0):
                out.add(state.item_id)
    return frozenset(out)


def _refuse_rolled_back(ids: frozenset[str], accept: Callable[[dict[str, Any]], bool] | None,
                        ) -> Callable[[dict[str, Any]], bool] | None:
    """*accept*, refusing every merged record of *ids*: those merge by today's rule, which never bumps.

    After a rollback this device's counters for those ids are behind what it already published; a field
    merge bump could reuse one with other content (two contents under one vector, the H-1 class), and a
    later view of the same fold would then look dominated and be dropped.
    """
    if not ids:
        return accept

    def check(wrapper: dict[str, Any]) -> bool:
        record = wrapper.get("record")
        if not isinstance(record, dict) or record.get("id") in ids:
            return False
        return True if accept is None else accept(wrapper)

    return check


def _candidates(store: Candidates, local: Mapping[str, ItemState],
                held: Mapping[str, list[tuple[dict[str, int], Any]]],
                states: Iterable[ItemState]) -> dict[str, list[tuple[dict[str, int], Any]]]:
    """Base candidates of the ids of one view: the store, the run's start state and the fold's states."""
    out: dict[str, list[tuple[dict[str, int], Any]]] = {}
    for state in states:
        item_id = state.item_id
        found = list(store.get(item_id, ()))
        start = local.get(item_id)
        if start is not None and not start.deleted:
            found.append((start.vv, start.item))
        found.extend(held.get(item_id, ()))
        if found:
            out[item_id] = found
    return out


def _without_record(views: list[View], device_id: str, record_id: str) -> tuple[list[View], bool]:
    """*views* with *record_id* removed from *device_id*'s view; whether a record was removed."""
    out: list[View] = []
    removed = False
    for view in views:
        if view.header["device_id"] == device_id:
            kept = tuple(st for st in view.states if st.item_id != record_id)
            if len(kept) != len(view.states):
                removed = True
                view = View(view.header, kept)
        out.append(view)
    return out, removed


def _known_devices(session: Any, device_id: str, peers: list[View]) -> set[str]:
    """This device, the peers of this run and every device the stored group state knows."""
    known = {device_id} | {v.header["device_id"] for v in peers}
    try:
        state = load_sync_state(session)
    except BridgeError:
        state = None
    if state is not None:
        known |= set(state.members) | set(state.last_seen) | {state.device_id}
        known |= {p["device_id"] for p in state.lan_peers if isinstance(p.get("device_id"), str)}
    return known


def _plausible(views: list[View], local: LocalView, known: set[str], issues: list[SyncIssue],
               reported: set[tuple[str, str]]) -> list[View]:
    """*views* without the states whose vector is implausible next to *local* (reported once each)."""
    out: list[View] = []
    for view in views:
        dev = view.header["device_id"]
        kept: list[ItemState] = []
        for state in view.states:
            loc = local.get(state.item_id)
            if implausible_vv(state.vv, loc.vv if loc is not None else None, known) is None:
                kept.append(state)
            elif (dev, state.item_id) not in reported:
                reported.add((dev, state.item_id))
                issues.append(SyncIssue("implausible-vv", f"{dev}:{state.item_id}"))
        out.append(view if len(kept) == len(view.states) else View(view.header, tuple(kept)))
    return out


def _clock_skew(views: list[View], local: LocalView, now: int, issues: list[SyncIssue]) -> None:
    """``clock-skew`` (detail: the peer) for a view whose dates show one of the two clocks is wrong.

    Either it was written more than ``CLOCK_SKEW_SECONDS`` ahead of *now*, or it carries a tombstone
    for a record live here that is older than ``TOMBSTONE_MAX_AGE_DAYS`` (devices prune their own
    tombstones at that age, so only a clock far behind publishes one): ``apply`` ignores such a
    delete, which would otherwise go unnoticed.  The merge itself is unchanged.
    """
    cutoff = now - TOMBSTONE_MAX_AGE_DAYS * 86400
    for view in views:
        written = view.header.get("written_at")
        ahead = isinstance(written, int) and not isinstance(written, bool) and written > now + CLOCK_SKEW_SECONDS
        old_delete = any(s.deleted and s.deleted_at is not None and s.deleted_at < cutoff
                         and s.item_id in local and not local[s.item_id].deleted for s in view.states)
        if ahead or old_delete:
            issues.append(SyncIssue("clock-skew", view.header["device_id"]))


def _without_collections(view: View) -> View:
    kept = tuple(s for s in view.states if not is_collection_state_id(s.item_id))
    return view if len(kept) == len(view.states) else View(view.header, kept)


def _without_icons(view: View) -> View:
    kept = tuple(s for s in view.states if not is_icon_state_id(s.item_id)
                 and not (isinstance(s.item, dict) and s.item.get("ns") == "icon"))
    return view if len(kept) == len(view.states) else View(view.header, kept)


def _rollback_suspected(session: Any) -> bool:
    """Whether a peer's witness showed this vault was rolled back (``vault-rollback``, not yet acknowledged).

    Field merge is off until the user acknowledges it: a rolled-back vault's counters are behind what it
    already published, and a merge bump could reuse one (see ``_refuse_rolled_back``).
    """
    try:
        state = load_sync_state(session)
    except BridgeError:
        return False
    return state is not None and state.rollback_suspected > 0


def run_merge(session: Any, lease: Any, *, device_id: str, views: Iterable[View], now: int,
              known_devices: Iterable[str] | None = None, collection_id: str | None = None,
              collections: bool = False, icons: bool = False, field_merge: bool = True) -> RunReport:
    """Merge every peer view into the vault in one apply; see the module docstring.

    *collection_id*: the run is for that collection's share group (``vault_bridge`` "Shared collections").
    *collections*: personal collections sync in this run (module docstring).
    *icons*: custom item icons sync in this run (module docstring).
    *field_merge*: False merges with today's rule only (no bases; a kill switch and for tests).
    """
    issues: list[SyncIssue] = []
    peers: list[View] = []
    collections = collections and collection_id is None
    icons = icons and collection_id is None
    for view in views:
        dev = _peer_id(view)
        if dev is None:
            issues.append(SyncIssue("bad-peer-data", "?"))
        elif dev != device_id:
            view = view if collections else _without_collections(view)
            peers.append(view if icons else _without_icons(view))
    peers.sort(key=lambda v: v.header["device_id"])
    if known_devices is None:
        known = _known_devices(session, device_id, peers)
    else:
        known = {device_id, *known_devices} | {v.header["device_id"] for v in peers}

    retried = False
    skew_checked = False
    quarantined: set[tuple[str, str]] = set()
    implausible: set[tuple[str, str]] = set()
    while True:
        try:
            local = local_view(session, lease, device_id=device_id, now=now, collection_id=collection_id,
                               collections=collections, icons=icons)
        except BridgeError as exc:
            issues.append(SyncIssue("local-data", str(exc)))
            return RunReport(issues=tuple(issues))
        if not skew_checked:  # once per run, before the merge
            skew_checked = True
            _clock_skew(peers, local, now, issues)
        peers = _plausible(peers, local, known, issues, implausible)
        bases: Candidates | None = None
        accept: Callable[[dict[str, Any]], bool] | None = None
        if field_merge and FIELD_MERGE and not _rollback_suspected(session):
            try:
                bases, accept = merge_inputs(session, collection_id)
            except BridgeError:
                bases = None  # no base store for this scope: today's rule
        sibling_state = siblings.load(session._require_typed_catalog(), collection_id, now=now)
        sibling_witnesses: list[dict[str, Any]] = []
        outcome, origin, peers = _combine(local, peers, issues, bases=bases,
                                          device_id=device_id if bases is not None else None, accept=accept,
                                          sibling_state=sibling_state, sibling_witnesses=sibling_witnesses)
        local_skipped = tuple(sorted(local.skipped.items()))
        try:
            report = apply(session, lease, outcome, device_id=device_id, now=now, collection_id=collection_id,
                           collections=collections, icons=icons, sibling_witnesses=sibling_witnesses)
        except BridgeError as exc:
            if exc.reason in ("bad-remote", "update-needed", "attachment-missing") and exc.item_id in origin:
                bad, record_id = origin[exc.item_id]
                peers, removed = _without_record(peers, bad, record_id)
                if removed and (bad, record_id) not in quarantined:
                    quarantined.add((bad, record_id))
                    kind = {"update-needed": "update-needed",
                            "attachment-missing": "attachment-missing"}.get(exc.reason, "bad-peer-record")
                    issues.append(SyncIssue(kind, f"{bad}:{record_id}"))
                else:  # not traceable to one record of that view: drop the view
                    issues.append(SyncIssue("bad-peer-data", bad))
                    peers = [v for v in peers if v.header["device_id"] != bad]
                continue
            if exc.reason == "vault-changed" and not retried:
                retried = True
                continue
            if exc.reason == "vault-changed":
                kind = "busy"
            elif exc.reason in USER_FIXABLE:
                kind = exc.reason
            else:
                kind = "apply-failed"
            issues.append(SyncIssue(kind, str(exc)))
            return RunReport(skipped=local_skipped, issues=tuple(issues), own_states=_sorted_states(local))
        break

    try:
        final = local_view(session, lease, device_id=device_id, now=now, collection_id=collection_id,
                           collections=collections, icons=icons)
    except BridgeError as exc:
        issues.append(SyncIssue("local-data", str(exc)))
        final = None
    skipped = tuple(sorted(set(local_skipped) | set(report.skipped)))
    return RunReport(
        applied=report.applied,
        deleted=report.deleted,
        conflicts=report.conflicts,
        skipped=skipped,
        issues=tuple(issues),
        own_states=_sorted_states(final) if final is not None else None,
        licenses=report.licenses,
        merged=report.merged,
    )


__all__ = ["RunReport", "SyncIssue", "run_merge"]
