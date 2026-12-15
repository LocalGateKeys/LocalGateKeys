"""Background sync service: runs the folder and LAN transports for one unlocked vault.

When it runs
------------
* once on unlock (``on_unlock``), then every ``RUN_INTERVAL_SECONDS`` (``tick``);
* ``DEBOUNCE_SECONDS`` after the last local change (``on_local_change``; the app
  polls a cheap vault write marker every ``POLL_SECONDS`` instead of hooking
  every edit path).  Sync's own writes are not local changes: the poll skips
  while a run is in progress and each run, before it leaves the gate, takes the
  current marker as seen, unless the marker moved across a window in which the
  UI could run (a possible user edit, left for the next poll).  Runs that
  change nothing write nothing (unchanged ``SyncGroupState`` is not saved, LAN
  reserves no counters), and sync-only saves skip the rolling backup;
* on demand (``run_now``).

Runs are single-flight: one run at a time on the worker thread, and any number
of requests made during a run collapse into one rerun.  Nothing runs on the Tk
thread: the scheduler callbacks only flip flags and hand work to the worker.

Threads and the one lock
------------------------
``VaultSession`` is not thread-safe and the Tk thread edits it freely, so every
piece of sync work that touches the vault goes through one ``SyncGate``:

* a reentrant lock around every ``SyncGroupState`` read-modify-write in this
  process (folder runs, LAN requests served on listener threads, the LAN hello
  counter source, enrollment, reset).  Two writers can no longer load the same
  state and save over each other's counters;
* an optional ``UiBarrier``: while the gate is held off the Tk thread, the Tk
  thread is parked inside a posted callable, so no Tk handler reads or edits
  the vault meanwhile.  Pure folder I/O (reading peer files, writing the own
  file) releases the barrier but keeps the lock; LAN network round trips
  release both (``sync_with`` saves nothing from a stale snapshot), so two
  devices syncing with each other at the same time cannot deadlock.

Lock ordering is gate lock, then barrier.  The Tk thread must never wait for
the gate (it would deadlock with a worker waiting to park it), so every entry
point that needs the vault (listener start, enrollment, reset) is queued on the
worker.  Waiting to park gives up when the service stops or the lease ends.

Lease
-----
Every run checks the unlock lease before touching the vault, and the
transports check it before each write.  Locking the vault during a run makes
the next check raise; the run stops without writing and the status shows it as
aborted (``test_lock_during_run_aborts``).

Install binding
---------------
The install id comes from a file in the data directory (``sync.install``).  A
vault whose stored install id differs (copied or restored onto another PC) is
reported as ``rejoin-required``; no transport runs and no listener starts.

Contracts for UI code (Task 8)
------------------------------
* The Tk thread never waits on the gate (no ``gate.hold()``, no joining the
  worker): use ``SyncService`` entry points, which queue worker jobs.
* Every ``SyncGroupState`` change (join, leave, remove peer, rotate, reset,
  enrollment) goes through a worker job inside the gate, never directly from a
  Tk handler: ``SyncService.submit(job, on_done)`` runs ``job(session, lease,
  gate)`` that way and hands the result to ``on_done`` on the worker thread.
* A Tk handler that pumps a nested event loop (modal dialog, ``wait_window``,
  ``update``) must not hold a ``session.transaction()`` across it: a parked
  sync job could run inside that loop and see the half-done transaction.
* ``reset_sync`` / ``SyncService.reset`` only after explicit user confirmation.
* A job's slow non-vault work (Argon2id, cloud-folder I/O) runs inside
  ``gate.ui_released()`` so the UI is not parked meanwhile; the create, join
  and rotate helpers take ``ui_released=gate.ui_released`` for that.  A job
  that should be followed by a sync run asks for one with
  ``submit(..., run_after=True)`` instead of running a transport inline.

Sync is Pro-only (2026-10-19).  On the free plan the app builds only a
licence-only service (below); as a second line, a full service whose session
does not allow ``"sync"`` (``session.pro_features``) starts no listener and
runs no round.  Data earlier syncs brought stays in the vault either way.

Licence-only mode (free PC, 2026-10-29)
---------------------------------------
``SyncService(licence_only=True)`` lets a free PC receive a licence bought on
another device (App Store, Play, a Pro PC) and nothing else:

* it runs no round on unlock and no timers: only ``run_now`` and jobs with
  ``run_after`` start one.  The LAN listener runs only for
  ``LICENCE_ONLY_LISTEN_SECONDS`` after such a round, and while a pairing code
  is armed (plus that long), so a paired phone can connect;
* every adapter runs licence-only (``licence_only`` set on it; an adapter
  without the attribute is skipped): the folder reads the peers' views and
  writes nothing (``FolderSync.licence_round``); LAN exchanges send an empty
  view, answer a peer's view with an empty one, refuse witness and document
  requests, and keep only the licences (``vault_bridge.licenses_in_views``).
  No merge, no apply, no witness flush, no peer bookkeeping;
* the licences found go to ``licensing.adopt_synced_license`` as below
  (verifies, not revoked, covers this build, no removal pending).  Once it
  installs one, the app sees ``license_adopted``, the plan turns Pro and the
  app replaces this service with a full one.

Licences carried by sync
------------------------
A run's ``RunReport.licenses`` (licence bundles received that verified) and
every verified licence the vault already keeps (``published_licenses``) are
offered to ``licensing.adopt_synced_license`` at the end of every run, still
inside the gate: the UI is parked, so the vault copy it stores and the licence
file it writes cannot race a licence install or removal on the Tk thread, and
nothing happens once the vault locked (the lease is checked first).  When a
licence was installed, the run's ``SyncStatusView.license_adopted`` is set and
the app refreshes its Pro state from the posted status.
"""
from __future__ import annotations

import contextlib
import dataclasses
import functools
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any, cast

from .. import licensing
from .folder_transport import FolderSync
from .lan_sync import ENROLL_GRACE_SECONDS
from .lan_sync import (
    sync_with as sync_with,  # noqa: F401 (moved code and tests use this name on this module)
)
from .pairing import (
    computer_device_name as computer_device_name,  # noqa: F401 (moved code and tests use this name on this module)
)
from .pairing import (
    effective_device_name as effective_device_name,  # noqa: F401 (service_adapters use it on this module)
)
from .pairing import (
    stored_device_name as stored_device_name,  # noqa: F401 (service_adapters use it on this module)
)
from .runner import RunReport, SyncIssue
from .service_adapters import (
    _LAN_BLOCKING_ISSUES as _LAN_BLOCKING_ISSUES,
)
from .service_adapters import (
    _LISTEN_ERRNO_TEXT as _LISTEN_ERRNO_TEXT,
)
from .service_adapters import (
    _UNSET as _UNSET,
)
from .service_adapters import (  # noqa: F401 (re-exported: callers and tests use service.<name>)
    FOLDER_IO_STEPS as FOLDER_IO_STEPS,
)
from .service_adapters import (
    SHARE_FOLDER_IO_STEPS as SHARE_FOLDER_IO_STEPS,
)
from .service_adapters import (
    SHARE_PREFIX as SHARE_PREFIX,
)
from .service_adapters import (
    FencedLease as FencedLease,
)
from .service_adapters import (
    FolderAdapter as FolderAdapter,
)
from .service_adapters import (
    LanAdapter as LanAdapter,
)
from .service_adapters import (
    SyncTransportAdapter as SyncTransportAdapter,
)
from .service_adapters import (
    _call_lease as _call_lease,
)
from .service_adapters import (
    _changed_items as _changed_items,
)
from .service_adapters import (
    _fenced as _fenced,
)
from .service_adapters import (
    _GatedEnrollment as _GatedEnrollment,
)
from .service_adapters import (
    _listen_failure_detail as _listen_failure_detail,
)
from .service_adapters import (
    _release_folder_io as _release_folder_io,
)
from .service_adapters import (
    _ReleasingTransport as _ReleasingTransport,
)
from .service_adapters import (
    _Status as _Status,
)
from .service_adapters import (
    _synced as _synced,
)
from .service_adapters import (
    _ui_released as _ui_released,
)
from .service_adapters import (
    dedupe_issues as dedupe_issues,
)
from .service_adapters import (
    reset_sync as reset_sync,
)
from .service_adapters import (
    vault_change_marker as vault_change_marker,
)
from .service_gate import (  # noqa: F401 (re-exported: callers and tests use service.<name>)
    DEBOUNCE_SECONDS as DEBOUNCE_SECONDS,
)
from .service_gate import (
    LICENCE_ONLY_LISTEN_SECONDS as LICENCE_ONLY_LISTEN_SECONDS,
)
from .service_gate import (
    MAX_UI_PARK_SECONDS as MAX_UI_PARK_SECONDS,
)
from .service_gate import (
    NOTICE_KINDS as NOTICE_KINDS,
)
from .service_gate import (
    POLL_SECONDS as POLL_SECONDS,
)
from .service_gate import (
    RUN_INTERVAL_SECONDS as RUN_INTERVAL_SECONDS,
)
from .service_gate import (
    ParkToken as ParkToken,
)
from .service_gate import (
    Scheduler as Scheduler,
)
from .service_gate import (
    SyncAborted as SyncAborted,
)
from .service_gate import (
    SyncGate as SyncGate,
)
from .service_gate import (
    SyncStatusView as SyncStatusView,
)
from .service_gate import (
    ThreadScheduler as ThreadScheduler,
)
from .service_gate import (
    ThreadWorker as ThreadWorker,
)
from .service_gate import (
    TkScheduler as TkScheduler,
)
from .service_gate import (
    TransportStatus as TransportStatus,
)
from .service_gate import (
    UiBarrier as UiBarrier,
)
from .service_gate import (
    _log as _log,
)
from .transport import LANEndpoint
from .vault_bridge import (
    BridgeError,
    SyncGroupState,
    _check_lease,
    published_licenses,
)
from .vault_bridge import (
    load_sync_state as load_sync_state,
)


class SyncService:
    """Runs the transports for one unlocked vault; see the module docstring.

    *lease* is what the bridge accepts (an object with ``check()`` or a
    callable) and raises once the unlock session ends.  *transports* are
    adapters with ``name``, ``configured(state)`` and ``run(session, lease, *,
    now, gate)``; adapters with ``ensure_listener``/``stop_listener``/``close``
    get the listener lifecycle.  *post_result* receives the new
    ``SyncStatusView`` after every run (on the worker thread; the app posts it
    to Tk).  Call the entry points from the UI thread (or use a thread-safe
    scheduler).
    """

    def __init__(self, session: Any, lease: Any, *, install_id: str,
                 transports: Sequence[SyncTransportAdapter], clock: Callable[[], float] = time.time,
                 scheduler: Scheduler | None = None, worker: Any = None,
                 post_result: Callable[[SyncStatusView], None] | None = None,
                 gate: SyncGate | None = None, change_marker: Callable[[], Any] | None = None,
                 licence_only: bool = False) -> None:
        if not isinstance(install_id, str) or not install_id:
            raise ValueError("install id must be a non-empty string")
        self.session = session
        #: A free PC: see "Licence-only mode" in the module docstring.
        self.licence_only = bool(licence_only)
        #: Licence-only: the clock time until which the LAN listener may run (pairing or a round).
        self._listen_until = 0.0
        self._raw_lease = lease
        self.install_id = install_id
        self._transports = tuple(transports)
        self._clock = clock
        self._scheduler = scheduler or ThreadScheduler()
        self._worker = worker if worker is not None else ThreadWorker()
        self._post_result = post_result
        self._stopped = threading.Event()
        self.gate = gate or SyncGate()
        self.gate.cancelled = self._cancelled
        self.gate.watch = change_marker
        # Everything below gets the fenced lease (service stopped / park broken -> SyncAborted).
        self._lease = FencedLease(lease, self.gate, self._stopped.is_set)
        self._marker = change_marker
        self._last_marker: Any = _UNSET
        self._mu = threading.Lock()
        self._running = False
        self._pending = False
        self._timers: dict[str, Any] = {}
        self._enroll_timers: list[Any] = []
        self._status = _Status(transports={t.name: TransportStatus(t.name) for t in self._transports})
        for adapter in self._transports:
            if hasattr(adapter, "on_served"):
                adapter.on_served = functools.partial(self._peer_synced, adapter.name)
            if hasattr(adapter, "licence_only"):
                adapter.licence_only = self.licence_only

    # lease ---------------------------------------------------------------------------------------

    def _lease_ok(self) -> bool:
        try:
            _check_lease(self.session, self._raw_lease)
        except Exception:  # noqa: BLE001 - any failure means the unlock session is over
            return False
        return True

    def _cancelled(self) -> bool:
        return self._stopped.is_set() or not self._lease_ok()

    # scheduling ----------------------------------------------------------------------------------

    def _schedule(self, key: str, delay: float, fn: Callable[[], None]) -> None:
        old = self._timers.pop(key, None)
        if old is not None:
            self._scheduler.cancel(old)
        if not self._stopped.is_set():
            self._timers[key] = self._scheduler.call_later(delay, fn)

    def _plan_allows_sync(self) -> bool:
        allowed = getattr(self.session, "pro_features", None)
        return allowed is None or "sync" in allowed

    def _may_run(self) -> bool:
        """A round may run: the plan includes sync, or this is a licence-only service."""
        return self.licence_only or self._plan_allows_sync()

    def on_unlock(self) -> None:
        """Start the listener (if configured), run once, then every five minutes.

        A licence-only service does nothing here: it runs only when asked
        (``run_now``, a job with ``run_after``) and listens only then.
        """
        if self._stopped.is_set() or self.licence_only or not self._plan_allows_sync():
            return
        self._worker.submit(self._listener_job)
        self._request()
        self._schedule("interval", RUN_INTERVAL_SECONDS, self.tick)
        if self._marker is not None:
            self._schedule("poll", POLL_SECONDS, self._poll)

    def tick(self) -> None:
        """The five-minute timer."""
        if self._stopped.is_set():
            return
        self._request()
        self._schedule("interval", RUN_INTERVAL_SECONDS, self.tick)

    def on_local_change(self) -> None:
        """A local edit: run ``DEBOUNCE_SECONDS`` after the last one."""
        self._schedule("debounce", DEBOUNCE_SECONDS, self._debounced)

    def _debounced(self) -> None:
        self._timers.pop("debounce", None)
        self._request()

    def _poll(self) -> None:
        if self._stopped.is_set() or self._marker is None:
            return
        changed = False
        with self._mu:
            # During a run the vault changes under sync's own writes; the run
            # settles the marker when it ends (``_settle_marker``).
            if not self._running:
                marker = self._read_marker()
                if self._last_marker is _UNSET:
                    self._last_marker = marker
                elif marker != self._last_marker:
                    self._last_marker = marker
                    changed = True
        if changed:
            self.on_local_change()
        self._schedule("poll", POLL_SECONDS, self._poll)

    def _read_marker(self) -> Any:
        if self._marker is None:
            return _UNSET
        try:
            return self._marker()
        except Exception:  # noqa: BLE001 - a locked session has no marker; stop() follows
            return _UNSET

    def _settle_marker(self) -> None:
        """End of a run, still inside the gate: sync's own writes are not a local change.

        A change seen across a window in which the UI could run (the gate's
        ``ui_changed``) may be a user edit, so the marker is left alone and the
        next poll reports it.
        """
        if self._marker is None:
            return
        marker = self._read_marker()
        with self._mu:
            if not self.gate.ui_changed:
                self._last_marker = marker

    def run_now(self) -> None:
        self._request()

    def _request(self) -> None:
        with self._mu:
            if self._stopped.is_set():
                return
            if self._running:
                self._pending = True
                return
            self._running = True
        self._worker.submit(self._run_loop)

    def stop(self) -> None:
        """Stop for good (vault locked or app closing): timers, listener, worker. Never blocks on a run."""
        self._stopped.set()
        for handle in (*self._timers.values(), *self._enroll_timers):
            self._scheduler.cancel(handle)
        self._timers.clear()
        self._enroll_timers.clear()
        for adapter in self._transports:
            close = getattr(adapter, "close", None)
            if close is not None:
                close()
        self._worker.stop(wait=False)

    # worker side ------------------------------------------------------------------------------------

    def _run_loop(self) -> None:
        while True:
            again = False
            try:
                try:
                    self._run_once()
                except Exception:  # noqa: BLE001 - keep the worker alive
                    _log.exception("sync run failed")
                finished = True
            except BaseException:
                finished = False
                raise
            finally:
                # Even a BaseException must never leave the service "running" forever.
                with self._mu:
                    again = finished and self._pending and not self._stopped.is_set()
                    self._pending = False
                    self._running = again
            self._publish()
            if not again:
                return

    def _joined_state(self) -> SyncGroupState | None:
        """The stored state if this installation may sync it; updates the global status."""
        try:
            state = load_sync_state(self.session)
        except BridgeError as exc:
            self._set_global(True, (SyncIssue("state-corrupt", str(exc)),))
            return None
        if state is None:
            self._set_global(False, ())
            return None
        if state.install_id != self.install_id:
            configured = any(t.configured(state) for t in self._transports)
            self._set_global(configured, (SyncIssue("rejoin-required", "install-mismatch"),))
            return None
        self._set_global(any(t.configured(state) for t in self._transports), ())
        return state

    def _set_global(self, configured: bool, issues: tuple[SyncIssue, ...]) -> None:
        with self._mu:
            self._status.configured = configured
            self._status.global_issues = issues

    def _sync_listeners(self, state: SyncGroupState | None) -> None:
        if self.licence_only and self._clock() >= self._listen_until:
            state = None  # licence-only: no listener outside pairing and a requested round
        for adapter in self._transports:
            if state is not None and hasattr(adapter, "ensure_listener"):
                adapter.ensure_listener(self.session, self._lease, state, self.gate)
            elif state is None and hasattr(adapter, "stop_listener"):
                adapter.stop_listener()

    def _open_listen_window(self, seconds: float) -> None:
        """Licence-only: let the LAN listener run for *seconds* from now, then stop it."""
        until = float(self._clock()) + max(0.0, float(seconds))
        with self._mu:
            if until <= self._listen_until:
                return
            self._listen_until = until
        self._schedule("listen-window", until - float(self._clock()),
                       lambda: self._worker.submit(self._listener_job))

    def _listener_job(self) -> None:
        if self._stopped.is_set() or not self._may_run():
            return
        try:
            with self.gate.hold():
                _check_lease(self.session, self._lease)
                self._sync_listeners(self._joined_state())
        except Exception:  # noqa: BLE001 - locked or stopped meanwhile: nothing to start
            if not self._cancelled():
                _log.exception("starting the sync listener failed")

    def _run_once(self) -> None:
        if self._stopped.is_set() or not self._may_run():
            return
        if self.licence_only:
            # A requested round: paired phones (which connect to this PC) can reach it for a while.
            self._open_listen_window(LICENCE_ONLY_LISTEN_SECONDS)
        now = int(self._clock())
        results: dict[str, RunReport] = {}
        configured: dict[str, bool] = {}
        adopted = False
        try:
            with self.gate.hold():
                self.gate.ui_changed = False
                if self._marker is not None:
                    with self._mu:
                        if self._last_marker is _UNSET:  # first run before the first poll
                            self._last_marker = self._read_marker()
                _check_lease(self.session, self._lease)
                try:
                    self._run_transports(now, results, configured)
                    adopted = self._adopt_licenses(results)
                finally:
                    self._settle_marker()
        except Exception as exc:
            if not (isinstance(exc, SyncAborted) or self._cancelled()):
                raise
            # Locked, stopped or the UI park timed out mid-run: nothing more was written.
            with self._mu:
                self._status.aborted = True
                self._status.license_adopted = False
            return
        self._record(now, configured, results, adopted)

    def _run_transports(self, now: int, results: dict[str, RunReport], configured: dict[str, bool]) -> None:
        """One pass over the configured transports (inside the gate)."""
        state = self._joined_state()
        self._sync_listeners(state)
        self._run_shares(now, results)
        if state is not None:
            for adapter in self._transports:
                configured[adapter.name] = adapter.configured(state)
                if not configured[adapter.name]:
                    continue
                if self.licence_only and getattr(adapter, "licence_only", False) is not True:
                    continue  # an adapter that cannot run licence-only never runs on a free PC
                _check_lease(self.session, self._lease)
                try:
                    results[adapter.name] = adapter.run(self.session, self._lease, now=now, gate=self.gate)
                except SyncAborted:
                    raise
                except Exception as exc:
                    if self._cancelled():
                        raise
                    _log.exception("sync transport %s failed", adapter.name)
                    results[adapter.name] = RunReport(
                        issues=(SyncIssue("error", f"{type(exc).__name__}: {exc}"),))
            if self.licence_only:
                return  # writes no witness state either
            # Peer generations the LAN save throttle held back (served exchanges included) are saved at
            # every run, so a lock loses at most one run interval of rises, never a stored value.
            _check_lease(self.session, self._lease)
            try:
                from .lan_sync import flush_witness

                flush_witness(self.session, self._lease)
            except SyncAborted:
                raise
            except Exception:  # noqa: BLE001 - witness bookkeeping must not fail the run
                _log.exception("witness flush failed")

    def _run_shares(self, now: int, results: dict[str, RunReport]) -> None:
        """Every share group with a folder (sub-plan 07), as ``share:<group id>`` results.

        Never licence-only; a share runs whether or not this vault is in a device-sync group.  Without
        Pro a share's run does its keyring step only (repair, adoption, a removal) and reports
        ``pro-required`` (``FolderSync`` "Share groups").  A failing share is reported on its own and
        never stops the other runs.
        """
        if self.licence_only:
            return
        from . import share_group as sg

        try:
            folders = sg.share_folders(self.session)
        except sg.ShareGroupError as exc:
            results[SHARE_PREFIX + "?"] = RunReport(issues=(SyncIssue("state-corrupt", exc.reason),))
            return
        kdf = next((getattr(t, "_kdf_override", None) for t in self._transports if isinstance(t, FolderAdapter)), None)
        for group_id, folder in folders:
            _check_lease(self.session, self._lease)
            try:
                fs = FolderSync(folder, install_id=self.install_id, share=group_id, _kdf_override=kdf)
                _release_folder_io(fs, self.gate, self._lease, SHARE_FOLDER_IO_STEPS)
                results[SHARE_PREFIX + group_id] = fs.run_once(self.session, self._lease, now=now)
            except SyncAborted:
                raise
            except Exception as exc:
                if self._cancelled():
                    raise
                _log.exception("share sync failed")
                results[SHARE_PREFIX + group_id] = RunReport(issues=(SyncIssue("error", type(exc).__name__),))

    def _adopt_licenses(self, results: dict[str, RunReport]) -> bool:
        """Offer licences to the licence store (inside the gate).

        The licences received in this run plus every verified licence the vault
        already keeps, so an adoption missed earlier (locked mid-run, a failed
        file write, a licence a peer pushed while we served it) is retried on
        every run; ``adopt_synced_license`` returns at once when this PC is
        already Pro or a removal is pending.
        """
        bundles = [bundle for report in results.values() for bundle in report.licenses]
        _check_lease(self.session, self._lease)  # locked meanwhile: install nothing
        try:
            bundles.extend(published_licenses(self.session))
        except BridgeError:
            _log.warning("Stored licences could not be read for adoption", exc_info=True)
        if not bundles:
            return False
        return licensing.adopt_synced_license(self.session, bundles) is not None

    def _record(self, now: int, configured: dict[str, bool], results: dict[str, RunReport],
                adopted: bool = False) -> None:
        with self._mu:
            st = self._status
            st.aborted = False
            st.license_adopted = adopted
            st.items_changed = sum(_changed_items(r) for r in results.values())
            for adapter in self._transports:
                old = st.transports.get(adapter.name, TransportStatus(adapter.name))
                report = results.get(adapter.name)
                if report is None:
                    st.transports[adapter.name] = dataclasses.replace(
                        old, configured=configured.get(adapter.name, False), issues=())
                    st.skipped.pop(adapter.name, None)
                    continue
                synced = _synced(report)
                st.transports[adapter.name] = TransportStatus(
                    adapter.name, True, now, now if synced else old.last_sync, dedupe_issues(report.issues))
                st.skipped[adapter.name] = tuple(report.skipped)
                st.conflicts += report.conflicts
                st.merged += report.merged
            for name, report in results.items():
                if not name.startswith(SHARE_PREFIX):
                    continue
                group_id = name[len(SHARE_PREFIX):]
                old = st.shares.get(group_id, TransportStatus(group_id))
                synced = _synced(report)
                st.shares[group_id] = TransportStatus(group_id, True, now, now if synced else old.last_sync,
                                                      dedupe_issues(report.issues))
                st.conflicts += report.conflicts
                st.merged += report.merged

    def _peer_synced(self, name: str, report: RunReport) -> None:
        """A peer (a phone, which connects to this PC) synced with us: record it like a run of *name*."""
        if self._stopped.is_set():
            return
        now = int(self._clock())
        with self._mu:
            st = self._status
            old = st.transports.get(name, TransportStatus(name))
            st.transports[name] = dataclasses.replace(old, last_sync=now)
            st.items_changed = _changed_items(report)
            st.license_adopted = False
            st.conflicts += report.conflicts
            st.merged += report.merged
        self._publish()
        if self.licence_only and report.licenses:
            self._request()  # a round offers the served licences for adoption at once

    def _publish(self) -> None:
        if self._post_result is not None:
            self._post_result(self.status())

    def status(self) -> SyncStatusView:
        with self._mu:
            st = self._status
            transports = tuple(st.transports[t.name] for t in self._transports)
            issues = dedupe_issues([*st.global_issues, *(i for t in transports for i in t.issues)])
            skipped = tuple(sorted({row for rows in st.skipped.values() for row in rows}))
            synced = [t.last_sync for t in transports if t.last_sync is not None]
            return SyncStatusView(
                configured=st.configured, last_sync=max(synced) if synced else None, transports=transports,
                issues=issues, skipped=skipped, conflicts=st.conflicts, merged=st.merged, running=self._running,
                listening=any(getattr(t, "listening", False) for t in self._transports), aborted=st.aborted,
                license_adopted=st.license_adopted, items_changed=st.items_changed,
                peer_synced_at=self._peer_synced_at(), shares=tuple(st.shares[k] for k in sorted(st.shares)))

    def _peer_synced_at(self) -> dict[str, int]:
        """The stored per-device times; empty when the vault is locked or not in a group."""
        try:
            state = load_sync_state(self.session)
        except Exception:  # noqa: BLE001 - a status read never fails the status bar
            return {}
        if state is None:
            return {}
        from . import seen

        times = dict(state.peer_synced_at)
        for peer, at in seen.times(state.group_id).items():
            times[peer] = max(at, times.get(peer, 0))
        return times

    # LAN enrollment ---------------------------------------------------------------------------------------

    def arm_enrollment(self, offer: Any) -> None:
        """Arm the LAN listener for one QR enrollment of *offer*; disarms itself when it expires."""
        lan: Any = next((t for t in self._transports if hasattr(t, "start_enrollment")), None)
        if lan is None or self._stopped.is_set():
            return
        if self.licence_only:
            self._open_listen_window(max(0.0, float(offer.expires_at) - float(self._clock()))
                                     + LICENCE_ONLY_LISTEN_SECONDS)

        def job() -> None:
            if self._stopped.is_set():
                return
            with self.gate.hold():
                _check_lease(self.session, self._lease)
                state = self._joined_state()
                if state is not None:
                    lan.ensure_listener(self.session, self._lease, state, self.gate)
                    lan.start_enrollment(offer, self.gate)

        self._worker.submit(job)
        delay = max(0.0, float(offer.expires_at) - float(self._clock()))
        for when in (delay, delay + ENROLL_GRACE_SECONDS):
            self._enroll_timers.append(self._scheduler.call_later(when, lambda: self._expire_enrollment(lan)))

    def _expire_enrollment(self, lan: Any) -> None:
        """Timer callback: disarm through the worker, inside the gate (like every other responder change)."""
        if self._stopped.is_set():
            return

        def job() -> None:
            if self._stopped.is_set():
                return
            with self.gate.hold():
                lan.expire_enrollment()

        self._worker.submit(job)

    def enrollment_result(self, offer_id: str) -> str | None:
        """The device id that enrolled with the armed offer *offer_id*, or None (not yet, or another offer).

        A plain attribute read (no gate), so the Tk thread may poll it.
        """
        enrolled = self.enrollment_peer(offer_id)
        return None if enrolled is None else enrolled.device_id

    def _lan_responder(self) -> Any:
        lan = next((t for t in self._transports if hasattr(t, "start_enrollment")), None)
        return getattr(lan, "responder", None)

    def enrollment_peer(self, offer_id: str) -> Any:
        """The ``PairedDevice`` accepted with *offer_id* (id and fingerprint for the screen), or None."""
        responder = self._lan_responder()
        enrolled = getattr(responder, "enrolled", None)
        if enrolled is None or getattr(responder, "enrolled_offer", None) != offer_id:
            return None
        return enrolled

    def pending_enrollment(self, offer_id: str) -> Any:
        """The ``lan_sync.PendingEnrollment`` waiting for Accept on *offer_id* (name, code), or None.

        A plain attribute read (no gate), like ``enrollment_result``.
        """
        pending = getattr(self._lan_responder(), "pending", None)
        if pending is None or getattr(pending, "offer_id", None) != offer_id:
            return None
        return pending

    def enrollment_declined(self, offer_id: str) -> bool:
        """True once the request for *offer_id* was declined (by the user or the Accept timeout)."""
        return getattr(self._lan_responder(), "declined_offer", None) == offer_id

    def decide_enrollment(self, offer_id: str, accept: bool) -> bool:
        """Accept or Decline the request waiting on *offer_id*; False when none waits (answered or timed out).

        Needs no gate: it wakes the transport thread, which admits the device inside the gate.
        """
        responder = self._lan_responder()
        decide = getattr(responder, "decide", None)
        return bool(decide(offer_id, accept)) if callable(decide) else False

    def cancel_enrollment(self, offer_id: str) -> bool:
        """Disarm the armed offer *offer_id* now (the QR window was closed), through a gated worker job.

        Returns False once the service stopped.
        """
        lan = next((t for t in self._transports if hasattr(t, "start_enrollment")), None)
        if lan is None or self._stopped.is_set():
            return False

        def job() -> None:
            if self._stopped.is_set():
                return
            with self.gate.hold():
                responder = getattr(lan, "responder", None)
                pairing = getattr(responder, "pairing", None)
                if pairing is not None and getattr(pairing.offer, "offer_id", None) == offer_id:
                    cast(Any, responder).stop_enrollment()  # pairing is only set on a responder

        self._worker.submit(job)
        return True

    def lan_listen_state(self) -> tuple[LANEndpoint | None, SyncIssue | None]:
        """``(endpoint the LAN listener accepts on or None, why it does not listen or None)``.

        Read it after a job submitted behind ``arm_enrollment`` finished (the worker runs jobs in order).
        """
        lan = next((t for t in self._transports if hasattr(t, "start_enrollment")), None)
        if lan is None:
            return None, SyncIssue("lan-not-listening")
        endpoint = lan.listening_endpoint() if hasattr(lan, "listening_endpoint") else None
        if endpoint is not None:
            return endpoint, None
        issue = getattr(lan, "listen_issue", None)
        if issue is None:
            with self._mu:  # only the reasons that keep the LAN listener from starting
                issue = next((i for i in self._status.global_issues if i.kind in _LAN_BLOCKING_ISSUES), None)
        return None, issue or SyncIssue("lan-not-listening")

    @property
    def lan_announcement(self) -> str:
        """The Bonjour announcement state ("off", "announcing", "public-network", "unavailable")."""
        lan = next((t for t in self._transports if hasattr(t, "start_enrollment")), None)
        announcer = getattr(lan, "announcer", None)
        return "off" if announcer is None else str(announcer.state)

    def lan_transport(self) -> Any:
        """The running LAN transport (pass it to ``remove_lan_peer`` so the peer is revoked at once)."""
        lan: Any = next((t for t in self._transports if hasattr(t, "start_enrollment")), None)
        return None if lan is None else lan.transport

    # UI jobs ---------------------------------------------------------------------------------------------------

    def submit(self, job: Callable[[Any, Any, SyncGate], Any],
               on_done: Callable[[Any, BaseException | None], None] | None = None, *,
               run_after: bool = False) -> bool:
        """Run ``job(session, lease, gate)`` on the worker inside the gate (Task 8 contract).

        For UI actions that change ``SyncGroupState`` (create, join, rotate,
        leave, remove a peer, enroll) or read it for display.  *lease* is the
        fenced lease.  Afterwards the listener and global status follow the
        stored state and the status is published; then ``on_done(result,
        error)`` is called on the worker thread (post it to Tk yourself).
        *run_after*: a job that succeeded is followed by a normal sync run
        (``run_now``; single flight, queued behind the job on the worker).
        Returns False, without calling *on_done*, once the service stopped.
        """
        if self._stopped.is_set():
            return False

        def run() -> None:
            result: Any = None
            error: BaseException | None = None
            try:
                with self.gate.hold():
                    try:
                        _check_lease(self.session, self._lease)
                        result = job(self.session, self._lease, self.gate)
                    finally:
                        if not self._cancelled():
                            with contextlib.suppress(Exception):
                                self._sync_listeners(self._joined_state())
            except Exception as exc:  # noqa: BLE001 - reported to the caller
                error = exc
            if run_after and error is None:
                self.run_now()
            self._publish()
            if on_done is not None:
                on_done(result, error)

        self._worker.submit(run)
        return True

    # reset ----------------------------------------------------------------------------------------------------

    def reset(self, on_done: Callable[[bool | None], None] | None = None) -> bool:
        """Clear this vault's sync state on the worker; stops the listener.

        Call only after the user explicitly confirmed (see ``reset_sync``).
        ``on_done`` gets True (cleared), False (nothing to clear) or None (the
        reset failed).  Returns False, without calling ``on_done``, once the
        service stopped.
        """
        if self._stopped.is_set():
            return False

        def job() -> None:
            cleared: bool | None = None
            try:
                with self.gate.hold():
                    self._sync_listeners(None)
                    cleared = bool(reset_sync(self.session, self._lease))
                with self._mu:
                    self._status = _Status(transports={t.name: TransportStatus(t.name) for t in self._transports})
            finally:
                self._publish()
                if on_done is not None:
                    on_done(cleared)

        self._worker.submit(job)
        return True


__all__ = [
    "DEBOUNCE_SECONDS", "NOTICE_KINDS", "POLL_SECONDS", "RUN_INTERVAL_SECONDS", "FolderAdapter", "LanAdapter",
    "SyncAborted", "SyncGate", "SyncService", "SyncStatusView", "ThreadScheduler", "ThreadWorker", "TkScheduler",
    "TransportStatus", "UiBarrier", "dedupe_issues", "reset_sync", "vault_change_marker",
]
