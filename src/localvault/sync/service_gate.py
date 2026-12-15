"""Sync service timing, UI barrier, gate, schedulers and status (re-exported by service)."""
from __future__ import annotations

import contextlib
import logging
import queue
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from .runner import SyncIssue

RUN_INTERVAL_SECONDS = 5 * 60
DEBOUNCE_SECONDS = 10
POLL_SECONDS = 1.0
#: Licence-only: how long the LAN listener stays up after a requested round (and after a pairing code expires).
LICENCE_ONLY_LISTEN_SECONDS = 120.0
#: Longest the Tk thread stays parked for one held gate before it carries on regardless.
MAX_UI_PARK_SECONDS = 120.0

#: Issue kinds that are informational: shown in the sync screen, but the status bar stays calm.
NOTICE_KINDS = frozenset({
    "counter-resynced", "keyring-restored", "busy", "ignored-file", "stale-self", "unreachable", "no-endpoint",
    # A share owner re-signed its approvals over a join that raced them (sub-plan 07): information only.
    "keyring-merged",
    # A share member waits for the owner's approval before anything syncs (sub-plan 07): information only.
    "awaiting-approval",
})

_log = logging.getLogger("localvault.sync.service")


class SyncAborted(RuntimeError):
    """The run stopped because the service stopped or the vault locked."""


# --- UI barrier and the gate ----------------------------------------------------------------------


class ParkToken:
    """One parking of the UI thread: ``release`` lets it go; ``broken`` is set if it gave up waiting."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.broken = threading.Event()


class UiBarrier:
    """Parks the UI thread inside a posted callable while a worker uses the vault.

    *post* queues a callable on the UI thread (``AgentApp._post_to_ui``).
    ``park`` returns once the UI thread is parked; ``unpark`` lets it go.  On
    the UI thread itself both are no-ops.

    Safety valve: after *max_park* seconds the UI thread marks the token
    broken and resumes.  From then on the gate refuses every vault touch of
    that hold (``SyncGate.check`` raises ``SyncAborted``), so the run aborts at
    its next check without writing.
    """

    def __init__(self, post: Callable[[Callable[[], None]], None], *,
                 is_ui_thread: Callable[[], bool], max_park: float = MAX_UI_PARK_SECONDS,
                 poll: float = 0.05) -> None:
        self._post = post
        self._is_ui_thread = is_ui_thread
        self._max_park = max_park
        self._poll = poll

    def park(self, cancelled: Callable[[], bool]) -> ParkToken | None:
        if self._is_ui_thread():
            return None
        parked = threading.Event()
        token = ParkToken()
        max_park = self._max_park

        def hold() -> None:
            parked.set()
            if not token.release.wait(max_park):
                token.broken.set()  # set before the UI resumes: the worker's next check aborts
                _log.warning("sync kept the UI parked for %.0f s; aborting the run and resuming the UI", max_park)

        self._post(hold)
        while not parked.wait(self._poll):
            if cancelled():
                token.release.set()  # if the UI picks it up later, it returns at once
                raise SyncAborted("Sync stopped while waiting for the UI")
        return token

    @staticmethod
    def unpark(token: ParkToken | None) -> None:
        if token is not None:
            token.release.set()


class SyncGate:
    """The one lock for sync state, plus the optional UI barrier (see the module docstring)."""

    def __init__(self, barrier: UiBarrier | None = None, *, cancelled: Callable[[], bool] | None = None) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._owner: int | None = None
        self._count = 0
        self._barrier = barrier
        self._token: Any = None
        self._parked = False
        self._broken = False  # a park of the current outermost hold timed out
        self.cancelled: Callable[[], bool] = cancelled or (lambda: False)
        #: Optional vault change marker (set by the service).  Each window in which
        #: the owner lets the UI run (``ui_released``/``released``) compares it
        #: before and after; a change not explained by gated (sync) holds inside
        #: the window sets ``ui_changed``.
        self.watch: Callable[[], Any] | None = None
        self.ui_changed = False
        self._window_log: list[tuple[Any, Any]] | None = None

    def _watched(self) -> Any:
        watch = self.watch
        if watch is None:
            return None
        try:
            return watch()
        except Exception:  # noqa: BLE001 - a locked session has no marker
            return None

    def _open_window(self) -> tuple[Any, Any]:
        """Start watching a UI window; returns (marker before, the enclosing window's log)."""
        outer = self._window_log
        self._window_log = []
        return self._watched(), outer

    def _close_window(self, before: Any, outer: list[tuple[Any, Any]] | None) -> None:
        """End a UI window: any marker change not made by a gated hold may be a user edit."""
        log, self._window_log = self._window_log or [], outer
        if outer is not None:
            outer.extend(log)
        if self.watch is None:
            return
        current = before
        for entered, left in log:
            if entered != current:
                self.ui_changed = True
            current = left
        if self._watched() != current:
            self.ui_changed = True

    def owned(self) -> bool:
        return self._owner == threading.get_ident()

    def _acquire(self) -> None:
        me = threading.get_ident()
        with self._cond:
            if self._owner == me:
                self._count += 1
                return
            while self._owner is not None:
                self._cond.wait()
            self._owner, self._count = me, 1

    def _release(self) -> None:
        with self._cond:
            self._count -= 1
            if self._count == 0:
                self._owner = None
                self._broken = False
                self._cond.notify_all()

    @staticmethod
    def _token_broken(token: Any) -> bool:
        broken = getattr(token, "broken", None)
        return isinstance(broken, threading.Event) and broken.is_set()

    def check(self) -> None:
        """Raise ``SyncAborted`` if the UI stopped being parked under this hold (park timeout).

        Called before every vault touch (through the service's lease); a no-op
        for threads that do not hold the gate.
        """
        if not self.owned():
            return
        if self._parked and self._token_broken(self._token):
            self._broken = True
        if self._broken:
            raise SyncAborted("The UI resumed after the park timeout; sync run aborted")

    def _park(self) -> None:
        if self._barrier is not None and not self._parked:
            self._token = self._barrier.park(self.cancelled)
            self._parked = True

    def _unpark(self) -> None:
        if self._parked:
            self._parked = False
            token, self._token = self._token, None
            if self._token_broken(token):
                self._broken = True
            if self._barrier is not None:
                self._barrier.unpark(token)

    @contextlib.contextmanager
    def hold(self) -> Iterator[None]:
        """Hold the lock (reentrant) and park the UI thread for the outermost hold."""
        self._acquire()
        parked_here = False
        # Inside a UI window of the owner, record the marker around this (sync) hold.
        log = self._window_log if not self._parked else None
        entered = self._watched() if log is not None else None
        try:
            if not self._parked:
                self._park()
                parked_here = self._parked
            yield
        finally:
            if log is not None:
                log.append((entered, self._watched()))
            if parked_here:
                self._unpark()
            self._release()

    @contextlib.contextmanager
    def ui_released(self) -> Iterator[None]:
        """Inside ``hold``: let the UI run (no vault access here) but keep the lock."""
        was_parked = self.owned() and self._parked
        before, outer = self._open_window()
        if was_parked:
            self._unpark()
        try:
            yield
        finally:
            if was_parked:
                self._park()
            self._close_window(before, outer)

    @contextlib.contextmanager
    def released(self) -> Iterator[None]:
        """Inside ``hold``: give up the lock and the UI completely (network waits)."""
        if not self.owned():
            yield
            return
        was_parked = self._parked
        before, outer = self._open_window()
        self._unpark()
        broken, self._broken = self._broken, False
        with self._cond:
            count, self._count, self._owner = self._count, 0, None
            self._cond.notify_all()
        try:
            yield
        finally:
            self._acquire()
            with self._cond:
                self._count = count
            self._broken = broken  # a timed-out park earlier in this run still aborts it
            if was_parked:
                self._park()
            self._close_window(before, outer)

    def wrap(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        """*fn* run inside ``hold`` (for handlers called on transport threads)."""

        def gated(*args: Any, **kwargs: Any) -> Any:
            with self.hold():
                return fn(*args, **kwargs)

        gated.__wrapped__ = fn  # type: ignore[attr-defined]
        return gated


# --- worker and schedulers ------------------------------------------------------------------------


class Scheduler(Protocol):
    def call_later(self, delay: float, fn: Callable[[], None]) -> Any: ...

    def cancel(self, handle: Any) -> None: ...


class ThreadScheduler:
    """``threading.Timer`` scheduler (callbacks on timer threads)."""

    def call_later(self, delay: float, fn: Callable[[], None]) -> threading.Timer:
        timer = threading.Timer(max(0.0, delay), fn)
        timer.daemon = True
        timer.name = "localgatekeys-sync-timer"
        timer.start()
        return timer

    def cancel(self, handle: Any) -> None:
        if isinstance(handle, threading.Timer):
            handle.cancel()


class TkScheduler:
    """``root.after`` scheduler: callbacks run on the Tk thread; call it from the Tk thread only."""

    def __init__(self, root: Any) -> None:
        self.root = root

    def call_later(self, delay: float, fn: Callable[[], None]) -> Any:
        return self.root.after(max(1, int(delay * 1000)), fn)

    def cancel(self, handle: Any) -> None:
        with contextlib.suppress(Exception):
            self.root.after_cancel(handle)


class ThreadWorker:
    """One daemon thread running submitted jobs in order; started on the first job.

    A job that raises never ends the thread (any ``BaseException`` is logged),
    except ``KeyboardInterrupt``/``SystemExit``: those are logged and the
    thread stops.  ``submit`` starts a new thread whenever the previous one is
    gone, so a worker never stays dead with jobs waiting.
    """

    def __init__(self, name: str = "localgatekeys-sync") -> None:
        self.name = name
        self._queue: queue.Queue[Callable[[], None] | None] = queue.Queue()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stopped = False

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def submit(self, fn: Callable[[], None]) -> None:
        with self._lock:
            if self._stopped:
                return
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._loop, name=self.name, daemon=True)
                self._thread.start()
            self._queue.put(fn)

    def _loop(self) -> None:
        try:
            while True:
                fn = self._queue.get()
                if fn is None:
                    return
                try:
                    fn()
                except (KeyboardInterrupt, SystemExit):
                    _log.exception("sync worker interrupted; its thread stops (the next job starts a new one)")
                    return
                except BaseException:  # noqa: BLE001 - one failed job must not end the worker
                    _log.exception("sync job failed")
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None

    def stop(self, wait: bool = False, timeout: float = 2.0) -> None:
        with self._lock:
            self._stopped = True
            thread = self._thread
        self._queue.put(None)
        if wait and thread is not None and thread is not threading.current_thread():
            thread.join(timeout)


# --- status -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TransportStatus:
    """``last_sync``: when a run of this transport last reached the merge step."""

    name: str
    configured: bool = False
    last_run: int | None = None
    last_sync: int | None = None
    issues: tuple[SyncIssue, ...] = ()


@dataclass(frozen=True)
class SyncStatusView:
    """What the status bar and the sync screen show.

    ``issues`` are de-duplicated by (kind, detail) across transports;
    ``skipped`` lists local records sync cannot read (id, reason);
    ``conflicts`` counts conflict copies made since unlock (the same detail changed on two devices);
    ``merged`` counts items whose changes from two devices were combined without a copy since unlock.
    """

    configured: bool = False
    last_sync: int | None = None
    transports: tuple[TransportStatus, ...] = ()
    issues: tuple[SyncIssue, ...] = ()
    skipped: tuple[tuple[str, str], ...] = ()
    conflicts: int = 0
    running: bool = False
    #: Items combined from two devices' changes with no conflict copy since unlock (field merge, 2026-12-01).
    merged: int = 0
    listening: bool = False
    aborted: bool = False
    #: The last run installed a Pro licence received by sync.
    license_adopted: bool = False
    #: How many items the last run, or the last sync a peer started, added, changed or deleted.
    items_changed: int = 0
    #: Per-device "last synced" times (``SyncGroupState.peer_synced_at``): peer id -> unix seconds.
    peer_synced_at: Mapping[str, int] = field(default_factory=dict)
    #: Shared collections (sub-plan 07): one status per share group (``name`` is the group id), kept
    #: apart from the device-sync ``issues``.
    shares: tuple[TransportStatus, ...] = ()

    @property
    def needs_attention(self) -> bool:
        return any(issue.kind not in NOTICE_KINDS for issue in self.issues)
