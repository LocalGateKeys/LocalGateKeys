"""Folder and Wi-Fi transport adapters used by the sync service (re-exported by service)."""
from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, cast

from localvault.module_lookup import ModuleLookup

from .folder_transport import FolderSync
from .lan_sync import LanResponder, transport_state
from .runner import RunReport, SyncIssue
from .service_gate import SyncAborted, SyncGate, TransportStatus
from .transport import LANEndpoint, SyncTransport
from .vault_bridge import (
    KEPT_IDENTITY_KEY,
    SyncGroupState,
    _check_lease,
)
from .vault_bridge_types import SHARE_BASES_KEY, SYNC_BASES_KEY

if TYPE_CHECKING:
    from . import service as _service
else:  # looked up on service when used, so a monkeypatched service.<name> reaches this code
    _service = ModuleLookup("localvault.sync.service")


def dedupe_issues(issues: Iterable[SyncIssue]) -> tuple[SyncIssue, ...]:
    seen: set[tuple[str, str]] = set()
    out: list[SyncIssue] = []
    for issue in issues:
        key = (issue.kind, issue.detail)
        if key not in seen:
            seen.add(key)
            out.append(issue)
    return tuple(out)


# --- transports -------------------------------------------------------------------------------------


class SyncTransportAdapter(Protocol):
    name: str

    def configured(self, state: SyncGroupState) -> bool: ...

    def run(self, session: Any, lease: Any, *, now: int, gate: SyncGate) -> RunReport: ...


class FolderAdapter:
    """The cloud-folder transport (``FolderSync.run_once``) for the stored ``folder_path``."""

    name = "folder"

    def __init__(self, *, install_id: str, _kdf_override: tuple[int, int, int] | None = None) -> None:
        self.install_id = install_id
        self._kdf_override = _kdf_override
        #: Set by a licence-only ``SyncService``: runs read licences only (``FolderSync.licence_round``).
        self.licence_only = False

    def configured(self, state: SyncGroupState) -> bool:
        return bool(state.folder_path)

    def run(self, session: Any, lease: Any, *, now: int, gate: SyncGate) -> RunReport:
        state = _service.load_sync_state(session)
        if state is None or not state.folder_path:
            return RunReport(issues=(SyncIssue("not-joined"),))
        fs = FolderSync(state.folder_path, install_id=self.install_id, _kdf_override=self._kdf_override)
        _release_folder_io(fs, gate, lease)
        if self.licence_only:
            return fs.licence_round(session, lease, now=now)
        name = _service.stored_device_name()
        if name:  # only a name the user set: the keyring keeps "Windows PC" otherwise
            from .folder_transport import rename_self

            rename_self(fs, session, lease, name, install_id=self.install_id, ui_released=gate.ui_released)
        return fs.run_once(session, lease, now=now)


#: Result key prefix of a share group's run (``SyncService._run_shares``).
SHARE_PREFIX = "share:"
#: Folder-only steps of a share run (keyring and notice I/O; never the vault), next to ``FOLDER_IO_STEPS``.
SHARE_FOLDER_IO_STEPS = ("read_keyring_bytes", "write_keyring", "_read_share_notice")

#: ``FolderSync`` steps that only touch the folder (never the vault).
FOLDER_IO_STEPS = ("_folder_exists", "_trusted_keyring", "_sweep_own_temp_files", "_sweep_keyring_temp_files",
                   "read_peers", "_own_file_status", "write_own", "read_removal_records", "_republish_own_records",
                   "_sync_rotation_note")


def _release_folder_io(fs: FolderSync, gate: SyncGate, lease: Any, extra: tuple[str, ...] = ()) -> None:
    """Folder I/O (a cloud placeholder download can stall any of these) runs with the UI free.

    The state lock stays held; only vault access stays parked.  The own-file write is fenced:
    lease, service and park state are checked again right before it.
    """
    for name in (*FOLDER_IO_STEPS, *extra):
        setattr(fs, name, _ui_released(gate, getattr(fs, name)))
    fs.write_own = _fenced(lease, fs.write_own)  # type: ignore[method-assign]  # per-instance wrap of a bound method


def _ui_released(gate: SyncGate, fn: Callable[..., Any]) -> Callable[..., Any]:
    def call(*args: Any, **kwargs: Any) -> Any:
        with gate.ui_released():
            return fn(*args, **kwargs)

    return call


def _fenced(lease: Any, fn: Callable[..., Any]) -> Callable[..., Any]:
    def call(*args: Any, **kwargs: Any) -> Any:
        _call_lease(lease)
        return fn(*args, **kwargs)

    return call


def _call_lease(lease: Any) -> None:
    check = getattr(lease, "check", None)
    if check is None and callable(lease):
        check = lease
    if check is None:
        raise SyncAborted("A sync lease is required")
    check()


class FencedLease:
    """The lease the service hands to transports: refuses once the service stopped or the UI park broke.

    Every bridge read/write and every transport write checks the lease first,
    so this is the per-service write fence: a run of a stopped service (vault
    locked, maybe unlocked again with a new service) or a run whose UI park
    timed out aborts at its next check without writing.
    """

    def __init__(self, lease: Any, gate: SyncGate, stopped: Callable[[], bool]) -> None:
        self._lease, self._gate, self._stopped = lease, gate, stopped

    def check(self) -> None:
        if self._stopped():
            raise SyncAborted("The sync service stopped")
        self._gate.check()
        _call_lease(self._lease)


class _ReleasingTransport:
    """The listener transport for ``sync_with``: network round trips release the gate."""

    def __init__(self, inner: Any, gate: SyncGate) -> None:
        self._inner, self._gate = inner, gate

    @property
    def state(self) -> Any:
        return self._inner.state

    def request(self, *args: Any, **kwargs: Any) -> bytes:
        with self._gate.released():
            return cast(bytes, self._inner.request(*args, **kwargs))


class _GatedEnrollment:
    """Passed to ``LanResponder.start_enrollment`` so the enrollment handler runs inside the gate."""

    def __init__(self, inner: Any, gate: SyncGate) -> None:
        self._inner, self._gate = inner, gate

    @property
    def state(self) -> Any:
        return self._inner.state

    def set_enrollment_handler(self, handler: Callable[[bytes], bytes | None] | None) -> None:
        """Install *handler* behind the gate; its responder's ``enroll_prefilter`` runs first, outside it.

        A frame for no armed offer, an expired one or another offer id is answered
        without waiting for the gate (a sync run in progress), so stray frames
        cannot queue up behind it or delay it.
        """
        if handler is None:
            self._inner.set_enrollment_handler(None)
            return
        owner = getattr(handler, "__self__", None)
        prefilter = getattr(owner, "enroll_prefilter", None)
        verify, reveal, wait, finish = (getattr(owner, name, None) for name in (
            "enroll_verify", "enroll_reveal", "await_decision", "enroll_finish"))
        if callable(verify) and callable(reveal) and callable(wait) and callable(finish):
            # Verify and admit inside the gate; sending the reveal and the wait for Accept (up to a
            # minute) hold no gate, so sync runs and other requests go on while the prompt is open.
            gated_verify, gated_finish = self._gate.wrap(verify), self._gate.wrap(finish)

            def run(raw: bytes, send: Callable[[bytes], None] | None = None) -> bytes | None:
                first = gated_verify(raw)
                if isinstance(first, bytes) or first is None:
                    return first
                if not reveal(first, send):
                    return None
                return cast("bytes | None", gated_finish(first, wait(first)))
        else:
            run = self._gate.wrap(handler)

        def enroll(raw: bytes, send: Callable[[bytes], None] | None = None) -> bytes | None:
            if callable(prefilter):
                answered, reply = prefilter(raw)
                if answered:
                    return cast("bytes | None", reply)
            return run(raw, send)

        self._inner.set_enrollment_handler(enroll)


#: Global issues that stop the LAN listener from starting (``_joined_state`` returns None for them).
_LAN_BLOCKING_ISSUES = frozenset({"rejoin-required", "state-corrupt", "not-joined"})

_LISTEN_ERRNO_TEXT = {
    10049: "this address does not belong to this PC any more",  # WSAEADDRNOTAVAIL
    49: "this address does not belong to this PC any more",  # EADDRNOTAVAIL (macOS)
    99: "this address does not belong to this PC any more",  # EADDRNOTAVAIL (Linux)
    10048: "another app already uses this port",  # WSAEADDRINUSE
    48: "another app already uses this port",
    98: "another app already uses this port",
    10013: "Windows refused this port (another app or a reserved port range)",  # WSAEACCES
    13: "the system refused this port",
}


def _listen_failure_detail(exc: BaseException) -> str:
    """Readable reason for a failed bind; the original error stays in the text for the error log."""
    cause = exc if isinstance(exc, OSError) else exc.__cause__
    text = f"{type(exc).__name__}: {exc}"
    if isinstance(cause, OSError):
        code = getattr(cause, "winerror", None) or cause.errno
        reason = _LISTEN_ERRNO_TEXT.get(int(code)) if code is not None else None
        text = f"{reason} ({type(cause).__name__} {code})" if reason else f"{type(cause).__name__}: {cause}"
    return text


class LanAdapter:
    """LAN sync: owns the listener and the vault's ONE transport state (one hello counter source).

    The listener runs while the vault is unlocked, joined on this installation,
    and *endpoint* (this device's own private ``LANEndpoint``, from settings)
    is set.  Listening, serving and requesting all use the same transport and
    transport state; the hello counter source and the request handlers run
    inside the gate.
    """

    name = "lan"

    def __init__(self, *, install_id: str, endpoint: Callable[[], LANEndpoint | None],
                 transport_factory: Callable[[Any], Any] | None = None,
                 clock: Callable[[], float] | None = None, monotonic: Callable[[], float] | None = None,
                 timeout: float | None = None, announcer: Any = None, browser: Any = None) -> None:
        self.install_id = install_id
        #: sync.discovery_client browser: finds a paired host whose pinned address stopped answering
        #: (None: no discovery).
        self.browser = browser
        self._endpoint = endpoint
        self.announcer = announcer  # sync.announce.Announcer, or None (no Bonjour announcement)
        self._factory = transport_factory or SyncTransport
        self._clock = clock or time.time
        self._monotonic = monotonic or time.monotonic
        self._timeout = timeout
        self._mu = threading.Lock()
        self._closed = False
        self._key: tuple[str, str, LANEndpoint] | None = None
        self.transport: Any = None
        self.responder: LanResponder | None = None
        self.listen_issue: SyncIssue | None = None
        #: Set by the service: called with the report of each merge a peer (a phone) started.
        self.on_served: Callable[[RunReport], None] | None = None
        #: Set by a licence-only ``SyncService``: exchanges send an empty view and keep only licences.
        self.licence_only = False

    @property
    def listening(self) -> bool:
        return self.transport is not None

    def _wanted_endpoint(self) -> LANEndpoint | None:
        try:
            endpoint = self._endpoint()
        except Exception:  # noqa: BLE001 - a bad setting means "not listening"
            return None
        return endpoint if isinstance(endpoint, LANEndpoint) else None

    def configured(self, state: SyncGroupState) -> bool:
        return self._wanted_endpoint() is not None

    def ensure_listener(self, session: Any, lease: Any, state: SyncGroupState, gate: SyncGate) -> None:
        """Start (or restart for another identity/endpoint) the listener; call inside the gate."""
        endpoint = self._wanted_endpoint()
        with self._mu:
            if self._closed:
                self.listen_issue = None
                return
            key = None if endpoint is None else (state.device_id, state.group_id, endpoint)
            if key is not None and key == self._key and self.transport is not None:
                self.listen_issue = None  # already listening there: an old failure no longer applies
                self._announce(state, endpoint)  # the group key may have rotated
                return
            self._stop_locked()
            if key is None:
                self.listen_issue = None
                return
            try:
                tstate = transport_state(state, session, lease, gate=gate.hold)  # gate only for block refills
                transport = self._factory(tstate)
                responder = LanResponder(session, lease, install_id=self.install_id,
                                         clock=lambda: int(self._clock()), monotonic=self._monotonic)
                responder.on_served = self._served
                responder.licence_only = self.licence_only
                responder.own_name = _service.effective_device_name  # this PC's name for the `name` message (read per reply)
                transport.set_peer_request_handler(gate.wrap(responder))
            except Exception as exc:
                # Kept visible (the pairing screen reports it) instead of only in a log line.
                self.listen_issue = SyncIssue("listen-failed", f"{type(exc).__name__}: {exc}")
                raise
            try:
                transport.start(cast("LANEndpoint", endpoint))  # key is None (returned above) when endpoint is
            except (OSError, ValueError) as exc:  # TransportError is a ValueError
                self.listen_issue = SyncIssue("listen-failed", _listen_failure_detail(exc))
                return
            self.listen_issue = None
            self.transport, self.responder, self._key = transport, responder, key
            self._announce(state, endpoint)

    def _announce(self, state: SyncGroupState, endpoint: LANEndpoint | None) -> None:
        if self.announcer is None or endpoint is None:
            return
        from .lan_sync import _group_key

        with contextlib.suppress(Exception):  # announcing is best effort; the pinned address still works
            self.announcer.start(_group_key(state), state.device_id, endpoint.host, endpoint.port)

    def _served(self, report: RunReport) -> None:
        on_served = self.on_served
        if on_served is not None:
            on_served(report)

    def _stop_locked(self) -> None:
        if self.announcer is not None:
            with contextlib.suppress(Exception):
                self.announcer.stop()
        transport, responder = self.transport, self.responder
        self.transport = self.responder = None
        self._key = None
        if responder is not None:
            with contextlib.suppress(Exception):
                responder.stop_enrollment()
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.stop()

    def listening_endpoint(self) -> LANEndpoint | None:
        """The endpoint the listener is bound to and accepting on, or None when nothing listens."""
        transport, key = self.transport, self._key
        if transport is None or key is None:
            return None
        if getattr(transport, "running", True) is False:
            return None
        thread = getattr(transport, "_listener_thread", None)
        if thread is not None and not thread.is_alive():
            return None
        endpoint = getattr(transport, "endpoint", None)
        return endpoint if isinstance(endpoint, LANEndpoint) else key[2]

    def stop_listener(self) -> None:
        with self._mu:
            self._stop_locked()

    def close(self) -> None:
        """Stop the listener for good (the service stopped)."""
        with self._mu:
            self._closed = True
            self._stop_locked()

    def start_enrollment(self, offer: Any, gate: SyncGate) -> bool:
        responder, transport = self.responder, self.transport
        if responder is None or transport is None:
            return False
        responder.start_enrollment(offer, cast(Any, _GatedEnrollment(transport, gate)))  # duck-typed transport
        return True

    def expire_enrollment(self) -> None:
        responder = self.responder
        if responder is not None:
            responder.expire_enrollment()

    def _find_again(self, releasing: Any, gate: SyncGate, session: Any, lease: Any, peer_id: str, now: int,
                    found_box: list[Any]) -> RunReport | None:
        """The pinned address of *peer_id* failed: dial its announced LAN addresses (capped).

        The first exchange that completes (``wrote``: the hello verified the pinned keys) stores that
        address and its report is returned; None when no announced address worked.
        """
        from . import discovery, discovery_client
        from .lan_sync import _group_key, peer_endpoint, save_peer_endpoint

        if not found_box:
            try:
                with gate.released():  # the browse waits on the network: never inside the gate
                    found_box.append(self.browser.browse(discovery.SERVICE_TYPE, discovery_client.BROWSE_SECONDS))
            except Exception:  # noqa: BLE001 - discovery is best effort; the pinned failure stands
                found_box.append([])
        _check_lease(session, lease)
        state = _service.load_sync_state(session)  # read again: the gate was released while browsing
        pinned = peer_endpoint(state, peer_id) if state is not None else None
        if pinned is None or not found_box[0]:
            return None
        targets = discovery_client.candidates(found_box[0], _group_key(cast("SyncGroupState", state)), peer_id, now,
                                              port=pinned.port, exclude=pinned)
        timeout = min(self._timeout or discovery_client.DIAL_SECONDS, discovery_client.DIAL_SECONDS)
        for target in targets:
            report = _service.sync_with(releasing, peer_id, session, lease, install_id=self.install_id, now=now,
                               endpoint=target, timeout=timeout, licence_only=self.licence_only,
                               own_name=_service.effective_device_name())
            if report.wrote:
                save_peer_endpoint(session, lease, peer_id, target, install_id=self.install_id)
                return report
        return None

    def run(self, session: Any, lease: Any, *, now: int, gate: SyncGate) -> RunReport:
        transport, responder = self.transport, self.responder
        if transport is None:
            issue = self.listen_issue or SyncIssue("lan-not-listening")
            return RunReport(issues=(issue,))
        state = _service.load_sync_state(session)
        if state is None:
            return RunReport(issues=(SyncIssue("not-joined"),))
        issues: list[SyncIssue] = []
        skipped: set[tuple[str, str]] = set()
        applied = deleted = conflicts = merged = 0
        own = None
        wrote = False
        licenses: list[dict[str, Any]] = []
        releasing = _ReleasingTransport(transport, gate)
        found_box: list[Any] = []  # one browse per run, shared by every unreachable host
        for entry in state.lan_peers:
            peer_id = entry.get("device_id")
            if not isinstance(peer_id, str) or entry.get("revoked") is True or not entry.get("endpoint"):
                continue  # a peer without an endpoint (a phone) connects to us instead
            try:
                report = _service.sync_with(cast(Any, releasing), peer_id, session, lease, install_id=self.install_id, now=now,
                                   timeout=self._timeout, licence_only=self.licence_only,
                                   own_name=_service.effective_device_name())
                if any(i.kind == "unreachable" for i in report.issues) and self.browser is not None:
                    report = self._find_again(releasing, gate, session, lease, peer_id, now, found_box) or report
            except SyncAborted:
                raise  # the vault locked or the service stopped: no further peer, no normal run record
            except Exception as exc:  # noqa: BLE001 - one broken or hostile peer must not stop the others
                issues.append(SyncIssue("error", f"{peer_id}: {type(exc).__name__}"))
                continue
            applied, deleted = applied + report.applied, deleted + report.deleted
            conflicts += report.conflicts
            merged += report.merged
            skipped.update(report.skipped)
            issues.extend(report.issues)
            wrote = wrote or report.wrote
            licenses.extend(report.licenses)
            if report.own_states is not None:
                own = report.own_states
        if responder is not None and responder.last_report is not None:
            issues.extend(responder.last_report.issues)  # problems seen while serving peers
            licenses.extend(responder.last_report.licenses)  # licences received from peers we served
            responder.last_report = None
        take_outdated = getattr(transport, "take_outdated_peers", None)
        if callable(take_outdated):
            # Paired devices whose signed hello was of an older protocol (refused, never downgraded).
            for peer_id in take_outdated():
                issues.append(SyncIssue("peer-update-needed", f"{peer_id}: older Wi-Fi sync version"))
        return RunReport(applied=applied, deleted=deleted, conflicts=conflicts, skipped=tuple(sorted(skipped)),
                         issues=tuple(issues), own_states=own, wrote=wrote, licenses=tuple(licenses),
                         merged=merged)


# --- reset ---------------------------------------------------------------------------------------------


def reset_sync(session: Any, lease: Any) -> bool:
    """Forget this vault's sync state (``sync_meta``, the group, the kept identity, the sync base stores).

    For recovery from structural sync-metadata corruption or a forged conflict.
    Call it ONLY after the user explicitly confirmed (it drops the group key,
    device identity and all per-item version vectors; re-joining is needed).
    Items stay; the next join publishes them anew.  Returns whether anything
    was cleared.  In the app, use ``SyncService.reset`` (worker + gate).
    """
    _check_lease(session, lease)
    from .removal import forget_session_watch

    forget_session_watch(session)  # a later removal notice must not erase a vault that reset sync
    payload = session._require_typed_catalog()
    if ("sync_meta" not in payload and "sync_group" not in payload and KEPT_IDENTITY_KEY not in payload
            and SYNC_BASES_KEY not in payload and SHARE_BASES_KEY not in payload):
        return False
    with session.transaction():
        payload = session._require_typed_catalog()
        payload.pop("sync_meta", None)
        payload.pop("sync_group", None)
        payload.pop(KEPT_IDENTITY_KEY, None)  # after a reset the next join gets a new device id
        # Field merge bases (contract 2026-12-01 F3.4): earlier secret values, dropped with the vectors.
        payload.pop(SYNC_BASES_KEY, None)
        payload.pop(SHARE_BASES_KEY, None)
        _check_lease(session, lease)
    return True


def vault_change_marker(session: Any) -> Any:
    """Cheap value that changes on every vault write (the digest of the last saved file)."""
    return getattr(session, "_disk_digest", None)


# --- the service ---------------------------------------------------------------------------------------


_UNSET = object()


@dataclass
class _Status:
    configured: bool = False
    global_issues: tuple[SyncIssue, ...] = ()
    transports: dict[str, TransportStatus] = field(default_factory=dict)
    skipped: dict[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    conflicts: int = 0
    merged: int = 0
    aborted: bool = False
    license_adopted: bool = False
    items_changed: int = 0
    shares: dict[str, TransportStatus] = field(default_factory=dict)


def _synced(report: RunReport) -> bool:
    """Whether *report* counts for "Last synced": it merged, and no host closed on this device."""
    return report.own_states is not None and not any(i.kind == "not-accepted" for i in report.issues)


def _changed_items(report: RunReport) -> int:
    return report.applied + report.deleted + report.conflicts
