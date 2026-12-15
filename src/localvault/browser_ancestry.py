"""Verify that a native-host process was launched by a real, signed browser.

Browsers start the registered native-messaging host themselves: Chromium
browsers on Windows normally go through ``cmd.exe /d /s /c "host" ...`` (or
launch the ``.exe`` directly when the ``NativeHostsExecutablesLaunchDirectly``
policy is set), Firefox launches it directly.  Any other same-user program can
also start the registered host and speak native messaging on its stdin, so
the host's argv (the extension origin) proves nothing about the caller.

:func:`verify_browser_ancestry` walks the parent chain of a process:

1. skip at most :data:`MAX_SELF_HOPS` ancestors whose image is one of the
   caller-supplied *self images* (the native host launcher, a venv redirector,
   the Python interpreter);
2. allow at most one ``cmd.exe`` from the Windows system directory
   (``System32``, or ``SysWOW64`` for a 32-bit browser);
3. require the next ancestor to be an allow-listed browser image
   (:data:`BROWSER_SIGNERS`) whose file carries a valid Authenticode signature
   (``WinVerifyTrust``) from that browser's vendor.

Every hop requires the parent to have been created before the child, so a
recycled parent PID never counts as the launcher.  Everything fails closed.

This is defense in depth, not a same-user malware boundary: a same-user
process can still drive a real browser (remote debugging, a sideloaded copy of
the extension) or start the host with a spoofed parent process attribute.

Standard library only (ctypes): the native host imports this before any
third-party package.
"""
from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

# Browser image name -> Authenticode signer organisations accepted for it.
BROWSER_SIGNERS: dict[str, frozenset[str]] = {
    "chrome.exe": frozenset({"Google LLC"}),
    "msedge.exe": frozenset({"Microsoft Corporation"}),
    "brave.exe": frozenset({"Brave Software, Inc."}),
    "firefox.exe": frozenset({"Mozilla Corporation"}),
    "vivaldi.exe": frozenset({"Vivaldi Technologies AS"}),
    "opera.exe": frozenset({"Opera Norway AS"}),
}
MAX_SELF_HOPS = 4

# Error code/message shared by the native host and the agent.
BROWSER_UNVERIFIED_CODE = "caller_not_browser"
BROWSER_UNVERIFIED_MESSAGE = (
    "LocalGateKeys accepts browser requests only from a native host started by a "
    "signed Chrome, Edge, Brave, Firefox, Vivaldi or Opera. Restart the browser; "
    "if this repeats, repair the browser bridge from Connections."
)


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    parent_pid: int
    image: str
    created: int  # FILETIME ticks (100 ns since 1601)


@dataclass(frozen=True)
class AncestryDecision:
    ok: bool
    code: str = "ok"
    browser: str = ""

    def __bool__(self) -> bool:
        return self.ok


ProcessLookup = Callable[[int], "ProcessInfo | None"]
SignerLookup = Callable[[str], "str | None"]


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)) if path else ""


# ---------------------------------------------------------------------------
# Windows primitives (ctypes)
# ---------------------------------------------------------------------------

def _system_directories() -> tuple[str, ...]:
    """``<Windows>\\System32`` and ``SysWOW64`` from the API, never from %SystemRoot%."""
    from .winpaths import system_windows_directory

    root = system_windows_directory()
    if not root:
        return ()
    return (os.path.join(root, "System32"), os.path.join(root, "SysWOW64"))


def _is_system_cmd(image: str) -> bool:
    if os.path.basename(image).lower() != "cmd.exe":
        return False
    return any(_norm(image) == _norm(os.path.join(directory, "cmd.exe"))
               for directory in _system_directories())


def _parent_pid_map() -> dict[int, int]:
    import ctypes
    import ctypes.wintypes as wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot_fn = kernel32.CreateToolhelp32Snapshot
    snapshot_fn.argtypes = [wintypes.DWORD, wintypes.DWORD]
    snapshot_fn.restype = wintypes.HANDLE
    first, following = kernel32.Process32FirstW, kernel32.Process32NextW
    for function in (first, following):
        function.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        function.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    snapshot = snapshot_fn(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if not snapshot or snapshot == wintypes.HANDLE(-1).value:
        return {}
    parents: dict[int, int] = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        more = first(snapshot, ctypes.byref(entry))
        while more:
            parents[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
            more = following(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return parents


def _open_process_info(pid: int, parents: dict[int, int]) -> ProcessInfo | None:
    import ctypes
    import ctypes.wintypes as wintypes

    if pid <= 4 or pid not in parents:
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                    ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return None
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            return None
        created = (int(times[0].dwHighDateTime) << 32) | int(times[0].dwLowDateTime)
        return ProcessInfo(pid=pid, parent_pid=parents[pid], image=buffer.value, created=created)
    finally:
        kernel32.CloseHandle(handle)


def windows_process_lookup() -> ProcessLookup:
    """A lookup over one Toolhelp snapshot (parent PIDs) plus live handles."""
    parents = _parent_pid_map()
    return lambda pid: _open_process_info(pid, parents)


def process_image(pid: int) -> str:
    """Full image path of ``pid`` or "" (best effort)."""
    if os.name != "nt":
        return ""
    try:
        info = _open_process_info(pid, {pid: 0})
    except Exception:
        return ""
    return info.image if info else ""


def _verified_signer(path: str, *, catalog: bool) -> str | None:
    """Organisation (O=, else CN=) of the valid signer of ``path``, or None.

    ``catalog=False``: the Authenticode signature embedded in the file. ``catalog=True``: the signature of the
    Windows security catalog that lists the file's SHA-256 hash (how Windows signs most of its own programs).
    ``WinVerifyTrust`` with the generic verify policy, no UI and no network revocation retrieval; the signer
    certificate comes from the verified state.
    """
    import ctypes
    import ctypes.wintypes as wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]

    class WINTRUST_CATALOG_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("dwCatalogVersion", wintypes.DWORD),
                    ("pcwszCatalogFilePath", wintypes.LPCWSTR), ("pcwszMemberTag", wintypes.LPCWSTR),
                    ("pcwszMemberFilePath", wintypes.LPCWSTR), ("hMemberFile", wintypes.HANDLE),
                    ("pbCalculatedFileHash", ctypes.c_void_p), ("cbCalculatedFileHash", wintypes.DWORD),
                    ("pcCatalogContext", ctypes.c_void_p), ("hCatAdmin", ctypes.c_void_p)]

    class CATALOG_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("wszCatalogFile", wintypes.WCHAR * 260)]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pInfo", ctypes.c_void_p), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    class CRYPT_PROVIDER_CERT_HEAD(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.c_void_p)]

    wintrust = ctypes.WinDLL("wintrust")
    crypt32 = ctypes.WinDLL("crypt32")
    verify = wintrust.WinVerifyTrust
    verify.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
    verify.restype = wintypes.LONG
    from_state = wintrust.WTHelperProvDataFromStateData
    from_state.argtypes = [wintypes.HANDLE]
    from_state.restype = ctypes.c_void_p
    signer_fn = wintrust.WTHelperGetProvSignerFromChain
    signer_fn.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    signer_fn.restype = ctypes.c_void_p
    cert_fn = wintrust.WTHelperGetProvCertFromChain
    cert_fn.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    cert_fn.restype = ctypes.POINTER(CRYPT_PROVIDER_CERT_HEAD)
    name_fn = crypt32.CertGetNameStringW
    name_fn.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                        wintypes.LPWSTR, wintypes.DWORD]
    name_fn.restype = wintypes.DWORD

    # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    admin = ctypes.c_void_p()
    catalog_context = None
    release_context = release_admin = None
    try:
        if catalog:
            import msvcrt

            acquire = wintrust.CryptCATAdminAcquireContext2
            acquire.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(GUID), wintypes.LPCWSTR,
                                ctypes.c_void_p, wintypes.DWORD]
            acquire.restype = wintypes.BOOL
            hash_fn = wintrust.CryptCATAdminCalcHashFromFileHandle2
            hash_fn.argtypes = [ctypes.c_void_p, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                ctypes.c_void_p, wintypes.DWORD]
            hash_fn.restype = wintypes.BOOL
            enum_fn = wintrust.CryptCATAdminEnumCatalogFromHash
            enum_fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
            enum_fn.restype = ctypes.c_void_p
            info_fn = wintrust.CryptCATCatalogInfoFromContext
            info_fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(CATALOG_INFO), wintypes.DWORD]
            info_fn.restype = wintypes.BOOL
            release_context = wintrust.CryptCATAdminReleaseCatalogContext
            release_context.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
            release_context.restype = wintypes.BOOL
            release_admin = wintrust.CryptCATAdminReleaseContext
            release_admin.argtypes = [ctypes.c_void_p, wintypes.DWORD]
            release_admin.restype = wintypes.BOOL

            # DRIVER_ACTION_VERIFY {F750E6C3-38EE-11d1-85E5-00C04FC295EE}: the catalog store of Windows itself.
            # Only an administrator can add a catalog to it, and the catalog's own signature is verified below.
            subsystem = GUID(0xF750E6C3, 0x38EE, 0x11D1,
                             (ctypes.c_ubyte * 8)(0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
            if not acquire(ctypes.byref(admin), ctypes.byref(subsystem), "SHA256", None, 0) or not admin:
                return None
            digest = (ctypes.c_ubyte * 64)()
            size = wintypes.DWORD(ctypes.sizeof(digest))
            with open(path, "rb") as handle:
                if not hash_fn(admin, msvcrt.get_osfhandle(handle.fileno()), ctypes.byref(size), digest, 0):
                    return None
            if size.value != 32:
                return None
            catalog_context = enum_fn(admin, digest, size.value, 0, None)
            if not catalog_context:
                return None
            catalog_file = CATALOG_INFO()
            catalog_file.cbStruct = ctypes.sizeof(CATALOG_INFO)
            if not info_fn(catalog_context, ctypes.byref(catalog_file), 0) or not catalog_file.wszCatalogFile:
                return None
            info: Any = WINTRUST_CATALOG_INFO()
            info.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
            info.pcwszCatalogFilePath = catalog_file.wszCatalogFile
            info.pcwszMemberTag = bytes(digest[:size.value]).hex().upper()
            info.pcwszMemberFilePath = path
            info.pbCalculatedFileHash = ctypes.cast(digest, ctypes.c_void_p)
            info.cbCalculatedFileHash = size.value
            info.hCatAdmin = admin
            union_choice = 2  # WTD_CHOICE_CATALOG
        else:
            info = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), path, None, None)
            union_choice = 1  # WTD_CHOICE_FILE
        data = WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        data.dwUIChoice = 2  # WTD_UI_NONE
        data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
        data.dwUnionChoice = union_choice
        data.pInfo = ctypes.cast(ctypes.pointer(info), ctypes.c_void_p)
        data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
        data.dwProvFlags = 0x00001000 | 0x00000010  # WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
        status = verify(None, ctypes.byref(action), ctypes.byref(data))
        try:
            if status != 0:
                return None
            provider = from_state(data.hWVTStateData)
            signer = signer_fn(provider, 0, False, 0) if provider else None
            cert = cert_fn(signer, 0) if signer else None
            if not cert or not cert.contents.pCert:
                return None
            for oid in (b"2.5.4.10", b"2.5.4.3"):  # organisationName, commonName
                buffer = ctypes.create_unicode_buffer(512)
                oid_buffer = ctypes.create_string_buffer(oid)
                length = name_fn(cert.contents.pCert, 3, 0, ctypes.cast(oid_buffer, ctypes.c_void_p),
                                 buffer, 512)  # CERT_NAME_ATTR_TYPE
                if length > 1 and buffer.value:
                    return buffer.value
            return None
        finally:
            data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
            verify(None, ctypes.byref(action), ctypes.byref(data))
    finally:
        if catalog_context and release_context is not None:
            release_context(admin, catalog_context, 0)
        if admin and release_admin is not None:
            release_admin(admin, 0)


def _authenticode_organisation(path: str) -> str | None:
    """Organisation of the valid Authenticode signer embedded in the file, or None."""
    return _verified_signer(path, catalog=False)


def _catalog_organisation(path: str) -> str | None:
    """Organisation of the valid signer of the Windows catalog that lists the file, or None."""
    return _verified_signer(path, catalog=True)


_SIGNER_CACHE: dict[tuple[str, str, int, int], str | None] = {}
_SIGNER_LOCK = threading.Lock()


def _cached_signer(kind: str, path: str) -> str | None:
    """Cached by (kind, path, size, mtime): the agent checks on every pipe connection."""
    if os.name != "nt":
        return None
    try:
        stat = os.stat(path)
        key = (kind, _norm(path), int(stat.st_size), int(stat.st_mtime_ns))
    except OSError:
        return None
    with _SIGNER_LOCK:
        if key in _SIGNER_CACHE:
            return _SIGNER_CACHE[key]
    try:
        # Looked up by name at call time, so a test can replace either lookup.
        organisation = (_catalog_organisation if kind == "catalog" else _authenticode_organisation)(path)
    except Exception:
        organisation = None
    with _SIGNER_LOCK:
        if len(_SIGNER_CACHE) > 64:
            _SIGNER_CACHE.clear()
        _SIGNER_CACHE[key] = organisation
    return organisation


def authenticode_organisation(path: str) -> str | None:
    """Signer of the signature embedded in the file. The browser check uses this one only."""
    return _cached_signer("embedded", path)


def signer_organisation(path: str) -> str | None:
    """Signer of the file: its embedded signature, else the Windows catalog that lists it.

    For naming a local client (``local_clients``). Windows signs its own programs (``ssh.exe``, ``cmd.exe``,
    PowerShell) through a catalog and not inside the file, so the embedded check alone calls them unsigned.
    """
    return authenticode_organisation(path) or _cached_signer("catalog", path)


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

def verify_browser_ancestry(pid: int, *, self_images: Iterable[str] = (),
                            lookup: ProcessLookup | None = None,
                            signer: SignerLookup | None = None,
                            is_system_cmd: Callable[[str], bool] | None = None) -> AncestryDecision:
    """Decide whether ``pid`` descends from an allow-listed signed browser.

    ``lookup``, ``signer`` and ``is_system_cmd`` default to the real Windows
    implementations; tests inject fakes.  Any error fails closed.
    """
    try:
        if lookup is None:
            if os.name != "nt" or sys.platform != "win32":
                return AncestryDecision(False, "ancestry_unavailable")
            lookup = windows_process_lookup()
        signer = signer or authenticode_organisation
        is_system_cmd = is_system_cmd or _is_system_cmd
        own = {_norm(path) for path in self_images if isinstance(path, str) and path}

        def parent_of(child: ProcessInfo) -> ProcessInfo | None:
            if child.parent_pid <= 0 or child.parent_pid == child.pid:
                return None
            parent = lookup(child.parent_pid)
            # A parent created after the child is a recycled PID, not the launcher.
            if parent is None or parent.created <= 0 or parent.created >= child.created:
                return None
            return parent

        current = lookup(int(pid))
        if current is None:
            return AncestryDecision(False, "ancestry_unavailable")
        parent = parent_of(current)
        hops = 0
        while parent is not None and _norm(parent.image) in own:
            hops += 1
            if hops > MAX_SELF_HOPS:
                return AncestryDecision(False, "browser_parent_unverified")
            current, parent = parent, parent_of(parent)
        if parent is not None and is_system_cmd(parent.image):
            current, parent = parent, parent_of(parent)
        if parent is None:
            return AncestryDecision(False, "browser_parent_unverified")
        name = os.path.basename(parent.image).lower()
        vendors = BROWSER_SIGNERS.get(name)
        if not vendors:
            return AncestryDecision(False, "browser_parent_unverified")
        if signer(parent.image) not in vendors:
            return AncestryDecision(False, "browser_signer_mismatch")
        return AncestryDecision(True, "ok", name)
    except Exception:
        return AncestryDecision(False, "ancestry_unavailable")


__all__ = [
    "AncestryDecision",
    "BROWSER_SIGNERS",
    "BROWSER_UNVERIFIED_CODE",
    "BROWSER_UNVERIFIED_MESSAGE",
    "ProcessInfo",
    "authenticode_organisation",
    "signer_organisation",
    "process_image",
    "verify_browser_ancestry",
    "windows_process_lookup",
]
