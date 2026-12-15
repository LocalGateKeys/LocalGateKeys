from __future__ import annotations

import ctypes
import hashlib
import json
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO

from .winpaths import system32, windows_powershell


def file_sha256(path: str) -> str:
    """Return an uppercase SHA-256 fingerprint for an executable file."""

    with Path(path).open("rb") as handle:
        return sha256_of_file(handle)


def sha256_of_file(handle: BinaryIO) -> str:
    """Uppercase SHA-256 of an open file, read from its start."""

    digest = hashlib.sha256()
    handle.seek(0)
    while chunk := handle.read(1024 * 1024):
        digest.update(chunk)
    return digest.hexdigest().upper()


_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE = ctypes.c_void_p(-1).value


@contextmanager
def held_executable(path: str) -> Iterator[tuple[BinaryIO, str]]:
    """Open *path* so that the file cannot change while it is checked; yields (file, final path).

    On Windows the file is opened with only read sharing: while it is held, nobody can write to,
    replace, rename or delete it, so a hash of the yielded file and a signer check of the final
    path (the file's real path, without links or junctions) see the same bytes.  Elsewhere the
    file is opened normally (there is no Authenticode check there).
    """

    if os.name != "nt":
        with Path(path).open("rb") as handle:
            yield handle, os.path.realpath(path)
        return
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    final_name = kernel32.GetFinalPathNameByHandleW
    final_name.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    final_name.restype = wintypes.DWORD
    raw = create(str(path), _GENERIC_READ, _FILE_SHARE_READ, None, _OPEN_EXISTING, _FILE_ATTRIBUTE_NORMAL, None)
    if raw in (None, _INVALID_HANDLE):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        length = final_name(raw, buffer, len(buffer), 0)
        if length == 0 or length >= len(buffer):
            raise ctypes.WinError(ctypes.get_last_error())
        fd = msvcrt.open_osfhandle(raw, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except BaseException:
        kernel32.CloseHandle(wintypes.HANDLE(raw))
        raise
    final = buffer.value
    if final.startswith("\\\\?\\UNC\\"):
        final = "\\\\" + final[8:]
    elif final.startswith("\\\\?\\"):
        final = final[4:]
    with os.fdopen(fd, "rb") as handle:  # closes the handle
        yield handle, final


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_IMAGE_INFORMATION = 37  # PROCESSINFOCLASS ProcessImageInformation


class _SectionImageInformation(ctypes.Structure):
    _fields_ = [
        ("transfer_address", ctypes.c_void_p),
        ("zero_bits", ctypes.c_ulong),
        ("maximum_stack_size", ctypes.c_size_t),
        ("committed_stack_size", ctypes.c_size_t),
        ("subsystem_type", ctypes.c_ulong),
        ("subsystem_version", ctypes.c_ulong),
        ("operating_system_version", ctypes.c_ulong),
        ("image_characteristics", ctypes.c_ushort),
        ("dll_characteristics", ctypes.c_ushort),
        ("machine", ctypes.c_ushort),
        ("image_contains_code", ctypes.c_ubyte),
        ("image_flags", ctypes.c_ubyte),
        ("loader_flags", ctypes.c_ulong),
        ("image_file_size", ctypes.c_ulong),
        ("checksum", ctypes.c_ulong),
    ]


def running_image_device_path(pid: int) -> str | None:
    """The NT device path of the file process *pid* is running from now, or None when it cannot be told.

    Both facts come from the kernel: the entry point of the process's own image section
    (ProcessImageInformation) and the name of the file mapped at that address.  Unlike the
    image path recorded when the process started, that name follows the file when it is
    renamed, so a different file put in its old place is not mistaken for it.
    """

    if os.name != "nt":
        return None
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    open_process = kernel32.OpenProcess
    open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    open_process.restype = wintypes.HANDLE
    query = ntdll.NtQueryInformationProcess
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                      ctypes.POINTER(wintypes.ULONG)]
    query.restype = ctypes.c_long
    mapped_name = kernel32.K32GetMappedFileNameW
    mapped_name.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    mapped_name.restype = wintypes.DWORD
    process = open_process(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not process:
        return None
    try:
        info = _SectionImageInformation()
        if query(process, _PROCESS_IMAGE_INFORMATION, ctypes.byref(info), ctypes.sizeof(info), None) != 0:
            return None
        if not info.transfer_address:
            return None
        buffer = ctypes.create_unicode_buffer(32768)
        length = mapped_name(process, info.transfer_address, buffer, len(buffer))
        if length == 0 or length >= len(buffer):
            return None
        return buffer.value
    finally:
        kernel32.CloseHandle(wintypes.HANDLE(process))


def is_running_image(handle: BinaryIO, pid: int) -> bool:
    """True only when the open file *handle* is the very file process *pid* is running from.

    The two are compared by file identity (volume and file id), not by path.  Anything that
    cannot be read answers False.
    """

    device_path = running_image_device_path(pid)
    if not device_path or not device_path.startswith("\\"):
        return False
    try:
        mapped = os.stat("\\\\?\\GLOBALROOT" + device_path)
        held = os.fstat(handle.fileno())
    except (OSError, ValueError):
        return False
    if not mapped.st_ino or not held.st_ino:
        return False
    return (mapped.st_dev, mapped.st_ino) == (held.st_dev, held.st_ino)


def authenticode_info(exe_path: str) -> dict[str, Any] | None:
    """Return best-effort Authenticode metadata without trusting it as policy.

    The prototype stores the signer thumbprint to detect obvious executable
    substitution. A production build should call WinVerifyTrust directly and
    define a publisher/update policy.

    PowerShell is launched by its absolute System32 path (never by bare name,
    which Windows resolves through the app and current directories first) with
    a module path limited to the in-box modules, so a planted ``powershell.exe``
    or a shadowing ``Microsoft.PowerShell.Security`` module cannot forge the
    signer that native-host and desktop-fill pins rely on.
    """

    if os.name != "nt":
        return None
    path = str(Path(exe_path).resolve())
    script = (
        "$s=Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $env:LOCALVAULT_SIGNATURE_TARGET;"
        "[pscustomobject]@{"
        "Status=[string]$s.Status;"
        "StatusMessage=[string]$s.StatusMessage;"
        "Subject=if($s.SignerCertificate){[string]$s.SignerCertificate.Subject}else{''};"
        "Thumbprint=if($s.SignerCertificate){[string]$s.SignerCertificate.Thumbprint}else{''}"
        "}|ConvertTo-Json -Compress"
    )
    try:
        child_environment = os.environ.copy()
        child_environment["LOCALVAULT_SIGNATURE_TARGET"] = path
        child_environment["PSModulePath"] = system32(os.path.join("WindowsPowerShell", "v1.0", "Modules"))
        result = subprocess.run(
            [
                windows_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
            env=child_environment,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0 or not result.stdout.strip():
            return None
        value = json.loads(result.stdout)
        if not isinstance(value, dict):
            return None
        return {
            "status": str(value.get("Status", "")),
            "status_message": str(value.get("StatusMessage", "")),
            "subject": str(value.get("Subject", "")),
            "thumbprint": str(value.get("Thumbprint", "")).upper(),
        }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
