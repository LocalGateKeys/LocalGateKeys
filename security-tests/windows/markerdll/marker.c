/* Harmless planting probe: on load, appends "<dll path> loaded into <exe path>" to the file named by
   LGK_MARKER_FILE (or does nothing). No other behaviour; returns TRUE so the host keeps running. */
typedef unsigned short wchar;
typedef void *HANDLE;
typedef int BOOL;
typedef unsigned long DWORD;
__declspec(dllimport) HANDLE __stdcall CreateFileW(const wchar *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameW(HANDLE, wchar *, DWORD);
__declspec(dllimport) DWORD __stdcall GetEnvironmentVariableW(const wchar *, wchar *, DWORD);
__declspec(dllimport) DWORD __stdcall SetFilePointer(HANDLE, long, long *, DWORD);

static DWORD wlen(const wchar *s) { DWORD n = 0; while (s[n]) n++; return n; }

BOOL __stdcall DllMain(HANDLE module, DWORD reason, void *reserved) {
    static wchar path[1024], self[1024], host[1024];
    static const wchar sep[] = {' ', '<', '-', ' ', 0}, nl[] = {'\r', '\n', 0};
    static const wchar var[] = {'L','G','K','_','M','A','R','K','E','R','_','F','I','L','E',0};
    DWORD written;
    HANDLE file;
    (void)reserved;
    if (reason != 1) return 1;
    if (!GetEnvironmentVariableW(var, path, 1024)) return 1;
    GetModuleFileNameW(module, self, 1024);
    GetModuleFileNameW(0, host, 1024);
    file = CreateFileW(path, 4 /* FILE_APPEND_DATA */, 3, 0, 4 /* OPEN_ALWAYS */, 0x80, 0);
    if (file == (HANDLE)(long long)-1) return 1;
    WriteFile(file, self, wlen(self) * 2, &written, 0);
    WriteFile(file, sep, 8, &written, 0);
    WriteFile(file, host, wlen(host) * 2, &written, 0);
    WriteFile(file, nl, 4, &written, 0);
    CloseHandle(file);
    return 1;
}
