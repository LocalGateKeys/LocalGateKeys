"""Pentest harness: runs the real native host (localvault.native_host.main) for
Playwright's unsigned Chromium.

The only change: the "launched by a signed Chrome/Edge" ancestry check is
answered True, because Playwright's Chromium is not Authenticode-signed by
Google. The caller-origin check (extension id), framing, size limits and
forwarding are the product's own. Registered only under
HKCU\\Software\\Chromium\\NativeMessagingHosts by setup.ps1.
"""
from localvault import native_host

native_host._verify_browser_parent = lambda: True

if __name__ == "__main__":
    native_host.main()
