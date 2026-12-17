# Releases and what can be checked

Each store package is built on the owner's machine and uploaded by hand. The stores sign
the packages; this repository does not. The table says what can honestly be stated for
each shipped version today. A cell marked "to record at next release" has no verified
value yet; nothing here is filled in from memory.

| Channel | Version live | Source commit (private / public snapshot) | Package SHA-256 before upload | SBOM | Reproducible build compared |
| --- | --- | --- | --- | --- | --- |
| Windows, Microsoft Store (MSIX) | 1.6.0.0 (2026-12-08) | not recorded / not recorded | not recorded | built by `scripts/build_personal_installer.ps1` (CycloneDX); not archived for this version | no |
| Browser extension (Chrome, Edge, Firefox) | 0.4.14; 1.6.0 submitted | not recorded / not recorded | not recorded | none | no |
| Android, Google Play | 1.6 (versionCode 3, 2026-12-04) | not recorded / not recorded | not recorded | none | no |
| iPhone, iPad, Mac, App Store | 1.6 (2026-12-07) | not recorded / not recorded | not recorded | none | no |

From the next release on, every row gets the values from section 8c of
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md). Until then, treat the store listing as the
only source of truth for what is installed.

## How to check what you installed

- **Windows:** in PowerShell run
  `Get-AppxPackage *LocalGateKeys* | Select-Object Name, Publisher, Version, PackageFamilyName`.
  The version must match the table and the Publisher must be the one shown on the
  Microsoft Store listing. A package from anywhere else is not ours.
- **Browser extension:** open the browser's extensions page and check the version and
  that it was installed from the browser's own store. The Chromium extension id is fixed
  by the public key in `browser-extension/manifest.json`; the Firefox id is
  `localgatekeys@localgatekeys.app`.
- **Android:** Settings > Apps > LocalGateKeys shows the version; the package name is
  `app.localgatekeys.android` and it must come from Google Play.
- **iPhone, iPad, Mac:** the App Store page shows the version; the bundle id starts with
  `app.localgatekeys`.

The GitHub CI builds the Windows executables only as a smoke test. Those artifacts are not
the packages sent to the stores, so they carry no build attestation.
