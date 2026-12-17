# Release checklist

Work through every section in order. Each produces an artifact that the next
one consumes, and the manifest written at the end records all of them.
Record the evidence for each gate with the release.

**Windows ships only through the Microsoft Store (since 2026-11-09).** A
release is the MSIX package uploaded to Partner Center
(store/MICROSOFT_STORE_CHECKLIST.md);
the Store signs and delivers it. The Inno Setup installer was removed on
2026-11-18, with its manifest, checksum and update-feed steps.

## 1. Freeze the source

- [ ] `CHANGELOG.md`: move *Unreleased* under a dated version heading.
- [ ] Bump `version` in `pyproject.toml`, `src/localvault/version.py`,
      `browser-extension/manifest.json`; keep them identical.
- [ ] CI green on `main` (ruff, pytest 3.12/3.13, Node tests, build smoke).
- [ ] Tag the commit. Everything below is built from that tag.

## 2. Update and verify the dependency locks

- [ ] `.\scripts\update_locks.ps1` on the oldest supported interpreter (3.12 or
      3.13); review the diff for unexpected new packages.
- [ ] `.\scripts\run_tests.ps1` (installs from `requirements-dev.lock.txt` with
      `--require-hashes`, then runs the suite). Any hash mismatch is a stop.
- [ ] `.\scripts\ci_local.ps1 -Only security` is clean (pip-audit, npm audit,
      bandit; accepted findings only in `scripts\security_ignore.txt`).
- [ ] For an offline build: `.\scripts\update_locks.ps1 -Wheelhouse` populates
      `release-inputs\wheelhouse`; copy it to the build machine with the locks.

## 3. Build (reproducibly)

```powershell
.\scripts\build_personal_installer.ps1 -SkipInstaller -Release -OutputRoot build-A -Offline `
    -ModelRoot src\localvault\models
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_msix_package.ps1 `
    -Channel Store -IdentityFile build-msix\store-identity.json
```

The first command builds the frozen executables (the MSIX input); the second
packs the Store MSIX (details and the upload: `store/MICROSOFT_STORE_CHECKLIST.md`).

- [ ] A release build (`-Release`, or signing): dependencies are
      reinstalled from the hash-pinned lock (or the `-Offline` wheelhouse), the
      venv's Python must be at least `-MinimumPythonVersion` (default 3.14.9),
      and `THIRD-PARTY-NOTICES.txt` must match the installed packages
      (`python scripts\generate_third_party_notices.py` regenerates it). A PFX is
      imported into the user's certificate store for the build and removed
      afterwards; the script prompts for its password.
- [ ] Models verified against `release-inputs\face-models.manifest.json`
      (never downloaded during an `-Offline` build).
- [ ] Both executables pass `--check-build`; no forbidden demo/test/user-data
      files in the payload (the script fails otherwise).
- [ ] `SOURCE_DATE_EPOCH` printed by the script equals the tag's commit time.
- [ ] UPX is off (`upx: false` in the manifest; both `.spec` files say
      `upx=False`).

## 4. Reproducible-build comparison

- [ ] Run the identical command a second time into `build-B` (ideally on a
      second clean machine with the same wheelhouse).
- [ ] Compare the two manifests' `payload` arrays and `tools` objects:

```powershell
$a = Get-Content build-A\dist-installer\*.manifest.json | ConvertFrom-Json
$b = Get-Content build-B\dist-installer\*.manifest.json | ConvertFrom-Json
Compare-Object ($a.payload | % { "$($_.path) $($_.sha256)" }) ($b.payload | % { "$($_.path) $($_.sha256)" })
```

- [ ] Any difference must be explained (signature timestamps differ by design;
      anything else is a reproducibility bug to record in the release notes).

## 5. SBOM

- [ ] `dist-installer\LocalGateKeys-Setup-Personal.sbom.cdx.json` exists and
      its SHA-256 matches `manifest.sbom.sha256`.
- [ ] It lists both ONNX models with the manifest hashes and the browser
      extension with the expected version.
- [ ] Review for packages that should not be in a release payload
      (test/dev tools are expected in the *environment* SBOM; the frozen
      payload only contains what PyInstaller collected).

## 6. Code signing

The Store signs the MSIX package; nothing to do for a Store release. The rest
of this section is kept for reference: no Authenticode certificate was bought,
and the installer is retired (2026-11-09).

> **Owner action (audit item W-2, no longer needed):** the direct-download `.exe` files and the
> installer can only be Authenticode-signed with a code-signing certificate, which
> the owner has to buy (an OV or EV certificate from a public CA; an EV certificate
> or a cloud signing service builds SmartScreen reputation fastest). Until one
> exists every build has `signed: false`, and the checklist below cannot be passed
> for a direct-download release. Once bought, pass its thumbprint or PFX to
> `scripts\build_personal_installer.ps1` (`-CertificateThumbprint` or `-PfxPath`).
> The Microsoft Store package does not need it (the Store signs it).

- [ ] `manifest.signed` is `true`; `manifest.signing.certificate_thumbprint_sha1`
      is the release certificate.
- [ ] `signtool verify /pa /v` succeeds for `LocalGateKeys.exe`,
      `LocalGateKeysNativeHost.exe`, `LocalGateKeys-Setup-Personal.exe` and the
      uninstaller inside an installed copy (`unins000.exe`).
- [ ] Signatures carry an RFC 3161 timestamp (the default TSA is
      `http://timestamp.digicert.com`).
- [ ] A build with `signed: false` is never published. Once the code-signing certificate exists this is absolute:
      no unsigned `.exe` or installer ships, and a build that prints "UNSIGNED build" is for local testing only.
      (Owner steps to get the certificate: `docs/store/SUBMISSION_CHECKLIST.md` section 6.)

## 7. Install validation

- [ ] Clean Windows VM, network disabled: install the MSIX (sideload test build
      or the Store flight), first run, bridge repair, extension load, save/fill
      on the demo page, lock/unlock, uninstall keeps profile data. Record
      results in the release's validation document.

## 8. Licence checks (every release)

Store builds are updated by the Store and never read the update feed, which
stays frozen at 0.4.11 (see [UPDATES.md](UPDATES.md)).

- [ ] `LICENSE_KEYS` in `src/localvault/licensing.py` holds the licence public
      key. See [LICENSING.md](LICENSING.md).
- [ ] Run the frozen `LocalGateKeys.exe --check-build --release`; it must exit 0
      (it fails when `LICENSE_KEYS` is empty). No build script runs this yet.
- [ ] `PURCHASE_URL` is set in `src/localvault/app/licence_view.py` (empty hides the
      Buy buttons).
- [ ] `revocations.json` is present in the R2 bucket
      (`scripts\publish_revocations.ps1 -IdsFile <ids> -Key <release key>` signs
      and uploads the list; for a first, empty list pass `-Empty` instead of
      `-IdsFile`, so `/revocations.json` does not 404), and refunds the
      licence Worker recorded since the last list are in it
      (cloudflare/license-issuer/README.md, "Refunds and revocation").

## 8b. Accessibility (Windows)

- [ ] Narrator: the sidebar, sync pill, palette, item list, detail pane and setup guide read every button
      by name; Tab reaches every control with a visible focus ring.
- [ ] Windows text size at 200% (Settings > Accessibility > Text size): no clipped text on the vault,
      Settings, Sync status and setup pages, in the dark and the light theme.
- [ ] `npm test` in webui/ passes `a11y.test.js` (axe audit and 4.5:1 token contrast, both themes).

## 8c. Release evidence (every channel, every release)

Record these in the row for this channel in [RELEASES.md](RELEASES.md) before the upload.
Write only values you have checked; leave a cell "not recorded" rather than guess.

- [ ] Private source commit: `git rev-parse HEAD` of the clean tree the package was built from.
- [ ] Public snapshot commit: the commit of github.com/LocalGateKeys/LocalGateKeys made from that
      private commit with `scripts/public_snapshot/make_snapshot.sh`.
- [ ] Package version as the store will show it (MSIX `Identity Version`, extension
      `manifest.json` version, Android `versionName` and `versionCode`, Apple marketing version
      and build).
- [ ] SHA-256 of the exact file uploaded (`Get-FileHash -Algorithm SHA256 <file>` or
      `shasum -a 256 <file>`): the `.msix`, the extension `.zip`, the `.aab`, the Apple archive's
      exported package.
- [ ] SBOM: Windows has one (CycloneDX, `cyclonedx-bom` from the dev lock, written by
      `scripts/build_personal_installer.ps1`, also `scripts/generate_sbom.ps1`). Record its SHA-256.
      The extension, Android and Apple builds have no SBOM tool in this repository yet; write "none".
- [ ] Reproducible build: whether section 4 was run for this release, and the result.
- [ ] After the store publishes it, install from the store and check identity, publisher and
      version as described in RELEASES.md "How to check what you installed".
- [ ] GitHub build attestation: none. CI builds the Windows executables only as a smoke test,
      not the uploaded package. If a workflow ever builds a package that is uploaded, add
      `actions/attest-build-provenance` (pinned by SHA, with `id-token: write` and
      `attestations: write`) to that job.

## 9. Announce

- [ ] Release notes = the CHANGELOG section plus the manifest/SBOM hashes.
