[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # Licence ids to revoke, one per line (every currently revoked id: the list
    # replaces the previous one). Required unless -Empty is given.
    [string]$IdsFile,
    # Release signing key PEM (the key in updates.PUBLISHER_KEYS, never the licence key).
    [string]$Key,
    # Or: environment variable holding the encrypted key PEM text.
    [string]$KeyEnv,
    # Environment variable holding the key password (default: prompt).
    [string]$PasswordEnv,
    [string]$Out = "revocations.json",
    [string]$Bucket = "localgatekeys-releases",
    # Sign and verify only; do not upload.
    [switch]$NoUpload,
    # Sign an EMPTY list (lifts every revocation). Only for the very first publish.
    [switch]$Empty
)

# Signs the licence revocation list and uploads it as the R2 object
# revocations.json, served by cloudflare/update-feed at /revocations.json.
#
# Usage: publish_revocations.ps1 -IdsFile <ids> -Key <release key PEM>
# Build the ids file from the licence Worker's refund records; see
# cloudflare/license-issuer/README.md, "Refunds and revocation". An empty list
# lifts every revocation, so it needs -Empty (no -IdsFile, or an ids file with
# no ids, is refused otherwise).
#
# Requires `wrangler login` (once) for the upload and the venv. Use -WhatIf for a dry run.

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Key) -eq [string]::IsNullOrWhiteSpace($KeyEnv)) {
    throw "Pass exactly one of -Key (PEM file) or -KeyEnv (environment variable)."
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
# The pinned wrangler (devDependency of the licence Worker; `npm ci` there installs it).
$Wrangler = Join-Path $Root "cloudflare\license-issuer\node_modules\.bin\wrangler.cmd"
function Assert-Wrangler {
    if (-not (Test-Path -LiteralPath $Wrangler -PathType Leaf)) {
        throw "The pinned wrangler is not installed. Run: cd cloudflare\license-issuer; npm ci"
    }
}
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$Python = if (Test-Path -LiteralPath $VenvPython -PathType Leaf) {
    $VenvPython
} else {
    (Get-Command python -ErrorAction Stop).Source
}

$TempIds = $null
if ([string]::IsNullOrWhiteSpace($IdsFile)) {
    if (-not $Empty) {
        throw "Pass -IdsFile <ids> (every revoked id). An empty list lifts every revocation; pass -Empty only if that is what you want."
    }
    $TempIds = [System.IO.Path]::GetTempFileName()
    $IdsPath = $TempIds
    Write-Host "-Empty: signing an empty revocation list."
} else {
    $IdsPath = (Resolve-Path -LiteralPath $IdsFile).Path
    # The same lines sign_release_manifest.py reads as ids (blank and # lines are skipped).
    $IdCount = @(Get-Content -LiteralPath $IdsPath -Encoding UTF8 | Where-Object {
        $t = $_.Trim(); $t -and -not $t.StartsWith("#")
    }).Count
    if ($IdCount -eq 0 -and -not $Empty) {
        throw "$IdsPath holds no licence ids. An empty list lifts every revocation; pass -Empty only if that is what you want."
    }
}

try {
    $SignArgs = @("$Root\scripts\sign_release_manifest.py", "revocations", "--ids-file", $IdsPath, "--out", $Out)
    if ($Key) { $SignArgs += @("--key", $Key) } else { $SignArgs += @("--key-env", $KeyEnv) }
    if ($PasswordEnv) { $SignArgs += @("--password-env", $PasswordEnv) }
    & $Python @SignArgs
    if ($LASTEXITCODE -ne 0) { throw "Signing the revocation list failed." }
} finally {
    if ($TempIds) { Remove-Item -LiteralPath $TempIds -Force -ErrorAction SilentlyContinue }
}

# --- The client must accept it ------------------------------------------------
$OutPath = (Resolve-Path -LiteralPath $Out).Path
# Fed on stdin: Windows PowerShell mangles double quotes in native arguments. The paths go in
# through the environment, not the Python source (a quote in a path would break the code).
$env:LGK_REVOCATIONS_ROOT = $Root
$env:LGK_REVOCATIONS_OUT = $OutPath
try {
    @"
import json, os, sys
root = os.environ['LGK_REVOCATIONS_ROOT']
sys.path.insert(0, os.path.join(root, 'src'))
sys.path.insert(0, os.path.join(root, 'scripts'))
from localvault import updates
# Exactly what the app runs on a downloaded list (updates.fetch_revocations).
keys = updates.revocation_keys()
if not keys:
    sys.exit("updates.PUBLISHER_KEYS is empty")
manifest = updates._verified_revocations(open(os.environ['LGK_REVOCATIONS_OUT'], 'rb').read(), keys)
print(f"OK: verifies against PUBLISHER_KEYS ({len(manifest['revoked'])} revoked, published {manifest['published']})")
"@ | & $Python -
} finally {
    Remove-Item Env:\LGK_REVOCATIONS_ROOT, Env:\LGK_REVOCATIONS_OUT -ErrorAction SilentlyContinue
}
if ($LASTEXITCODE -ne 0) { throw "The signed list does not verify against updates.PUBLISHER_KEYS (wrong key?)." }

if ($NoUpload) {
    Write-Host "Signed $OutPath (not uploaded)."
    return
}
if ($PSCmdlet.ShouldProcess("$Bucket/revocations.json", "wrangler r2 object put")) {
    Assert-Wrangler
    & $Wrangler r2 object put "$Bucket/revocations.json" --file $OutPath --content-type application/json --remote
    if ($LASTEXITCODE -ne 0) { throw "Upload failed: revocations.json" }
    Write-Host "Uploaded revocations.json to $Bucket." -ForegroundColor Green
}
