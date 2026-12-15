# Dot-sourced by build_msix_package.ps1: a Store package may only be made from a release build of the
# current commit. The release manifest that build_personal_installer.ps1 writes next to its output
# (dist-installer\LocalGateKeys-Setup-Personal.manifest.json) must show hash-pinned dependencies, a
# Python on the release floor and this checkout's HEAD, and must list every packaged file with the
# hash it has now. A dev build, a stale build or files changed after the build are refused.

function Get-ReleasePythonFloor([string]$Root) {
    $installer = Get-Content -LiteralPath (Join-Path $Root "scripts\build_personal_installer.ps1") -Raw -Encoding UTF8
    if ($installer -notmatch '\[string\]\$MinimumPythonVersion\s*=\s*"(\d+\.\d+\.\d+)"') {
        throw "MinimumPythonVersion default not found in build_personal_installer.ps1."
    }
    return $Matches[1]
}

function Assert-StoreReleaseBuild {
    param(
        [Parameter(Mandatory)] [string]$ManifestPath,
        [Parameter(Mandatory)] [string]$DistRoot,
        [Parameter(Mandatory)] [string]$Root,
        # The subfolders of DistRoot that go into the package.
        [string[]]$Packaged = @("LocalGateKeys", "LocalGateKeysNativeHost"),
        [string]$MinimumPythonVersion = ""
    )
    $rebuild = "Rebuild with build_msix_package.ps1 -Channel Store -Build."
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw "Store package refused: release manifest $ManifestPath not found. $rebuild"
    }
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

    if (@("lock", "wheelhouse") -notcontains [string]$manifest.dependency_source) {
        throw "Store package refused: the build's dependencies came from '$($manifest.dependency_source)', not the hash-pinned lock. $rebuild"
    }

    if ([string]::IsNullOrWhiteSpace($MinimumPythonVersion)) { $MinimumPythonVersion = Get-ReleasePythonFloor $Root }
    $python = [string]$manifest.tools.python
    if ($python -notmatch '^(\d+\.\d+\.\d+)' -or [version]$Matches[1] -lt [version]$MinimumPythonVersion) {
        throw "Store package refused: the build used Python '$python', below the release floor $MinimumPythonVersion. $rebuild"
    }

    $head = [string](& git -C $Root rev-parse --verify HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[0-9a-f]{40}$') { throw "Store package refused: cannot read the git HEAD of $Root." }
    $built = [string]$manifest.git_commit
    if ($built.Length -lt 7 -or -not $head.StartsWith($built, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Store package refused: the build is of commit '$built', the checkout is at $($head.Substring(0, 12)). $rebuild"
    }
    # APP_VERSION is read from the working tree for the package version: it must be the committed one.
    & git -C $Root diff --quiet HEAD -- "src/localvault/version.py"
    if ($LASTEXITCODE -ne 0) {
        throw "Store package refused: src\localvault\version.py differs from the built commit. Commit it and rebuild with -Build."
    }

    # Payload rows are relative to the build's output root ("dist-personal/LocalGateKeys/..."):
    # drop the first folder so they compare against DistRoot whatever it is called.
    $expected = @{}
    foreach ($row in @($manifest.payload)) {
        $parts = ([string]$row.path) -split '/', 2
        if ($parts.Count -eq 2) { $expected[$parts[1]] = ([string]$row.sha256).ToUpperInvariant() }
    }
    $distFull = [IO.Path]::GetFullPath($DistRoot).TrimEnd('\', '/')
    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($folder in $Packaged) {
        $base = Join-Path $distFull $folder
        if (-not (Test-Path -LiteralPath $base -PathType Container)) { [void]$problems.Add("missing folder $folder"); continue }
        $prefix = "$folder/"
        $seen = @{}
        foreach ($file in (Get-ChildItem -LiteralPath $base -Recurse -File -Force)) {
            $rel = $file.FullName.Substring($distFull.Length + 1).Replace('\', '/')
            $seen[$rel] = $true
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToUpperInvariant()
            if (-not $expected.ContainsKey($rel)) { [void]$problems.Add("not in the manifest: $rel") }
            elseif ($expected[$rel] -ne $hash) { [void]$problems.Add("changed since the build: $rel") }
        }
        foreach ($rel in $expected.Keys) {
            if ($rel.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and -not $seen.ContainsKey($rel)) {
                [void]$problems.Add("missing since the build: $rel")
            }
        }
    }
    if ($problems.Count -gt 0) {
        $shown = ($problems | Select-Object -First 10) -join "`n  "
        throw "Store package refused: $DistRoot does not match the release manifest ($($problems.Count) problem(s)):`n  $shown`n$rebuild"
    }
    Write-Host "Release manifest checked: commit $built, dependencies from $($manifest.dependency_source), Python $python."
}
