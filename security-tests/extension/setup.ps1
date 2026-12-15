# Pentest harness: register (or remove) the LocalGateKeys native host for
# Playwright's Chromium ONLY (HKCU\Software\Chromium\NativeMessagingHosts).
# Never touches the Chrome, Edge or Firefox keys.
#   setup.ps1 -Scratch <dir> -Register
#   setup.ps1 -Remove
param(
  [string]$Scratch = "",
  [switch]$Register,
  [switch]$Remove
)
$ErrorActionPreference = "Stop"
$key = "HKCU:\Software\Chromium\NativeMessagingHosts\com.localgatekeys.app"
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
if ($Remove) {
  if (Test-Path $key) { Remove-Item $key -Recurse -Force -Confirm:$false; "removed $key" } else { "nothing to remove" }
  exit 0
}
if (-not $Register -or -not $Scratch) { throw "use -Register -Scratch <dir> or -Remove" }
New-Item -ItemType Directory -Force $Scratch | Out-Null
$data = Join-Path $Scratch "data"
$python = Join-Path $repo ".venv\Scripts\python.exe"
$wrapper = Join-Path $repo "security-tests\extension\host_wrapper.py"
$bat = Join-Path $Scratch "lgk-host.bat"
$lines = @(
  "@echo off",
  "set PYTHONPATH=$repo\src",
  "set LOCALGATEKEYS_DATA_DIR=$data",
  "`"$python`" `"$wrapper`" %*"
)
[System.IO.File]::WriteAllText($bat, ($lines -join "`r`n") + "`r`n")
$manifest = Join-Path $Scratch "com.localgatekeys.app.json"
$json = @{ name = "com.localgatekeys.app"; description = "LocalGateKeys pentest harness host"; path = $bat; type = "stdio";
  allowed_origins = @("chrome-extension://hojebpmbiibhbhhkohgongojilojijmb/") } | ConvertTo-Json
[System.IO.File]::WriteAllText($manifest, $json)
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name "(default)" -Value $manifest
"registered $key -> $manifest"
