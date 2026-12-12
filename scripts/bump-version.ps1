param(
  [string]$Version,
  [switch]$Check
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

$cargoPath = Join-Path $RepoRoot "Cargo.toml"
$tauriPath = Join-Path $RepoRoot "src-tauri\tauri.conf.json"
$uiPkgPath = Join-Path $RepoRoot "ui\package.json"
$rootPkgPath = Join-Path $RepoRoot "package.json"

function Get-CargoVersion {
  $raw = Get-Content $cargoPath -Raw
  if ($raw -match '(?ms)^\[workspace\.package\]\s*.*?^version\s*=\s*"([^"]+)"') {
    return $Matches[1]
  }
  throw "Could not parse workspace version in Cargo.toml"
}

$cargoVer = Get-CargoVersion
$tauriVer = (Get-Content $tauriPath -Raw | ConvertFrom-Json).version
$uiVer = (Get-Content $uiPkgPath -Raw | ConvertFrom-Json).version
$rootVer = (Get-Content $rootPkgPath -Raw | ConvertFrom-Json).version

if ($Check) {
  Write-Host "Cargo=$cargoVer Tauri=$tauriVer UI=$uiVer Root=$rootVer"
  if ($cargoVer -ne $tauriVer -or $cargoVer -ne $uiVer -or $cargoVer -ne $rootVer) {
    throw "Version mismatch across manifests!"
  }
  exit 0
}

if (-not $Version -or $Version -notmatch '^\d+\.\d+\.\d+([-.][0-9A-Za-z.]+)?$') {
  throw "Pass a valid semver version, e.g. -Version 0.2.0"
}

# Update Cargo.toml [workspace.package] version
$cargoRaw = Get-Content $cargoPath -Raw
$cargoUpdated = [regex]::Replace(
  $cargoRaw,
  '(?ms)(^\[workspace\.package\]\s*.*?^version\s*=\s*")([^"]+)(")',
  "`${1}$Version`${3}"
)
Set-Content -Path $cargoPath -Value $cargoUpdated -NoNewline

# Update JSON manifests
foreach ($p in @($tauriPath, $uiPkgPath, $rootPkgPath)) {
  $raw = Get-Content $p -Raw
  $updated = [regex]::Replace($raw, '("version"\s*:\s*")([^"]+)(")', "`${1}$Version`${3}", 1)
  Set-Content -Path $p -Value $updated -NoNewline
}

Write-Host "Updated all Kestrel manifests to version $Version"
