param(
  [string]$SingBoxVersion = "1.14.9",
  [string]$OpenVpnVersion = "2.7.10",
  [string]$Arch = "amd64",
  [switch]$IncludeDriverMsi
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnginesDir = Join-Path $RepoRoot "src-tauri\resources\engines"
$SbDir = Join-Path $EnginesDir "sing-box"
$OvpnDir = Join-Path $EnginesDir "openvpn"
$OvpnModDir = Join-Path $OvpnDir "ssl\modules"

New-Item -ItemType Directory -Path $SbDir, $OvpnDir, $OvpnModDir -Force | Out-Null

# 1. Stage sing-box.exe (prefer local WinGet install if matching, else download official release)
$sbExe = Join-Path $SbDir "sing-box.exe"
$localWingetSb = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\SagerNet.sing-box*" -Recurse -Filter "sing-box.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $env:CI -and $localWingetSb) {
  Copy-Item $localWingetSb.FullName $sbExe -Force
  Write-Host "Staged local sing-box from $($localWingetSb.FullName)"
} else {
  $sbZip = Join-Path $env:TEMP "sing-box-$SingBoxVersion-windows-$Arch.zip"
  $sbUrl = "https://github.com/SagerNet/sing-box/releases/download/v$SingBoxVersion/sing-box-$SingBoxVersion-windows-$Arch.zip"
  Write-Host "Downloading $sbUrl ..."
  Invoke-WebRequest -Uri $sbUrl -OutFile $sbZip -UseBasicParsing
  $extractSb = Join-Path $env:TEMP "kestrel-sb-extract"
  Remove-Item $extractSb -Recurse -Force -ErrorAction SilentlyContinue
  Expand-Archive -Path $sbZip -DestinationPath $extractSb -Force
  $foundSb = Get-ChildItem $extractSb -Recurse -Filter "sing-box.exe" | Select-Object -First 1
  if (-not $foundSb) { throw "sing-box.exe not found in archive" }
  Copy-Item $foundSb.FullName $sbExe -Force
  Remove-Item $sbZip, $extractSb -Recurse -Force -ErrorAction SilentlyContinue
}

# 2. Stage portable OpenVPN CLI + DLLs (prefer local OpenVPN install if not CI, else extract official MSI)
$localOvpnBin = "C:\Program Files\OpenVPN\bin"
$ovpnFiles = @("openvpn.exe", "tapctl.exe", "libcrypto-3-x64.dll", "libssl-3-x64.dll", "libpkcs11-helper-1.dll", "vcruntime140.dll")
$msiFile = Join-Path $EnginesDir "openvpn-driver.msi"

if (-not $env:CI -and (Test-Path (Join-Path $localOvpnBin "openvpn.exe"))) {
  foreach ($f in $ovpnFiles) {
    $src = Join-Path $localOvpnBin $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $OvpnDir $f) -Force }
  }
  $legacyLocal = "C:\Program Files\OpenVPN\ssl\modules\legacy.dll"
  if (Test-Path $legacyLocal) { Copy-Item $legacyLocal (Join-Path $OvpnModDir "legacy.dll") -Force }
  Write-Host "Staged portable OpenVPN binaries from $localOvpnBin"
  if ($IncludeDriverMsi) {
    $msiUrl = "https://swupdate.openvpn.org/community/releases/OpenVPN-$OpenVpnVersion-I001-$Arch.msi"
    Invoke-WebRequest -Uri $msiUrl -OutFile $msiFile -UseBasicParsing
  }
} else {
  $msiTmp = Join-Path $env:TEMP "OpenVPN-$OpenVpnVersion-I001-$Arch.msi"
  $msiUrl = "https://swupdate.openvpn.org/community/releases/OpenVPN-$OpenVpnVersion-I001-$Arch.msi"
  Write-Host "Downloading $msiUrl ..."
  Invoke-WebRequest -Uri $msiUrl -OutFile $msiTmp -UseBasicParsing
  if ($IncludeDriverMsi) {
    Copy-Item $msiTmp $msiFile -Force
  }
  $extractOv = Join-Path $env:TEMP "kestrel-ovpn-extract"
  Remove-Item $extractOv -Recurse -Force -ErrorAction SilentlyContinue
  $proc = Start-Process msiexec.exe -ArgumentList "/a `"$msiTmp`" /qn TARGETDIR=`"$extractOv`"" -Wait -PassThru
  if ($proc.ExitCode -ne 0) { throw "msiexec extract failed with $($proc.ExitCode)" }
  $foundOv = Get-ChildItem $extractOv -Recurse -Filter "openvpn.exe" | Select-Object -First 1
  if (-not $foundOv) { throw "openvpn.exe not found in extracted MSI" }
  $binDir = $foundOv.Directory.FullName
  foreach ($f in $ovpnFiles) {
    $src = Join-Path $binDir $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $OvpnDir $f) -Force }
  }
  $legacyMsi = Get-ChildItem $extractOv -Recurse -Filter "legacy.dll" | Select-Object -First 1
  if ($legacyMsi) { Copy-Item $legacyMsi.FullName (Join-Path $OvpnModDir "legacy.dll") -Force }
  Remove-Item $msiTmp, $extractOv -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "Windows bundled engines staged cleanly under $EnginesDir"
