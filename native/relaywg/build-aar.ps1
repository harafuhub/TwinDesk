# TwinDesk — GPL-3.0, see LICENSE. Builds the phone's WireGuard endpoint (this directory, from Relay)
# into android/app/libs/relaywg.aar, which the Android build picks up (PhoneTun.kt). Relay's
# scripts/build-wg-aar.sh, for Windows: the same pinned gomobile and the same bind flags.
#
#   powershell -ExecutionPolicy Bypass -File native\relaywg\build-aar.ps1
#
# Needs Go (1.25+), an Android SDK (ANDROID_HOME) and NDK (ANDROID_NDK_HOME, e.g. ndk\27.0.12077973).
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$out = Join-Path $here '..\..\android\app\libs'

if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
if (-not $env:ANDROID_NDK_HOME) {
  $ndk = Get-ChildItem (Join-Path $env:ANDROID_HOME 'ndk') -Directory -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
  if (-not $ndk) { throw 'No NDK found. Set ANDROID_NDK_HOME (sdkmanager "ndk;27.0.12077973").' }
  $env:ANDROID_NDK_HOME = $ndk.FullName
}
$goBin = Join-Path $env:LOCALAPPDATA 'Programs\Go\bin'
if (Test-Path $goBin) { $env:PATH = "$goBin;$env:PATH" }
# gomobile installs its own gobind; auto lets Go fetch the toolchain x/mobile asks for (see Relay's script).
$env:GOTOOLCHAIN = 'auto'

Push-Location $here
try {
  $mobile = (& go list -m -f '{{.Version}}' golang.org/x/mobile).Trim()
  Write-Host "gomobile $mobile"
  & go install "golang.org/x/mobile/cmd/gomobile@$mobile"; if ($LASTEXITCODE) { throw 'go install gomobile failed' }
  & go install "golang.org/x/mobile/cmd/gobind@$mobile"; if ($LASTEXITCODE) { throw 'go install gobind failed' }
  $env:PATH = "$(& go env GOPATH)\bin;$env:PATH"
  & gomobile init; if ($LASTEXITCODE) { throw 'gomobile init failed' }

  New-Item -ItemType Directory -Force $out | Out-Null
  # 16 KB pages (Android 15+): max-page-size, as Relay does.
  & gomobile bind "-target=android/arm64,android/arm,android/amd64,android/386" -androidapi 26 `
    "-ldflags=-s -w -extldflags=-Wl,-z,max-page-size=16384" -o (Join-Path $out 'relaywg.aar') .
  if ($LASTEXITCODE) { throw 'gomobile bind failed' }
} finally { Pop-Location }

Get-Item (Join-Path $out 'relaywg.aar') | Format-List Name, Length
