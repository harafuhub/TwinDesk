# TwinDesk — GPL-3.0, see LICENSE. Builds relaywg-client.exe (Relay's Windows tunnel client,
# cmd/relaywg-client) for x64 and arm64 into native\relaywg\bin\windows-<arch>\, with WinTun's
# wintun.dll beside it (it is loaded from the executable's folder). shared/phonetun.js runs it;
# windows/installer/build.js packs it.
#
#   powershell -ExecutionPolicy Bypass -File native\relaywg\build-client.ps1
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$goBin = Join-Path $env:LOCALAPPDATA 'Programs\Go\bin'
if (Test-Path $goBin) { $env:PATH = "$goBin;$env:PATH" }
$env:GOTOOLCHAIN = 'auto'
$env:CGO_ENABLED = '0'
$env:GOOS = 'windows'

# WinTun, pinned by hash as Relay's workflows do.
$wintunZip = Join-Path $here 'bin\wintun-0.14.1.zip'
$wintunSha = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
New-Item -ItemType Directory -Force (Join-Path $here 'bin') | Out-Null
if (-not (Test-Path $wintunZip)) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $wintunZip
}
if ((Get-FileHash $wintunZip -Algorithm SHA256).Hash.ToLower() -ne $wintunSha) { Remove-Item $wintunZip; throw 'wintun.zip has the wrong hash' }
$wintunDir = Join-Path $here 'bin\wintun'
if (-not (Test-Path $wintunDir)) { Expand-Archive -Path $wintunZip -DestinationPath (Join-Path $here 'bin') -Force }

Push-Location $here
try {
  foreach ($arch in 'x64', 'arm64') {
    $goarch = @{ x64 = 'amd64'; arm64 = 'arm64' }[$arch]
    $dir = Join-Path $here "bin\windows-$arch"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $env:GOARCH = $goarch
    & go build -trimpath -ldflags='-s -w' -o (Join-Path $dir 'relaywg-client.exe') ./cmd/relaywg-client
    if ($LASTEXITCODE) { throw "go build ($arch) failed" }
    Copy-Item (Join-Path $wintunDir "bin\$goarch\wintun.dll") (Join-Path $dir 'wintun.dll') -Force
    Get-ChildItem $dir | Format-Table Name, Length
  }
} finally { Pop-Location }
& (Join-Path $here 'build-tunhost.ps1')
