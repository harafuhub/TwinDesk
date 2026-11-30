# TwinDesk — GPL-3.0, see LICENSE. Builds bin\twindesk-tunhost.exe (tunhost\TunHost.cs: starts
# relaywg-client.exe as administrator and carries its pipe for shared/phonetun.js) with the .NET
# Framework C# compiler, and writes bin\windows-<arch>\hashes.json: the SHA-256 of relaywg-client.exe
# and wintun.dll that TwinDesk checks before it asks for administrator (windows/installer/build.js
# checks them again when it packs). build-client.ps1 runs this after building the client.
#
#   powershell -ExecutionPolicy Bypass -File native\relaywg\build-tunhost.ps1
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$bin = Join-Path $here 'bin'
New-Item -ItemType Directory -Force $bin | Out-Null
& $csc /nologo /optimize+ /platform:anycpu /target:exe "/out:$(Join-Path $bin 'twindesk-tunhost.exe')" (Join-Path $here 'tunhost\TunHost.cs')
if ($LASTEXITCODE) { throw 'csc failed' }
foreach ($arch in 'x64', 'arm64') {
  $dir = Join-Path $bin "windows-$arch"
  $exe = Join-Path $dir 'relaywg-client.exe'
  $dll = Join-Path $dir 'wintun.dll'
  if (-not ((Test-Path $exe) -and (Test-Path $dll))) { Write-Host "no client for $arch (build-client.ps1)"; continue }
  $h = [ordered]@{
    'relaywg-client.exe' = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
    'wintun.dll' = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLower()
  }
  [IO.File]::WriteAllText((Join-Path $dir 'hashes.json'), ($h | ConvertTo-Json))
  Write-Host "hashes.json for $arch"
}
