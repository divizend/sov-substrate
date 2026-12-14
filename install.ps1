# sov installer for Windows 10 and 11 (Windows PowerShell 5.1 or PowerShell 7).
# No administrator rights needed: everything goes into %LOCALAPPDATA%\sov. It installs
# Node.js (from nodejs.org, checksum verified) only if you don't have version 22 or newer,
# downloads sov, adds the `sov` command for your user, and starts it.
#
#   irm https://raw.githubusercontent.com/divizend/sov-substrate/main/install.ps1 | iex
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$App = if ($env:SOV_APP) { $env:SOV_APP } else { Join-Path $env:LOCALAPPDATA 'sov' }
$Bin = Join-Path $App 'bin'
$Source = if ($env:SOV_SOURCE) { $env:SOV_SOURCE } else { 'https://codeload.github.com/divizend/sov-substrate/zip/refs/heads/main' }
$NodeVersion = 'v22.24.0'
$NodeSums = @{
  'win-x64'   = '4263b6f719b291ceec663d4416100e745429f3981e76eb97d362409e635e3366'
  'win-arm64' = '05f458a6f16a9f035b1ee8e007416892b081fc3e3ce89f8f60feba99a8efae61'
}
function Say($text) { Write-Host ''; Write-Host $text -ForegroundColor Cyan }
function Fresh($name) { $p = Join-Path ([IO.Path]::GetTempPath()) "$name-$([guid]::NewGuid())"; New-Item -ItemType Directory -Force -Path $p | Out-Null; $p }
New-Item -ItemType Directory -Force -Path $App, $Bin | Out-Null

# Node.js: use an installed one if it is new enough, otherwise a private copy.
$useSystemNode = $false
$sys = Get-Command node -ErrorAction SilentlyContinue
if ($sys) { try { if ([int](& $sys.Source -p "process.versions.node.split('.')[0]") -ge 22) { $useSystemNode = $true } } catch { } }
$privateNode = Join-Path $App 'node\node.exe'
if (-not $useSystemNode -and -not (Test-Path $privateNode)) {
  Say 'Getting Node.js (the engine sov runs on)...'
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'win-arm64' } else { 'win-x64' }
  $name = "node-$NodeVersion-$arch"; $tmp = Fresh 'sov-node'; $zip = Join-Path $tmp "$name.zip"
  Invoke-WebRequest "https://nodejs.org/dist/$NodeVersion/$name.zip" -OutFile $zip -UseBasicParsing
  if ((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -ne $NodeSums[$arch]) { throw 'The Node.js download was damaged or tampered with. Nothing was installed.' }
  Expand-Archive $zip $tmp -Force
  $dest = Join-Path $App 'node'; if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
  Move-Item (Join-Path $tmp $name) $dest
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Say 'Getting sov...'
# A throwaway copy of main runs the verified installer: it checks every file against the commit's
# git tree and installs into %LOCALAPPDATA%\sov\versions\<commit>. From then on sov updates itself daily.
$tmp = Fresh 'sov-src'; $zip = Join-Path $tmp 'sov.zip'
Invoke-WebRequest $Source -OutFile $zip -UseBasicParsing
Expand-Archive $zip (Join-Path $tmp 'x') -Force
$inner = Get-ChildItem (Join-Path $tmp 'x') -Directory | Select-Object -First 1
$nodeExe = if ($useSystemNode) { (Get-Command node).Source } else { $privateNode }
$env:SOV_NO_AUTO_UPDATE = '1'
& $nodeExe (Join-Path $inner.FullName 'bin\sov') update --install $App
if ($LASTEXITCODE -ne 0) { throw 'Installing sov failed; nothing was changed.' }
Remove-Item Env:\SOV_NO_AUTO_UPDATE
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
$old = Join-Path $App 'app'; if (Test-Path $old) { Remove-Item $old -Recurse -Force }

# The `sov` command reads which version is current. Paths are relative to the .cmd file, so user
# names with spaces or accents work.
$nodeCmd = if ($useSystemNode) { 'node' } else { '"%~dp0..\node\node.exe"' }
Set-Content -Path (Join-Path $Bin 'sov.cmd') -Encoding ASCII -Value "@echo off`r`nset /p SOVV=<`"%~dp0..\current`"`r`n$nodeCmd `"%~dp0..\versions\%SOVV%\bin\sov`" %*`r`n"
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User'); if (-not $userPath) { $userPath = '' }
if (-not (($userPath -split ';') -contains $Bin)) { [Environment]::SetEnvironmentVariable('Path', (($userPath.TrimEnd(';') + ';' + $Bin).TrimStart(';')), 'User') }
if (-not (($env:Path -split ';') -contains $Bin)) { $env:Path = "$env:Path;$Bin" }

Say "Getting the Hydra kernel (the language sov's building blocks are written in)..."
& (Join-Path $Bin 'sov.cmd') kernel | Out-Null

Say 'sov is installed. Starting it now...'
if ($env:SOV_NO_START) { Write-Host "Installed into $App"; return }
& (Join-Path $Bin 'sov.cmd') start
