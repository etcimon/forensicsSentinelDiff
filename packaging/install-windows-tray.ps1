param(
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [switch]$Start,
  [switch]$Remove
)
$ErrorActionPreference = 'Stop'

$trayScript = Join-Path $Root 'packaging\sentineldiff-tray.ps1'
$startupDir = [Environment]::GetFolderPath('Startup')
$shortcutPath = Join-Path $startupDir 'SentinelDiff Tray.lnk'

if ($Remove) {
  if (Test-Path $shortcutPath) { Remove-Item -Force $shortcutPath }
  [pscustomobject]@{ installed=$false; shortcut=$shortcutPath } | ConvertTo-Json -Compress
  exit 0
}

if (-not (Test-Path $trayScript)) { throw "tray script not found: $trayScript" }
New-Item -ItemType Directory -Force $startupDir | Out-Null
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
# Launch through conhost --headless: powershell.exe is a console-subsystem
# binary, so Explorer always allocates it a console at startup and
# -WindowStyle Hidden only hides that console after it has already
# flashed or stayed visible. conhost --headless (Windows 10 1809+)
# allocates no visible console at all.
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
$shortcut.TargetPath = $conhost
$shortcut.Arguments = '--headless "{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}" -Root "{2}"' -f $powershell, $trayScript, $Root
$shortcut.WorkingDirectory = $Root
$iconExe = Join-Path $Root 'sentineldiff.exe'
if (Test-Path $iconExe) { $shortcut.IconLocation = "$iconExe,0" }
$shortcut.Description = 'SentinelDiff user-session monitoring status tray'
$shortcut.Save()

$started = $false
$alreadyRunning = $false
if ($Start) {
  $escaped = [regex]::Escape($trayScript)
  $existing = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'sentineldiff-tray\.ps1' })
  if ($existing.Count -gt 0) {
    $alreadyRunning = $true
  } else {
    Start-Process -FilePath $conhost -ArgumentList ('--headless "{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}" -Root "{2}"' -f $powershell, $trayScript, $Root)
    $started = $true
  }
}

[pscustomobject]@{
  installed = (Test-Path $shortcutPath)
  shortcut = $shortcutPath
  tray_script = $trayScript
  started = $started
  already_running = $alreadyRunning
  startup_scope = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
} | ConvertTo-Json -Compress
