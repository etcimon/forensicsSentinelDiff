# Preferred service installation after build-windows.ps1, using Windows Task Scheduler.
# Run elevated. This avoids a pywin32 dependency and survives reboot/logon.
param(
  [string]$SourceRoot = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)),
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [switch]$WithSysmonBackend,
  [switch]$InstallTray
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Root,(Join-Path $Root 'logs'),(Join-Path $Root 'baseline'),(Join-Path $Root 'spool'),(Join-Path $Root 'packaging'),(Join-Path $Root 'response'),(Join-Path $Root 'docs') | Out-Null
$controlScript = Join-Path $SourceRoot 'packaging\sentineldiff-control.ps1'
if (Test-Path $controlScript) {
  & $controlScript -Action stop -Root $Root -Reason 'installer update stop' -SupervisorStopExpiryMinutes 15 | Out-Null
} else {
  try { Stop-ScheduledTask -TaskName 'SentinelDiff' -ErrorAction SilentlyContinue } catch {}
  Get-Process sentineldiff -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 1
$distExe = Join-Path $SourceRoot 'dist\sentineldiff.exe'
if (-not (Test-Path $distExe)) { $distExe = Join-Path $SourceRoot 'packaging\dist\sentineldiff.exe' }
Copy-Item -Force $distExe $Root
Copy-Item -Force (Join-Path $SourceRoot 'config.json') $Root
if (Test-Path (Join-Path $SourceRoot 'investigate.py')) { Copy-Item -Force (Join-Path $SourceRoot 'investigate.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'routine_analysis.py')) { Copy-Item -Force (Join-Path $SourceRoot 'routine_analysis.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'analysis_retention.py')) { Copy-Item -Force (Join-Path $SourceRoot 'analysis_retention.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'sqlite_query_log.py')) { Copy-Item -Force (Join-Path $SourceRoot 'sqlite_query_log.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'postgres_mirror.py')) { Copy-Item -Force (Join-Path $SourceRoot 'postgres_mirror.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'db_backend.py')) { Copy-Item -Force (Join-Path $SourceRoot 'db_backend.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'requirements-optional.txt')) { Copy-Item -Force (Join-Path $SourceRoot 'requirements-optional.txt') $Root }
if (Test-Path (Join-Path $SourceRoot 'process_walker.py')) { Copy-Item -Force (Join-Path $SourceRoot 'process_walker.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'packet_probe.py')) { Copy-Item -Force (Join-Path $SourceRoot 'packet_probe.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'traffic_stats.py')) { Copy-Item -Force (Join-Path $SourceRoot 'traffic_stats.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'traffic_review.py')) { Copy-Item -Force (Join-Path $SourceRoot 'traffic_review.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'ip_intel.py')) { Copy-Item -Force (Join-Path $SourceRoot 'ip_intel.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'local_ipdb.py')) { Copy-Item -Force (Join-Path $SourceRoot 'local_ipdb.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'window_activity.py')) { Copy-Item -Force (Join-Path $SourceRoot 'window_activity.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'process_privilege.py')) { Copy-Item -Force (Join-Path $SourceRoot 'process_privilege.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'process_integrity.py')) { Copy-Item -Force (Join-Path $SourceRoot 'process_integrity.py') $Root }
if (Test-Path (Join-Path $SourceRoot 'classification-config.json')) { Copy-Item -Force (Join-Path $SourceRoot 'classification-config.json') $Root }
if (Test-Path (Join-Path $SourceRoot 'response')) { Copy-Item -Force (Join-Path $SourceRoot 'response\*') (Join-Path $Root 'response') -ErrorAction SilentlyContinue }
if (Test-Path (Join-Path $SourceRoot 'docs')) { Copy-Item -Force (Join-Path $SourceRoot 'docs\*') (Join-Path $Root 'docs') -ErrorAction SilentlyContinue }
foreach ($f in @('README.md','AGENTS.md','AGENTS-policy-runtime.md')) { if (Test-Path (Join-Path $SourceRoot $f)) { Copy-Item -Force (Join-Path $SourceRoot $f) $Root } }
foreach ($f in 'install-windows-service.ps1','windows-sysmon-bridge.ps1','sysmon-sentinel.xml','install-windows-sysmon-backend.ps1','sentineldiff-service-wrapper.ps1','sysmon-bridge-wrapper.ps1','sentineldiff-tray.ps1','sentineldiff-control.ps1','sentineldiff-lowdisk.ps1','install-windows-tray.ps1') {
  $src = Join-Path $SourceRoot "packaging\$f"
  if (Test-Path $src) { Copy-Item -Force $src (Join-Path $Root "packaging\$f") }
}
$pshost = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$serviceWrapper = Join-Path $Root 'packaging\sentineldiff-service-wrapper.ps1'
$action = New-ScheduledTaskAction -Execute $pshost -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$serviceWrapper`" -Root `"$Root`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
try { & "$Root\sentineldiff.exe" --root "$Root" --integrity-baseline | Out-Null } catch {}
try { Unregister-ScheduledTask -TaskName 'SentinelDiff' -Confirm:$false -ErrorAction SilentlyContinue } catch {}
Register-ScheduledTask -TaskName 'SentinelDiff' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
$deployedControlScript = Join-Path $Root 'packaging\sentineldiff-control.ps1'
if (Test-Path $deployedControlScript) {
  & $deployedControlScript -Action start -Root $Root -Reason 'installer update start' | Out-Null
} else {
  Start-ScheduledTask -TaskName 'SentinelDiff'
}
if ($WithSysmonBackend) {
  & (Join-Path $Root 'packaging\install-windows-sysmon-backend.ps1') -SourceRoot $SourceRoot -Root $Root
}
try {
  & (Join-Path $Root 'packaging\sentineldiff-control.ps1') -Action protect -Root $Root -Reason 'installer control-channel protection' | Out-Null
} catch {
  "control-protection-warning: $($_.Exception.Message)" | Out-File -Append -Encoding utf8 (Join-Path $Root 'logs\install-warnings.log')
}
if ($InstallTray) {
  try { & (Join-Path $Root 'packaging\install-windows-tray.ps1') -Root $Root | Out-Null } catch {
    "tray-install-warning: $($_.Exception.Message)" | Out-File -Append -Encoding utf8 (Join-Path $Root 'logs\install-warnings.log')
  }
}
[pscustomobject]@{ root=$Root; installed=(Test-Path "$Root\sentineldiff.exe"); sysmon_backend=$WithSysmonBackend.IsPresent; tray_installed=$InstallTray.IsPresent } | ConvertTo-Json -Compress | Out-File -Encoding utf8 (Join-Path $Root 'install-result.json')
