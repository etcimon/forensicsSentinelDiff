# Elevated installer for the Sysmon-backed SentinelDiff Windows backend.
# Run from an elevated PowerShell session or through the UAC wrapper.
param(
  [string]$SourceRoot = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)),
  [string]$Root = 'C:\ProgramData\SentinelDiff'
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Root,(Join-Path $Root 'spool'),(Join-Path $Root 'logs'),(Join-Path $Root 'packaging') | Out-Null
Copy-Item -Force (Join-Path $SourceRoot 'packaging\windows-sysmon-bridge.ps1') (Join-Path $Root 'packaging\windows-sysmon-bridge.ps1')
Copy-Item -Force (Join-Path $SourceRoot 'packaging\sysmon-bridge-wrapper.ps1') (Join-Path $Root 'packaging\sysmon-bridge-wrapper.ps1')
try { Stop-ScheduledTask -TaskName 'SentinelDiffSysmonBridge' -ErrorAction SilentlyContinue } catch {}
Get-Process sentineldiff-sysmon-bridge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*windows-sysmon-bridge.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
$bridgeExeSource = Join-Path $SourceRoot 'dist\sentineldiff-sysmon-bridge.exe'
if (Test-Path $bridgeExeSource) { Copy-Item -Force $bridgeExeSource $Root }
Copy-Item -Force (Join-Path $SourceRoot 'packaging\sysmon-sentinel.xml') (Join-Path $Root 'packaging\sysmon-sentinel.xml')

$sysmonExe = 'C:\ProgramData\chocolatey\bin\Sysmon64.exe'
if (-not (Test-Path $sysmonExe)) { $sysmonExe = (Get-Command Sysmon64.exe -ErrorAction SilentlyContinue).Source }
if (-not $sysmonExe -or -not (Test-Path $sysmonExe)) { throw 'Sysmon64.exe not found. Install the Chocolatey sysinternals package first.' }
$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if (-not $svc) { $svc = Get-Service -Name Sysmon -ErrorAction SilentlyContinue }
$config = Join-Path $Root 'packaging\sysmon-sentinel.xml'
$sysmode = if ($svc) { '-c' } else { '-i' }
$sysoutFile = Join-Path $env:TEMP 'sentineldiff-sysmon-out.txt'
$syserrFile = Join-Path $env:TEMP 'sentineldiff-sysmon-err.txt'
Remove-Item -Force $sysoutFile,$syserrFile -ErrorAction SilentlyContinue
$sysproc = Start-Process -FilePath $sysmonExe -ArgumentList @('-accepteula',$sysmode,$config) -Wait -PassThru -NoNewWindow -RedirectStandardOutput $sysoutFile -RedirectStandardError $syserrFile
$sysout = ((Get-Content $sysoutFile -Raw -ErrorAction SilentlyContinue) + (Get-Content $syserrFile -Raw -ErrorAction SilentlyContinue))
$sysout | Out-File -Append (Join-Path $Root 'logs\sysmon-install.log')
if ($sysproc.ExitCode -ne 0) { throw "Sysmon configuration failed with exit code $($sysproc.ExitCode)" }
Start-Service Sysmon64 -ErrorAction SilentlyContinue
Start-Service Sysmon -ErrorAction SilentlyContinue

$bridge = Join-Path $Root 'sentineldiff-sysmon-bridge.exe'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path $bridge)) {
  $bridgeScript = Join-Path $Root 'packaging\windows-sysmon-bridge.ps1'
  $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$bridgeScript`" -Root `"$Root`""
} else {
  $bridgeWrapper = Join-Path $Root 'packaging\sysmon-bridge-wrapper.ps1'
  $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$bridgeWrapper`" -Root `"$Root`""
}
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
try { Unregister-ScheduledTask -TaskName 'SentinelDiffSysmonBridge' -Confirm:$false -ErrorAction SilentlyContinue } catch {}
Register-ScheduledTask -TaskName 'SentinelDiffSysmonBridge' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'SentinelDiffSysmonBridge'
Start-Sleep -Seconds 4
$svc2 = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if (-not $svc2) { $svc2 = Get-Service -Name Sysmon -ErrorAction SilentlyContinue }
$task = Get-ScheduledTask -TaskName 'SentinelDiffSysmonBridge'
$info = Get-ScheduledTaskInfo -TaskName 'SentinelDiffSysmonBridge'
[pscustomobject]@{
  sysmon_service = if ($svc2) { "$($svc2.Name)/$($svc2.Status)" } else { 'missing' }
  bridge_task = "$($task.State)/last=$($info.LastTaskResult)"
  root = $Root
} | ConvertTo-Json -Compress | Out-File -Encoding utf8 (Join-Path $Root 'sysmon-backend-install-result.json')
