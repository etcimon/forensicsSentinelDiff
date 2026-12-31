$out='C:\ProgramData\SentinelDiff\backend-diagnostics.txt'
$spool='C:\ProgramData\SentinelDiff\spool\windows-sysmon.jsonl'
$exe='C:\ProgramData\SentinelDiff\sentineldiff-sysmon-bridge.exe'
"=== services ===" | Out-File $out -Encoding ascii
Get-Service Sysmon*,SysmonDrv* -ErrorAction SilentlyContinue | Format-Table Name,Status,StartType -AutoSize | Out-String | Out-File -Append $out -Encoding ascii
"=== eventlog probe ===" | Out-File -Append $out -Encoding ascii
try { Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,6} -MaxEvents 3 -ErrorAction Stop | Select-Object Id,RecordId,TimeCreated | Format-List | Out-String | Out-File -Append $out -Encoding ascii } catch { "winevent-error: $($_.Exception.Message)" | Out-File -Append $out -Encoding ascii }
"=== production task ===" | Out-File -Append $out -Encoding ascii
try {
  $t=Get-ScheduledTask -TaskName SentinelDiffSysmonBridge -ErrorAction Stop
  $t | Select-Object TaskName,State,TaskPath | Format-List | Out-String | Out-File -Append $out -Encoding ascii
  "actions:" | Out-File -Append $out -Encoding ascii
  $t.Actions | ForEach-Object { "execute=$($_.Execute) args=$($_.Arguments) workdir=$($_.WorkingDirectory)" | Out-File -Append $out -Encoding ascii }
  "principal=$($t.Principal.UserId)/$($t.Principal.LogonType)/$($t.Principal.RunLevel)" | Out-File -Append $out -Encoding ascii
  Get-ScheduledTaskInfo -TaskName SentinelDiffSysmonBridge | Format-List * | Out-String | Out-File -Append $out -Encoding ascii
  schtasks /query /tn SentinelDiffSysmonBridge /v /fo list 2>&1 | Out-String | Out-File -Append $out -Encoding ascii
} catch { "task-error: $($_.Exception.Message)" | Out-File -Append $out -Encoding ascii }
"=== bridge processes before probe ===" | Out-File -Append $out -Encoding ascii
Get-CimInstance Win32_Process -Filter "Name='sentineldiff-sysmon-bridge.exe'" -ErrorAction SilentlyContinue | Select-Object ProcessId,CommandLine,ExecutablePath | Format-List | Out-String | Out-File -Append $out -Encoding ascii
"=== unique SYSTEM probe task ===" | Out-File -Append $out -Encoding ascii
$probe='SentinelDiffSysmonBridgeProbe'
try {
  Unregister-ScheduledTask -TaskName $probe -Confirm:$false -ErrorAction SilentlyContinue
  $action=New-ScheduledTaskAction -Execute $exe
  $trigger=New-ScheduledTaskTrigger -AtStartup
  $principal=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $probe -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
  Start-ScheduledTask -TaskName $probe
  Start-Sleep -Seconds 8
  $pt=Get-ScheduledTask -TaskName $probe
  $pi=Get-ScheduledTaskInfo -TaskName $probe
  "probe-state=$($pt.State) last=$($pi.LastTaskResult) lastrun=$($pi.LastRunTime)" | Out-File -Append $out -Encoding ascii
  Get-CimInstance Win32_Process -Filter "Name='sentineldiff-sysmon-bridge.exe'" -ErrorAction SilentlyContinue | Select-Object ProcessId,CommandLine,ExecutablePath | Format-List | Out-String | Out-File -Append $out -Encoding ascii
  if (Test-Path $spool) {
    $item=Get-Item $spool
    "spool-time=$($item.LastWriteTimeUtc.ToString('o')) size=$($item.Length)" | Out-File -Append $out -Encoding ascii
    Get-Content $spool -Tail 4 | Out-File -Append $out -Encoding ascii
  } else { 'spool-missing' | Out-File -Append $out -Encoding ascii }
  Stop-ScheduledTask -TaskName $probe -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 1
  Unregister-ScheduledTask -TaskName $probe -Confirm:$false -ErrorAction SilentlyContinue
} catch { "probe-error: $($_.Exception.Message)" | Out-File -Append $out -Encoding ascii }
"=== production spool tail ===" | Out-File -Append $out -Encoding ascii
if (Test-Path $spool) { Get-Content $spool -Tail 6 | Out-File -Append $out -Encoding ascii } else { 'spool-missing' | Out-File -Append $out -Encoding ascii }
