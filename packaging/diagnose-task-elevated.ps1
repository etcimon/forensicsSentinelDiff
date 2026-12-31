$out='C:\ProgramData\SentinelDiff\task-diagnostics.txt'
function W($x) { $x | Out-File -Append -Encoding utf8 $out }
'=== task com ===' | Out-File -Encoding utf8 $out
try {
 $s=New-Object -ComObject Schedule.Service; $s.Connect(); $t=$s.GetFolder('\').GetTask('SentinelDiffSysmonBridge')
 $a=$t.Definition.Actions.Item(1)
 W("exec=$($a.Path)")
 W("args=$($a.Arguments)")
 W("state=$($t.State) enabled=$($t.Enabled)")
 W("lastrun=$($t.LastRunTime) lastresult=$($t.LastTaskResult) nextrun=$($t.NextRunTime)")
} catch { W("com-error=$($_.Exception.Message)") }
'=== task ps ===' | Out-File -Append -Encoding utf8 $out
try { Get-ScheduledTask -TaskName SentinelDiffSysmonBridge | Select-Object -ExpandProperty Actions | Format-List * | Out-String | W } catch { W("ps-error=$($_.Exception.Message)") }
try { Get-ScheduledTaskInfo -TaskName SentinelDiffSysmonBridge | Format-List * | Out-String | W } catch { W("info-error=$($_.Exception.Message)") }
'=== processes ===' | Out-File -Append -Encoding utf8 $out
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'sentineldiff|powershell' -or $_.CommandLine -match 'sysmon-bridge' } | Select-Object ProcessId,Name,CommandLine | Format-List | Out-String -Width 500 | W
'=== manual system context test ===' | Out-File -Append -Encoding utf8 $out
try {
 $p=Start-Process -FilePath 'C:\ProgramData\SentinelDiff\sentineldiff-sysmon-bridge.exe' -ArgumentList '--root','C:\ProgramData\SentinelDiff\test-system-manual' -PassThru -WindowStyle Hidden
 Start-Sleep 4
 if ($p.HasExited) { W("manual exited code=$($p.ExitCode)") } else { W("manual running pid=$($p.Id)"); Stop-Process -Id $p.Id -Force }
 if (Test-Path 'C:\ProgramData\SentinelDiff\test-system-manual\spool\windows-sysmon.jsonl') { Get-Content 'C:\ProgramData\SentinelDiff\test-system-manual\spool\windows-sysmon.jsonl' -Tail 3 | W } else { W('manual spool missing') }
} catch { W("manual-error=$($_.Exception.Message)") }
'=== files ===' | Out-File -Append -Encoding utf8 $out
Get-Item C:\ProgramData\SentinelDiff\sentineldiff-sysmon-bridge.exe,C:\ProgramData\SentinelDiff\spool\windows-sysmon.jsonl -ErrorAction SilentlyContinue | Format-List FullName,Length,LastWriteTime | Out-String | W
