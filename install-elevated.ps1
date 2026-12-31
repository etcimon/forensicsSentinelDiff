$ErrorActionPreference='Stop'
$src='C:\Users\etcim\forensics\sentineldiff'
$root='C:\ProgramData\SentinelDiff'
New-Item -ItemType Directory -Force "$root\logs","$root\baseline" | Out-Null
Copy-Item -Force "$src\dist\sentineldiff.exe" $root
Copy-Item -Force "$src\config.json" $root
$action = New-ScheduledTaskAction -Execute "$root\sentineldiff.exe" -Argument "--root `"$root`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'SentinelDiff' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'SentinelDiff'
Start-Sleep 2
$info = Get-ScheduledTaskInfo -TaskName 'SentinelDiff'
"installed $(Get-Date -Format o) last=$($info.LastTaskResult)" | Out-File "$src\windows-service-install.status" -Encoding utf8
