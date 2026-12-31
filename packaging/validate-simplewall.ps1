$ErrorActionPreference='Continue'
$log='C:\ProgramData\SentinelDiff\logs\simplewall-validation.log'
Start-Transcript -Path $log -Force
& 'C:\ProgramData\SentinelDiff\response\SentinelSimplewall.ps1' activate -Apply
& 'C:\ProgramData\SentinelDiff\response\SentinelSimplewall.ps1' block -Target 203.0.113.10 -Direction outbound -Protocol tcp -Port 443 -Reason validation -Apply
& 'C:\ProgramData\SentinelDiff\response\SentinelSimplewall.ps1' list
& 'C:\ProgramData\SentinelDiff\response\SentinelSimplewall.ps1' unblock -Target 203.0.113.10 -Direction outbound -Protocol tcp -Port 443 -Apply
& 'C:\ProgramData\SentinelDiff\response\SentinelSimplewall.ps1' list
Stop-Transcript
