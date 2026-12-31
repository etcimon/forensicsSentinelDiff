param([string]$Root = 'C:\ProgramData\SentinelDiff')
$ErrorActionPreference = 'Continue'
$log = Join-Path $Root 'logs\windows-sysmon-bridge-wrapper.log'
$temp = Join-Path $Root 'temp'
New-Item -ItemType Directory -Force $temp,(Join-Path $Root 'logs') | Out-Null
$env:TEMP = $temp
$env:TMP = $temp
$exe = Join-Path $Root 'sentineldiff-sysmon-bridge.exe'
"$(Get-Date -Format o) wrapper-start pid=$PID user=$env:USERNAME temp=$temp" | Out-File -Append $log -Encoding utf8
try {
  & $exe *>> $log
  "$(Get-Date -Format o) child-exit code=$LASTEXITCODE" | Out-File -Append $log -Encoding utf8
} catch {
  "$(Get-Date -Format o) wrapper-error $($_.Exception.Message)" | Out-File -Append $log -Encoding utf8
  throw
}
