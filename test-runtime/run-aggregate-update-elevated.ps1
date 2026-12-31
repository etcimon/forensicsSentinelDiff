$ErrorActionPreference='Stop'
$status='C:\ProgramData\SentinelDiff\aggregate-update-status.log'
$out='C:\ProgramData\SentinelDiff\logs\aggregate-update-output.log'
try {
  New-Item -ItemType Directory -Force 'C:\ProgramData\SentinelDiff\logs' | Out-Null
  & 'C:\Users\etcim\forensics\sentineldiff\packaging\install-windows-service.ps1' -SourceRoot 'C:\Users\etcim\forensics\sentineldiff' *>&1 | Out-File -Encoding utf8 $out
  'ok' | Out-File -Encoding ascii $status
  exit 0
} catch {
  ($_ | Out-String) | Out-File -Encoding utf8 $out
  ($_.Exception.Message) | Out-File -Encoding ascii $status
  exit 1
}
