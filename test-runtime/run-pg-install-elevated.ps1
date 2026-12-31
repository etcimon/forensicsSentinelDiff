$ErrorActionPreference='Stop'
$out='C:\ProgramData\SentinelDiff\logs\install-pg-mirror-output.log'
$status='C:\ProgramData\SentinelDiff\logs\install-pg-mirror-status.txt'
try {
  New-Item -ItemType Directory -Force 'C:\ProgramData\SentinelDiff\logs' | Out-Null
  & 'C:\Users\etcim\forensics\sentineldiff\packaging\install-windows-service.ps1' -SourceRoot 'C:\Users\etcim\forensics\sentineldiff' -Root 'C:\ProgramData\SentinelDiff' -InstallTray *>&1 | Out-File -Encoding utf8 $out
  'ok' | Out-File -Encoding ascii $status
  exit 0
} catch {
  ($_ | Out-String) | Out-File -Encoding utf8 $out
  ('ERROR: ' + $_.Exception.Message) | Out-File -Encoding ascii $status
  exit 1
}
