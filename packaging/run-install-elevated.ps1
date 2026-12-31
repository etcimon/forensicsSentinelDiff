$log='C:\ProgramData\SentinelDiff\install-run.log'
try {
  New-Item -ItemType Directory -Force 'C:\ProgramData\SentinelDiff\logs' | Out-Null
  & 'C:\Users\etcim\forensics\sentineldiff\packaging\install-windows-service.ps1' -SourceRoot 'C:\Users\etcim\forensics\sentineldiff' -WithSysmonBackend *>&1 | Out-File -Encoding utf8 'C:\ProgramData\SentinelDiff\logs\install-run-output.log'
  'ok' | Out-File -Encoding ascii $log
  exit 0
} catch {
  ($_ | Out-String) | Out-File -Encoding utf8 'C:\ProgramData\SentinelDiff\logs\install-run-output.log'
  ($_.Exception.Message) | Out-File -Encoding ascii $log
  exit 1
}
