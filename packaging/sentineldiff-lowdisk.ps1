param(
  [Parameter(Mandatory=$true)]
  [bool]$Enabled,
  [string]$Root = 'C:\ProgramData\SentinelDiff'
)
$ErrorActionPreference = 'Stop'
$configPath = Join-Path $Root 'config.json'
if (-not (Test-Path $configPath)) { throw "missing config: $configPath" }
$cfg = Get-Content $configPath -Raw | ConvertFrom-Json
if (-not ($cfg.PSObject.Properties.Name -contains 'storage_retention')) {
  $cfg | Add-Member -NotePropertyName storage_retention -NotePropertyValue ([pscustomobject]@{})
}
$r = $cfg.storage_retention
function Set-Prop($name, $value) {
  if ($r.PSObject.Properties.Name -contains $name) { $r.$name = $value } else { $r | Add-Member -NotePropertyName $name -NotePropertyValue $value }
}
Set-Prop enabled $true
Set-Prop dry_run $false
Set-Prop low_disk_mode $Enabled
if ($Enabled) {
  Set-Prop persist_trace_context_sqlite $false
  Set-Prop low_severity_event_hours 6
  Set-Prop backend_process_create_hours 6
  Set-Prop backend_network_connect_hours 12
  Set-Prop inactive_socket_days 1
  Set-Prop low_traffic_inactive_days 2
  Set-Prop low_traffic_lru_bytes 65536
  Set-Prop interval_seconds 900
  Set-Prop max_delete_per_table 20000
} else {
  Set-Prop persist_trace_context_sqlite $true
  Set-Prop low_severity_event_hours 24
  Set-Prop backend_process_create_hours 48
  Set-Prop backend_network_connect_hours 72
  Set-Prop inactive_socket_days 7
  Set-Prop low_traffic_inactive_days 7
  Set-Prop low_traffic_lru_bytes 65536
  Set-Prop interval_seconds 3600
  Set-Prop max_delete_per_table 5000
}
$json = $cfg | ConvertTo-Json -Depth 100
[System.IO.File]::WriteAllText($configPath, $json, (New-Object System.Text.UTF8Encoding($false)))
$control = Join-Path $Root 'packaging\sentineldiff-control.ps1'
if (Test-Path $control) {
  & $control -Action stop -Root $Root -Reason 'low-disk configuration change' -SupervisorStopExpiryMinutes 10 | Out-Null
  Start-Sleep -Seconds 2
  & $control -Action start -Root $Root -Reason 'low-disk configuration change start' | Out-Null
}
[pscustomobject]@{ enabled=$Enabled; config=$configPath; restarted=(Test-Path $control) } | ConvertTo-Json -Compress
