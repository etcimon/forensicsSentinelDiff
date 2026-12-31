param(
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [int]$Backfill = 0
)
$ErrorActionPreference = 'Continue'
$spool = Join-Path $Root 'spool'
$logdir = Join-Path $Root 'logs'
$baseline = Join-Path $Root 'baseline'
New-Item -ItemType Directory -Force $spool,$logdir,$baseline | Out-Null
$outfile = Join-Path $spool 'windows-sysmon.jsonl'
$statefile = Join-Path $baseline 'sysmon-bridge-state.json'
$errfile = Join-Path $logdir 'windows-sysmon-bridge.log'
$version = '0.1.0'

function IsoNow { [DateTime]::UtcNow.ToString('o') }
function HGet($h, $key) {
  if ($null -eq $h) { return $null }
  if ($h -is [hashtable]) { if ($h.ContainsKey($key)) { return $h[$key] } ; return $null }
  $p = $h.PSObject.Properties[$key]
  if ($null -ne $p) { return $p.Value }
  return $null
}
function Write-Sd($obj) {
  if (-not (HGet $obj 'ts')) { $obj['ts'] = IsoNow }
  if (-not (HGet $obj 'source')) { $obj['source'] = 'windows-sysmon' }
  if (-not (HGet $obj 'version')) { $obj['version'] = $version }
  ($obj | ConvertTo-Json -Depth 10 -Compress) | Out-File -Append -Encoding utf8 $outfile
}
function Write-BridgeLog($line) { ((IsoNow) + ' ' + $line) | Out-File -Append -Encoding utf8 $errfile }
function SysmonData($event) {
  [xml]$xml = $event.ToXml()
  $d = @{}
  foreach ($x in @($xml.Event.EventData.Data)) { if ($x.Name) { $d[$x.Name] = [string]$x.'#text' } }
  return $d
}
function IntOrZero($v) { try { return [int]$v } catch { return 0 } }
function Sha256FromHashes($v) {
  if (-not $v) { return '' }
  foreach ($part in ($v -split ',')) {
    if ($part -like 'SHA256=*') { return $part.Substring(7).ToLower() }
  }
  return ''
}
function SysmonTime($v) {
  try { return ([DateTime]::Parse($v).ToUniversalTime().ToString('o')) } catch { return IsoNow }
}

$state = @{}
if (Test-Path $statefile) {
  try { $state = Get-Content $statefile -Raw | ConvertFrom-Json -AsHashtable } catch { $state = @{} }
}
$last = [int64](IntOrZero (HGet $state 'last_record_id'))
Write-Sd @{ event_type='heartbeat'; message='bridge starting' }
Write-BridgeLog 'bridge starting'

while ($true) {
  try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,6 } -MaxEvents 500 -ErrorAction Stop)
    $events = @($events | Sort-Object RecordId)
    if ($last -eq 0 -and $events.Count -gt 0 -and $Backfill -le 0) {
      $last = [int64]$events[-1].RecordId
      Write-BridgeLog "initialized at record $last without backlog"
    }
    $count = 0
    foreach ($e in $events) {
      if ([int64]$e.RecordId -le $last) { continue }
      if ($Backfill -gt 0 -and $count -ge $Backfill) { break }
      $d = SysmonData $e
      $base = @{
        ts = (SysmonTime (HGet $d 'UtcTime'))
        source = 'windows-sysmon'
        version = $version
        backend_event_id = "sysmon-$($e.RecordId)"
        record_id = [int64]$e.RecordId
        pid = (IntOrZero (HGet $d 'ProcessId'))
      }
      if ($e.Id -eq 1) {
        $obj = $base.Clone()
        $obj['event_type'] = 'process_create'
        $obj['process'] = @{
          pid = (IntOrZero (HGet $d 'ProcessId'))
          name = [IO.Path]::GetFileName((HGet $d 'Image'))
          exe = (HGet $d 'Image')
          cmdline = @((HGet $d 'CommandLine'))
          cwd = (HGet $d 'CurrentDirectory')
          username = (HGet $d 'User')
          exe_sha256 = (Sha256FromHashes (HGet $d 'Hashes'))
          parent = @{
            pid = (IntOrZero (HGet $d 'ParentProcessId'))
            exe = (HGet $d 'ParentImage')
            name = [IO.Path]::GetFileName((HGet $d 'ParentImage'))
            cmdline = @((HGet $d 'ParentCommandLine'))
          }
        }
        Write-Sd $obj
      } elseif ($e.Id -eq 3) {
        $obj = $base.Clone()
        $obj['event_type'] = 'network_connect'
        $obj['process'] = @{
          pid = (IntOrZero (HGet $d 'ProcessId'))
          name = [IO.Path]::GetFileName((HGet $d 'Image'))
          exe = (HGet $d 'Image')
          username = (HGet $d 'User')
        }
        $obj['socket'] = @{
          protocol = (HGet $d 'Protocol')
          initiated = (HGet $d 'Initiated')
          source_ip = (HGet $d 'SourceIp')
          source_port = (IntOrZero (HGet $d 'SourcePort'))
          source_hostname = (HGet $d 'SourceHostname')
          destination_ip = (HGet $d 'DestinationIp')
          destination_port = (IntOrZero (HGet $d 'DestinationPort'))
          destination_hostname = (HGet $d 'DestinationHostname')
        }
        Write-Sd $obj
      } elseif ($e.Id -eq 6) {
        $obj = $base.Clone()
        $obj['event_type'] = 'driver_load'
        $obj['driver'] = @{
          image = (HGet $d 'ImageLoaded')
          sha256 = (Sha256FromHashes (HGet $d 'Hashes'))
          signed = (HGet $d 'Signed')
          signature = (HGet $d 'Signature')
          signature_status = (HGet $d 'SignatureStatus')
        }
        Write-Sd $obj
      }
      $last = [int64]$e.RecordId
      $count++
    }
    @{ last_record_id = $last; ts = (IsoNow) } | ConvertTo-Json -Compress | Out-File -Encoding utf8 $statefile
    if ($count -gt 0) { Write-BridgeLog "forwarded $count events through record $last" }
    Write-Sd @{ event_type='heartbeat'; last_record_id=$last; forwarded=$count }
  } catch {
    Write-BridgeLog ('poll error: ' + $_.Exception.Message)
    Write-Sd @{ event_type='heartbeat'; error=$_.Exception.Message }
  }
  Start-Sleep -Seconds 2
}
