param(
  [Parameter(Mandatory=$true)]
  [ValidateSet('pause','resume','stop','start','status','protect')]
  [string]$Action,
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [string]$Reason = 'manual tray/control request',
  [int]$SupervisorStopExpiryMinutes = 0
)
$ErrorActionPreference = 'Stop'

function Get-UtcIso {
  (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
}

function Get-ControlPaths {
  $baseline = Join-Path $Root 'baseline'
  [pscustomobject]@{
    Baseline = $baseline
    Control = Join-Path $baseline 'collector-control.json'
    SupervisorControl = Join-Path $baseline 'service-supervisor-control.json'
    Audit = Join-Path $Root 'logs\control-actions.jsonl'
  }
}

function Write-ControlAudit {
  param([string]$Result, [string]$Detail)
  $paths = Get-ControlPaths
  New-Item -ItemType Directory -Force (Split-Path -Parent $paths.Audit) | Out-Null
  $actor = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  [pscustomobject]@{
    ts = Get-UtcIso
    action = $Action
    result = $Result
    detail = $Detail
    actor = $actor
    reason = $Reason
    control_path = $paths.Control
    supervisor_control_path = $paths.SupervisorControl
  } | ConvertTo-Json -Compress | Out-File -Append -Encoding utf8 $paths.Audit
}

function Protect-ControlTree {
  $paths = Get-ControlPaths
  New-Item -ItemType Directory -Force $paths.Baseline | Out-Null
  $rights = @(
    @('S-1-5-32-544', [System.Security.AccessControl.FileSystemRights]::FullControl),
    @('S-1-5-18', [System.Security.AccessControl.FileSystemRights]::FullControl),
    @('S-1-5-32-545', [System.Security.AccessControl.FileSystemRights]::ReadAndExecute)
  )
  $dirAcl = New-Object System.Security.AccessControl.DirectorySecurity
  $dirAcl.SetAccessRuleProtection($true, $false)
  foreach ($entry in $rights) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($entry[0])
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $entry[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    [void]$dirAcl.AddAccessRule($rule)
  }
  Set-Acl -Path $paths.Baseline -AclObject $dirAcl
  Get-ChildItem -Force $paths.Baseline -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.PSIsContainer) {
      Set-Acl -Path $_.FullName -AclObject $dirAcl -ErrorAction SilentlyContinue
    } else {
      $fileAcl = New-Object System.Security.AccessControl.FileSecurity
      $fileAcl.SetAccessRuleProtection($true, $false)
      foreach ($entry in $rights) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($entry[0])
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $entry[1], 'Allow')
        [void]$fileAcl.AddAccessRule($rule)
      }
      Set-Acl -Path $_.FullName -AclObject $fileAcl -ErrorAction SilentlyContinue
    }
  }
}

function Read-ControlState {
  $paths = Get-ControlPaths
  if (-not (Test-Path $paths.Control)) {
    return [pscustomobject]@{ exists=$false; paused=$false; reason=$null; actor=$null; ts=$null }
  }
  try {
    $x = Get-Content $paths.Control -Raw | ConvertFrom-Json
    [pscustomobject]@{ exists=$true; paused=[bool]$x.paused; reason=$x.reason; actor=$x.actor; ts=$x.ts }
  } catch {
    [pscustomobject]@{ exists=$true; paused=$false; reason="malformed control file: $($_.Exception.Message)"; actor=$null; ts=$null; malformed=$true }
  }
}

function Write-ControlState {
  param([bool]$Paused)
  Protect-ControlTree
  $paths = Get-ControlPaths
  $actor = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $state = [pscustomobject]@{
    paused = $Paused
    ts = Get-UtcIso
    actor = $actor
    reason = $Reason
    schema = 1
  }
  [System.IO.File]::WriteAllText($paths.Control, ($state | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))
  $fileAcl = New-Object System.Security.AccessControl.FileSecurity
  $fileAcl.SetAccessRuleProtection($true, $false)
  foreach ($entry in @(
    @('S-1-5-32-544', [System.Security.AccessControl.FileSystemRights]::FullControl),
    @('S-1-5-18', [System.Security.AccessControl.FileSystemRights]::FullControl),
    @('S-1-5-32-545', [System.Security.AccessControl.FileSystemRights]::Read)
  )) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($entry[0])
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $entry[1], 'Allow')
    [void]$fileAcl.AddAccessRule($rule)
  }
  Set-Acl -Path $paths.Control -AclObject $fileAcl
}

function Write-SupervisorControlState {
  param([bool]$StopRequested)
  Protect-ControlTree
  $paths = Get-ControlPaths
  $actor = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $state = [ordered]@{
    stop_requested = $StopRequested
    ts = Get-UtcIso
    actor = $actor
    reason = $Reason
    schema = 1
  }
  if ($StopRequested -and $SupervisorStopExpiryMinutes -gt 0) {
    $state.expires_ts = [DateTime]::UtcNow.AddMinutes($SupervisorStopExpiryMinutes).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
  }
  [System.IO.File]::WriteAllText($paths.SupervisorControl, (($state | ConvertTo-Json -Compress)), (New-Object System.Text.UTF8Encoding($false)))
}

function Read-SupervisorControlState {
  $paths = Get-ControlPaths
  if (-not (Test-Path $paths.SupervisorControl)) {
    return [pscustomobject]@{ exists=$false; stop_requested=$false; reason=$null; actor=$null; ts=$null }
  }
  try {
    $x = Get-Content $paths.SupervisorControl -Raw | ConvertFrom-Json
    [pscustomobject]@{ exists=$true; stop_requested=[bool]$x.stop_requested; reason=$x.reason; actor=$x.actor; ts=$x.ts; expires_ts=$x.expires_ts }
  } catch {
    [pscustomobject]@{ exists=$true; stop_requested=$false; reason="malformed supervisor control file: $($_.Exception.Message)"; actor=$null; ts=$null; malformed=$true }
  }
}

$paths = Get-ControlPaths
$result = 'ok'
$detail = ''

try {
  switch ($Action) {
    'protect' {
      Protect-ControlTree
      $detail = 'baseline control directory restricted to SYSTEM/administrators write access; users retain read access'
    }
    'pause' {
      Write-ControlState -Paused $true
      $detail = 'collector pause requested; the service observes collector-control.json within one polling/control cycle'
    }
    'resume' {
      Write-ControlState -Paused $false
      $detail = 'collector resume requested'
    }
    'stop' {
      Write-SupervisorControlState -StopRequested $true
      Stop-ScheduledTask -TaskName 'SentinelDiff' -ErrorAction SilentlyContinue
      Start-Sleep -Milliseconds 700
      Get-Process sentineldiff -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
      $detail = 'SentinelDiff supervisor stop requested, scheduled task stop requested, and residual collector processes terminated'
    }
    'start' {
      Write-SupervisorControlState -StopRequested $false
      Start-ScheduledTask -TaskName 'SentinelDiff' -ErrorAction Stop
      $detail = 'SentinelDiff supervisor stop cleared and scheduled task start requested'
    }
    'status' {
      $detail = 'status only'
    }
  }
  Write-ControlAudit -Result $result -Detail $detail
} catch {
  Write-ControlAudit -Result 'error' -Detail $_.Exception.Message
  throw
}

$taskInfo = $null
try {
  $t = Get-ScheduledTask -TaskName 'SentinelDiff' -ErrorAction Stop
  $taskInfo = [pscustomobject]@{ state=[string]$t.State; taskName=$t.TaskName }
} catch {
  $taskInfo = [pscustomobject]@{ state='unknown'; taskName='SentinelDiff' }
}

$processes = @(Get-Process sentineldiff -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
[pscustomobject]@{
  action = $Action
  result = $result
  detail = $detail
  control = Read-ControlState
  supervisor_control = Read-SupervisorControlState
  task = $taskInfo
  collector_process_ids = $processes
  audit_log = $paths.Audit
} | ConvertTo-Json -Depth 5
