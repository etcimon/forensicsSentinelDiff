param(
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [int]$PollSeconds = 5,
  [switch]$TestStatus
)
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$script:NotificationsPaused = $false
$script:LastNotifyKey = ''
$script:CurrentStatus = $null
$script:IconBitmaps = @()

function Read-JsonFile {
  param([string]$Path)
  if (-not (Test-Path $Path)) { return $null }
  try { Get-Content $Path -Raw | ConvertFrom-Json } catch { $null }
}

function Get-FileAgeSeconds {
  param([string]$Path)
  if (-not (Test-Path $Path)) { return $null }
  [math]::Round(((Get-Date).ToUniversalTime() - (Get-Item $Path).LastWriteTimeUtc).TotalSeconds, 1)
}

function Get-TimestampAgeSeconds {
  param([string]$Value)
  if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
  try {
    $ts = [datetimeoffset]::Parse($Value)
    [math]::Round(([datetimeoffset]::UtcNow - $ts).TotalSeconds, 1)
  } catch { $null }
}

function New-RadarIcon {
  param([string]$StateColor)
  $color = switch ($StateColor) {
    'green' { [System.Drawing.Color]::FromArgb(30, 190, 95) }
    'yellow' { [System.Drawing.Color]::FromArgb(235, 174, 35) }
    default { [System.Drawing.Color]::FromArgb(224, 55, 65) }
  }
  $bmp = New-Object System.Drawing.Bitmap 32, 32
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.Clear([System.Drawing.Color]::Transparent)
  $outerBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(20, 31, 43))
  $innerBrush = New-Object System.Drawing.SolidBrush $color
  $ringPen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(210, 242, 248, 255)), 1.6
  $sweepPen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(230, 255, 255, 255)), 2.0
  $darkPen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(230, 8, 16, 24)), 1.6
  $g.FillEllipse($outerBrush, 1, 1, 30, 30)
  $g.FillEllipse($innerBrush, 4, 4, 24, 24)
  $g.DrawEllipse($ringPen, 7, 7, 18, 18)
  $g.DrawEllipse($ringPen, 11, 11, 10, 10)
  $g.DrawLine($sweepPen, 16, 16, 25, 7)
  $g.DrawLine($ringPen, 16, 4, 16, 10)
  $g.DrawLine($ringPen, 16, 22, 16, 28)
  $g.DrawLine($ringPen, 4, 16, 10, 16)
  $g.DrawLine($ringPen, 22, 16, 28, 16)
  $centerBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
  $g.FillEllipse($centerBrush, 14, 14, 4, 4)
  $g.DrawEllipse($darkPen, 1, 1, 30, 30)
  $centerBrush.Dispose()
  $darkPen.Dispose()
  $sweepPen.Dispose()
  $ringPen.Dispose()
  $innerBrush.Dispose()
  $outerBrush.Dispose()
  $g.Dispose()
  $script:IconBitmaps += $bmp
  [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}

function Get-SentinelStatus {
  $baseline = Join-Path $Root 'baseline'
  $logs = Join-Path $Root 'logs'
  $controlPath = Join-Path $baseline 'collector-control.json'
  $statePath = Join-Path $baseline 'state.json'
  $heartbeatPath = Join-Path $baseline 'collector-heartbeat.json'
  $healthPath = Join-Path $baseline 'backend-health.json'
  $control = Read-JsonFile $controlPath
  $controlExists = Test-Path $controlPath
  $controlMalformed = $controlExists -and ($null -eq $control)
  $paused = $false
  if ($control -and $control.PSObject.Properties.Name -contains 'paused') { $paused = [bool]$control.paused }
  $processes = @(Get-Process sentineldiff -ErrorAction SilentlyContinue)
  $processCount = $processes.Count
  $stateAge = Get-FileAgeSeconds $heartbeatPath
  if ($null -eq $stateAge) { $stateAge = Get-FileAgeSeconds $statePath }
  $backendExpected = Test-Path (Join-Path $Root 'sentineldiff-sysmon-bridge.exe')
  $backendWarnings = New-Object System.Collections.Generic.List[string]
  $sysmonService = Get-Service -Name Sysmon64,Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
  $backendAge = $null
  $backendIngestedTs = $null
  if ($backendExpected) {
    if (-not $sysmonService) {
      [void]$backendWarnings.Add('Sysmon service was not found')
    } elseif ($sysmonService.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
      [void]$backendWarnings.Add("Sysmon service is $($sysmonService.Status)")
    }
    $health = Read-JsonFile $healthPath
    $backendRow = $null
    if ($health -and $health.'windows-sysmon') { $backendRow = $health.'windows-sysmon' }
    if ($backendRow) {
      $backendIngestedTs = [string]$backendRow.ingested_ts
      $backendAge = Get-TimestampAgeSeconds $backendIngestedTs
      if ($null -eq $backendAge) {
        [void]$backendWarnings.Add('Sysmon backend heartbeat timestamp is malformed')
      } elseif ($backendAge -gt 90) {
        [void]$backendWarnings.Add("Sysmon backend heartbeat is stale ($backendAge s)")
      }
    } else {
      [void]$backendWarnings.Add('Sysmon backend heartbeat is missing')
    }
  }
  $state = 'Active'
  $color = 'green'
  $reasons = New-Object System.Collections.Generic.List[string]
  if ($paused) {
    $state = 'Paused'
    $color = 'red'
    $why = if ($control.reason) { [string]$control.reason } else { 'collector-control.json requests pause' }
    [void]$reasons.Add("collection paused: $why")
  } elseif ($processCount -eq 0) {
    $state = 'Stopped'
    $color = 'red'
    [void]$reasons.Add('no sentineldiff.exe collector process is running')
  } elseif ($null -eq $stateAge) {
    $state = 'Stalled'
    $color = 'red'
    [void]$reasons.Add('collector heartbeat file is missing')
  } elseif ($stateAge -gt 25) {
    $state = 'Stalled'
    $color = 'red'
    [void]$reasons.Add("collector heartbeat is stale ($stateAge s)")
  } elseif ($backendWarnings.Count -gt 0 -or $controlMalformed) {
    $state = 'Degraded'
    $color = 'yellow'
    foreach ($x in $backendWarnings) { [void]$reasons.Add($x) }
    if ($controlMalformed) { [void]$reasons.Add('collector-control.json is malformed') }
  } else {
    [void]$reasons.Add('collector process and heartbeat are active')
    if ($backendExpected -and $null -ne $backendAge) { [void]$reasons.Add("Sysmon backend heartbeat age $backendAge s") }
  }
  foreach ($x in $backendWarnings) {
    if ($state -eq 'Active' -and -not $reasons.Contains($x)) { [void]$reasons.Add($x) }
  }
  $summary = "SentinelDiff $state; processes=$processCount; state_age=" + $(if ($null -eq $stateAge) { 'missing' } else { "${stateAge}s" }) + '; ' + ($reasons -join '; ')
  [pscustomobject]@{
    state = $state
    color = $color
    process_count = $processCount
    state_age_seconds = $stateAge
    backend_age_seconds = $backendAge
    backend_expected = $backendExpected
    paused = $paused
    reasons = @($reasons)
    summary = $summary
    control_path = $controlPath
    logs_path = $logs
  }
}

function Show-TrayNotification {
  param(
    [string]$Title,
    [string]$Message,
    [System.Windows.Forms.ToolTipIcon]$Icon = [System.Windows.Forms.ToolTipIcon]::Info
  )
  if ($script:NotificationsPaused) { return }
  if ($Message.Length -gt 240) { $Message = $Message.Substring(0, 237) + '...' }
  $script:NotifyIcon.ShowBalloonTip(9000, $Title, $Message, $Icon)
}

function Update-Status {
  param([bool]$Initial = $false)
  $s = Get-SentinelStatus
  $script:CurrentStatus = $s
  switch ($s.color) {
    'green' { $script:NotifyIcon.Icon = $script:GreenIcon }
    'yellow' { $script:NotifyIcon.Icon = $script:YellowIcon }
    default { $script:NotifyIcon.Icon = $script:RedIcon }
  }
  $tip = $s.summary
  if ($tip.Length -gt 60) { $tip = $tip.Substring(0, 57) + '...' }
  $script:NotifyIcon.Text = $tip
  $script:StatusMenuItem.Text = "Status: $($s.state) - $($s.reasons[0])"
  if ($script:LowDiskMenuItem) { $script:LowDiskMenuItem.Checked = Get-LowDiskMode }
  $key = [string]$s.state
  if ($Initial -or $key -ne $script:LastNotifyKey) {
    $title = switch ($s.state) {
      'Active' { 'SentinelDiff monitoring active' }
      'Degraded' { 'SentinelDiff capture degraded' }
      'Paused' { 'SentinelDiff collection paused' }
      'Stopped' { 'SentinelDiff collection stopped' }
      default { 'SentinelDiff capture stalled' }
    }
    $icon = switch ($s.state) {
      'Active' { [System.Windows.Forms.ToolTipIcon]::Info }
      'Degraded' { [System.Windows.Forms.ToolTipIcon]::Warning }
      default { [System.Windows.Forms.ToolTipIcon]::Error }
    }
    Show-TrayNotification -Title $title -Message ($s.reasons -join "`n") -Icon $icon
    $script:LastNotifyKey = $key
  }
}

function Open-Path {
  param([string]$Path)
  if (Test-Path $Path) { Start-Process explorer.exe $Path }
}

function Open-LatestFile {
  param([string]$Pattern, [string]$FallbackDirectory)
  $file = Get-ChildItem $Pattern -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
  if ($file) {
    Start-Process notepad.exe $file.FullName
  } elseif (Test-Path $FallbackDirectory) {
    Start-Process explorer.exe $FallbackDirectory
  }
}

function Quote-Single {
  param([string]$Value)
  "'" + ($Value -replace "'", "''") + "'"
}

function Start-ManualAnalysis {
  $routine = Join-Path $Root 'routine_analysis.py'
  $db = Join-Path $Root 'logs\sentineldiff.sqlite'
  $cfg = Join-Path $Root 'classification-config.json'
  $python = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
  if (-not $python) {
    Show-TrayNotification -Title 'Python not found' -Message 'python.exe was not found on PATH, so routine analysis cannot be launched.' -Icon ([System.Windows.Forms.ToolTipIcon]::Error)
    return
  }
  if (-not (Test-Path $routine) -or -not (Test-Path $db)) {
    Show-TrayNotification -Title 'Analysis inputs missing' -Message 'routine_analysis.py or sentineldiff.sqlite was not found under the SentinelDiff root.' -Icon ([System.Windows.Forms.ToolTipIcon]::Error)
    return
  }
  $cmd = '& ' + (Quote-Single $python) + ' ' + (Quote-Single $routine) + ' --db ' + (Quote-Single $db)
  if (Test-Path $cfg) { $cmd += ' --classification-config ' + (Quote-Single $cfg) }
  $cmd += '; Write-Host "`nAnalysis complete. Reports are under logs\\analysis."'
  Start-Process powershell.exe -ArgumentList @('-NoExit','-Command',$cmd)
}

function Invoke-ElevatedControl {
  param([string]$Action)
  $scriptPath = Join-Path $Root 'packaging\sentineldiff-control.ps1'
  if (-not (Test-Path $scriptPath)) {
    Show-TrayNotification -Title 'Control helper missing' -Message "Missing $scriptPath" -Icon ([System.Windows.Forms.ToolTipIcon]::Error)
    return
  }
  $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action {1} -Root "{2}" -Reason "interactive tray {1} request"' -f $scriptPath, $Action, $Root
  try {
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argLine
    Show-TrayNotification -Title 'Elevation requested' -Message "Approve the UAC prompt to $Action the SentinelDiff collector. The tray will update after the next poll." -Icon ([System.Windows.Forms.ToolTipIcon]::Info)
  } catch {
    Show-TrayNotification -Title 'Control action canceled' -Message $_.Exception.Message -Icon ([System.Windows.Forms.ToolTipIcon]::Warning)
  }
}


function Get-LowDiskMode {
  $cfg = Read-JsonFile (Join-Path $Root 'config.json')
  if (-not $cfg -or -not $cfg.storage_retention) { return $false }
  $r = $cfg.storage_retention
  if ($r.PSObject.Properties.Name -contains 'low_disk_mode') { return [bool]$r.low_disk_mode }
  return ($r.PSObject.Properties.Name -contains 'persist_trace_context_sqlite' -and -not [bool]$r.persist_trace_context_sqlite)
}

function Invoke-ElevatedLowDiskMode {
  param([bool]$Enabled)
  $scriptPath = Join-Path $Root 'packaging\sentineldiff-lowdisk.ps1'
  if (-not (Test-Path $scriptPath)) {
    Show-TrayNotification -Title 'Low-disk helper missing' -Message "Missing $scriptPath" -Icon ([System.Windows.Forms.ToolTipIcon]::Error)
    return
  }
  $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Root "{1}" -Enabled ${2}' -f $scriptPath, $Root, $(if ($Enabled) { 'true' } else { 'false' })
  try {
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argLine
    Show-TrayNotification -Title 'Elevation requested' -Message "Approve the UAC prompt to $(if ($Enabled) {'enable'} else {'disable'}) low-disk mode. The collector will restart briefly." -Icon ([System.Windows.Forms.ToolTipIcon]::Info)
  } catch {
    Show-TrayNotification -Title 'Low-disk action canceled' -Message $_.Exception.Message -Icon ([System.Windows.Forms.ToolTipIcon]::Warning)
  }
}

function Copy-StatusSummary {
  if ($script:CurrentStatus) {
    [System.Windows.Forms.Clipboard]::SetText($script:CurrentStatus.summary)
    Show-TrayNotification -Title 'Status copied' -Message $script:CurrentStatus.summary -Icon ([System.Windows.Forms.ToolTipIcon]::Info)
  }
}

if ($TestStatus) {
  Get-SentinelStatus | ConvertTo-Json -Depth 5
  exit 0
}

$script:GreenIcon = New-RadarIcon 'green'
$script:YellowIcon = New-RadarIcon 'yellow'
$script:RedIcon = New-RadarIcon 'red'
$script:NotifyIcon = New-Object System.Windows.Forms.NotifyIcon
$script:NotifyIcon.Icon = $script:RedIcon
$script:NotifyIcon.Text = 'SentinelDiff status initializing'
$script:NotifyIcon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$script:StatusMenuItem = New-Object System.Windows.Forms.ToolStripMenuItem('Status: initializing')
$script:StatusMenuItem.Enabled = $false
[void]$menu.Items.Add($script:StatusMenuItem)
[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

$item = New-Object System.Windows.Forms.ToolStripMenuItem('Open logs folder')
$item.add_Click({ Open-Path (Join-Path $Root 'logs') })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('View newest JSONL events')
$item.add_Click({ Open-LatestFile (Join-Path $Root 'logs\events-*.jsonl') (Join-Path $Root 'logs') })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('View service wrapper log')
$item.add_Click({ Open-LatestFile (Join-Path $Root 'logs\sentineldiff-service-wrapper.log') (Join-Path $Root 'logs') })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Open analysis reports folder')
$item.add_Click({ Open-Path (Join-Path $Root 'logs\analysis') })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('View latest analysis report')
$item.add_Click({ Open-LatestFile (Join-Path $Root 'logs\analysis\latest-analysis.md') (Join-Path $Root 'logs\analysis') })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Run routine analysis')
$item.add_Click({ Start-ManualAnalysis })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Open installation folder')
$item.add_Click({ Open-Path $Root })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Copy status summary')
$item.add_Click({ Copy-StatusSummary })
[void]$menu.Items.Add($item)
[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

$script:LowDiskMenuItem = New-Object System.Windows.Forms.ToolStripMenuItem('Low-disk SQLite retention')
$script:LowDiskMenuItem.Checked = Get-LowDiskMode
$script:LowDiskMenuItem.add_Click({
  $target = -not $script:LowDiskMenuItem.Checked
  Invoke-ElevatedLowDiskMode $target
})
[void]$menu.Items.Add($script:LowDiskMenuItem)
$notifyPauseItem = New-Object System.Windows.Forms.ToolStripMenuItem('Pause tray notifications')
$notifyPauseItem.CheckOnClick = $true
$notifyPauseItem.add_Click({ $script:NotificationsPaused = $notifyPauseItem.Checked })
[void]$menu.Items.Add($notifyPauseItem)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Pause collector (elevated)')
$item.add_Click({ Invoke-ElevatedControl 'pause' })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Resume collector (elevated)')
$item.add_Click({ Invoke-ElevatedControl 'resume' })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Stop collector task (elevated)')
$item.add_Click({ Invoke-ElevatedControl 'stop' })
[void]$menu.Items.Add($item)
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Start collector task (elevated)')
$item.add_Click({ Invoke-ElevatedControl 'start' })
[void]$menu.Items.Add($item)
[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$item = New-Object System.Windows.Forms.ToolStripMenuItem('Exit tray')
$item.add_Click({
  $script:NotifyIcon.Visible = $false
  $script:NotifyIcon.Dispose()
  [System.Windows.Forms.Application]::Exit()
})
[void]$menu.Items.Add($item)
$script:NotifyIcon.ContextMenuStrip = $menu

$form = New-Object System.Windows.Forms.Form
$form.ShowInTaskbar = $false
$form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedToolWindow
$form.Opacity = 0
$form.add_Shown({ $form.Hide() })

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [math]::Max(2000, $PollSeconds * 1000)
$timer.add_Tick({ Update-Status })
$timer.Start()
Update-Status -Initial $true
[System.Windows.Forms.Application]::Run($form)
