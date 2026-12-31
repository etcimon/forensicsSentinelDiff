param(
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [int]$InitialRestartDelaySeconds = 2,
  [int]$MaxRestartDelaySeconds = 60,
  [int]$RestartResetAfterSeconds = 300
)
$ErrorActionPreference = 'Continue'
$log = Join-Path $Root 'logs\sentineldiff-service-wrapper.log'
$temp = Join-Path $Root 'temp'
$controlPath = Join-Path $Root 'baseline\service-supervisor-control.json'
New-Item -ItemType Directory -Force $temp,(Join-Path $Root 'logs'),(Join-Path $Root 'baseline') | Out-Null
$env:TEMP = $temp
$env:TMP = $temp
$exe = Join-Path $Root 'sentineldiff.exe'
$initialDelay = [Math]::Max(1, $InitialRestartDelaySeconds)
$maxDelay = [Math]::Max($initialDelay, $MaxRestartDelaySeconds)
$resetAfter = [Math]::Max(1, $RestartResetAfterSeconds)

function Write-WrapperLog {
  param([string]$Message)
  "$(Get-Date -Format o) $Message" | Out-File -Append $log -Encoding utf8
}

function Get-SupervisorControl {
  if (-not (Test-Path $controlPath)) { return $null }
  try {
    return (Get-Content $controlPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
  } catch {
    return [pscustomobject]@{ malformed=$true; error=$_.Exception.Message }
  }
}

function Format-ControlDetails {
  param($Control)
  if ($null -eq $Control) { return 'control=absent' }
  if ($Control.malformed) { return "control=malformed error=`"$($Control.error)`"" }
  $expires = if ($Control.expires_ts) { $Control.expires_ts } else { 'none' }
  return "control=stop_requested actor=`"$($Control.actor)`" reason=`"$($Control.reason)`" ts=`"$($Control.ts)`" expires=`"$expires`""
}

function Test-StopRequested {
  param($Control)
  if ($null -eq $Control -or $Control.malformed -or -not [bool]$Control.stop_requested) { return $false }
  if ($Control.expires_ts) {
    try {
      $expires = [DateTime]::Parse([string]$Control.expires_ts).ToUniversalTime()
      if ($expires -le [DateTime]::UtcNow) { return $false }
    } catch {}
  }
  return $true
}

function Wait-WithStopCheck {
  param([int]$Seconds)
  $deadline = (Get-Date).AddSeconds([Math]::Max(0, $Seconds))
  while ((Get-Date) -lt $deadline) {
    if (Test-StopRequested (Get-SupervisorControl)) { return $true }
    Start-Sleep -Milliseconds 500
  }
  return (Test-StopRequested (Get-SupervisorControl))
}

Write-WrapperLog "wrapper-start pid=$PID user=$env:USERNAME temp=$temp mode=supervised initial_delay=$initialDelay max_delay=$maxDelay reset_after=$resetAfter"
$attempt = 0
$rapidFailures = 0
while ($true) {
  $control = Get-SupervisorControl
  if (Test-StopRequested $control) {
    Write-WrapperLog "supervisor-stop-requested before-start $(Format-ControlDetails $control)"
    exit 0
  }

  $attempt++
  Write-WrapperLog "child-start attempt=$attempt exe=`"$exe`""
  $started = Get-Date
  $exitCode = $null
  $launchError = ''
  try {
    & $exe --root $Root *>> $log
    $exitCode = $LASTEXITCODE
  } catch {
    $launchError = $_.Exception.Message
    Write-WrapperLog "wrapper-error $launchError"
    if ($null -eq $exitCode) {
      if ($null -ne $LASTEXITCODE) { $exitCode = $LASTEXITCODE } else { $exitCode = -1 }
    }
  }
  if ($null -eq $exitCode) { $exitCode = -1 }
  $runtimeSeconds = [Math]::Round(((Get-Date) - $started).TotalSeconds, 3)
  $reason = if ($launchError) { 'launch_error' } elseif ($exitCode -eq 0) { 'clean_exit' } else { 'nonzero_exit' }
  Write-WrapperLog "child-exit attempt=$attempt code=$exitCode reason=$reason runtime_seconds=$runtimeSeconds"

  $control = Get-SupervisorControl
  if (Test-StopRequested $control) {
    Write-WrapperLog "supervisor-stop-requested after-child-exit $(Format-ControlDetails $control)"
    exit 0
  }

  if ($runtimeSeconds -ge $resetAfter) {
    $rapidFailures = 0
    $delay = $initialDelay
  } else {
    $rapidFailures++
    $power = [Math]::Min(6, [Math]::Max(0, $rapidFailures - 1))
    $delay = [int][Math]::Min($maxDelay, $initialDelay * [Math]::Pow(2, $power))
  }
  Write-WrapperLog "supervisor-restart attempt_next=$($attempt + 1) delay_seconds=$delay rapid_failures=$rapidFailures"
  if (Wait-WithStopCheck $delay) {
    $control = Get-SupervisorControl
    Write-WrapperLog "supervisor-stop-requested during-backoff $(Format-ControlDetails $control)"
    exit 0
  }
}
