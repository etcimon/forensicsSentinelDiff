# SentinelDiff Windows uninstaller. Run elevated.
# Mirrors install-windows-service.ps1 / install-windows-sysmon-backend.ps1 /
# install-windows-tray.ps1: removes scheduled tasks, processes, the tray
# shortcut and deployed binaries/scripts.
#
# Removal is FILE-LIST based, never recursive-force: every file is
# enumerated and unlinked individually (audited); directories are removed
# bottom-up non-recursively so failures stay visible.
#
# Evidence preservation doctrine: baseline/, logs/, spool/ are forensic
# evidence and are NEVER deleted unless -Purge is passed explicitly.
# Sysmon is a shared Microsoft tool that other products may use; it is only
# uninstalled when -RemoveSysmon is passed explicitly.
param(
  [string]$Root = 'C:\ProgramData\SentinelDiff',
  [switch]$Purge,
  [switch]$RemoveSysmon
)
$ErrorActionPreference = 'Continue'
$report = [ordered]@{ root=$Root; purge=$Purge.IsPresent; remove_sysmon=$RemoveSysmon.IsPresent; steps=@() }
function Step($name, $ok, $detail) {
  $report.steps += [pscustomobject]@{ step=$name; ok=$ok; detail=$detail }
  Write-Output "$name`: $detail"
}

# 1. Request supervisor stop through the control channel (audited stop),
#    then stop/disable the scheduled tasks.
$controlScript = Join-Path $Root 'packaging\sentineldiff-control.ps1'
if (Test-Path $controlScript) {
  try {
    & $controlScript -Action stop -Root $Root -Reason 'uninstall' -SupervisorStopExpiryMinutes 5 | Out-Null
    Step 'control-stop' $true 'supervisor stop requested through audited control channel'
  } catch { Step 'control-stop' $false $_.Exception.Message }
}
foreach ($taskName in 'SentinelDiff','SentinelDiffSysmonBridge','SentinelDiffKernelEvents') {
  try {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Step "task-$taskName" $true 'unregistered (or absent)'
  } catch { Step "task-$taskName" $false $_.Exception.Message }
}

# 2. Kill residual processes: collector, sysmon bridge, tray, wrappers.
Get-Process sentineldiff,sentineldiff-sysmon-bridge -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -like '*sentineldiff*' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
$remaining = @(Get-Process sentineldiff,sentineldiff-sysmon-bridge -ErrorAction SilentlyContinue).Count
Step 'processes' ($remaining -eq 0) "residual collector processes: $remaining"

# 3. Remove the per-user tray shortcut.
$shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) 'SentinelDiff Tray.lnk'
if (Test-Path $shortcut) { Remove-Item -Force $shortcut -ErrorAction SilentlyContinue }
Step 'tray-shortcut' (-not (Test-Path $shortcut)) 'startup shortcut removed'

# 4. Sysmon: only with -RemoveSysmon. SentinelDiff configured it, but the
#    driver is a shared system component; default is to leave it running.
if ($RemoveSysmon) {
  $sysmonExe = 'C:\ProgramData\chocolatey\bin\Sysmon64.exe'
  if (-not (Test-Path $sysmonExe)) { $sysmonExe = (Get-Command Sysmon64.exe -ErrorAction SilentlyContinue).Source }
  if ($sysmonExe -and (Test-Path $sysmonExe)) {
    try {
      $p = Start-Process -FilePath $sysmonExe -ArgumentList '-accepteula','-u' -Wait -PassThru -NoNewWindow
      Step 'sysmon' ($p.ExitCode -eq 0) "sysmon uninstall exit=$($p.ExitCode)"
    } catch { Step 'sysmon' $false $_.Exception.Message }
  } else { Step 'sysmon' $false 'Sysmon64.exe not found; remove the service manually if desired' }
} else {
  Step 'sysmon' $true 'left installed/running (shared component; pass -RemoveSysmon to uninstall)'
}

# 5. Remove deployed code and scripts. The root directory is entirely
#    SentinelDiff-owned, so deletion is EXHAUSTIVE: everything under the root
#    goes except the evidence stores (baseline/, logs/, spool/), which survive
#    unless -Purge. A whitelist would rot as auxiliary analysis tooling
#    accumulates on a converged host.
# Evidence written by the SYSTEM service carries ACLs that survive even
# admin-elevated recursive deletes (observed in production: PermissionDenied
# on the root despite Administrators:FullControl on the top level). Take
# ownership and reset ACLs before removal in both modes.
if (Test-Path $Root) {
  & takeown.exe /f $Root /r /d y 2>&1 | Out-Null
  & icacls.exe $root /reset /t /c /q 2>&1 | Out-Null
  & icacls.exe $root /grant 'Administrators:F' /t /c /q 2>&1 | Out-Null
}
# FILE-LIST removal, never recursive-force: enumerate every file, unlink
# individually (audited), then remove directories bottom-up non-recursively —
# a non-empty directory simply fails its removal and remains visible in the
# final verification, so a deletion failure can never hide a surviving subtree.
function Remove-FileList([string]$Path, [string[]]$ExcludeTop = @()) {
  if (-not (Test-Path $Path)) { return }
  $files = Get-ChildItem -Recurse -Force -File $Path -ErrorAction SilentlyContinue
  foreach ($f in $files) {
    Remove-Item -Force $f.FullName -ErrorAction SilentlyContinue
    if (-not (Test-Path $f.FullName)) { Write-Output "removed: $($f.FullName)" }
  }
  # reparse points/symlinks are not -File; unlink them explicitly
  Get-ChildItem -Recurse -Force $Path -ErrorAction SilentlyContinue |
    Where-Object { $_.LinkType } |
    ForEach-Object { Remove-Item -Force $_.FullName -ErrorAction SilentlyContinue }
  $dirs = Get-ChildItem -Recurse -Force -Directory $Path -ErrorAction SilentlyContinue |
    Sort-Object { $_.FullName.Length } -Descending
  foreach ($d in $dirs) {
    Remove-Item $d.FullName -ErrorAction SilentlyContinue  # non-recursive: refuses non-empty
    if (-not (Test-Path $d.FullName)) { Write-Output "rmdir: $($d.FullName)" }
  }
}
if ($Purge) {
  Remove-FileList $Root
  Remove-Item $Root -ErrorAction SilentlyContinue
  Step 'code-removal' (-not (Test-Path $Root)) "purge: entire root removed: $(-not (Test-Path $Root))"
} else {
  Get-ChildItem -Force $Root -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin @('baseline','logs','spool') } |
    ForEach-Object {
      if ($_.PSIsContainer) { Remove-FileList $_.FullName; Remove-Item $_.FullName -ErrorAction SilentlyContinue }
      else { Remove-Item -Force $_.FullName -ErrorAction SilentlyContinue }
    }
  $leftover = @(Get-ChildItem -Force $Root -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin @('baseline','logs','spool') }).Count
  Step 'code-removal' ($leftover -eq 0) "root cleared except evidence stores; non-evidence leftovers: $leftover"
}

# 6. Evidence stores: report final state (deletion already handled above).
if ($Purge) {
  Step 'evidence' $true "PURGED with the root; remaining: $(Test-Path $Root)"
} else {
  $evidence = @('baseline','logs','spool') | Where-Object { Test-Path (Join-Path $Root $_) }
  Step 'evidence' $true "preserved: $($evidence -join ', ') under $Root (pass -Purge to destroy)"
}

$report | ConvertTo-Json -Depth 4
