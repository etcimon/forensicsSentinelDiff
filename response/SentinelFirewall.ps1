# SentinelDiff Windows Defender Firewall response helper.
# Blocking is always a dry-run unless -Apply is supplied.
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true, Position=0)]
  [ValidateSet('status','list','block','unblock')]
  [string]$Action,

  [string]$Target,
  [ValidateSet('inbound','outbound','both')]
  [string]$Direction = 'outbound',
  [ValidateSet('any','tcp','udp')]
  [string]$Protocol = 'tcp',
  [ValidateRange(1,65535)]
  [int]$Port,
  [string]$Reason = 'manual SentinelDiff response',
  [switch]$Apply,
  [switch]$ConfirmPolicy,
  [switch]$AllowPrivate,
  [switch]$Force
)

$ErrorActionPreference = 'Stop'
if ($Apply -and -not $ConfirmPolicy) { throw 'ConfirmPolicy is required with Apply after completing the AGENTS-policy evidence review.' }
$RulePrefix = 'SentinelDiff-'

function Test-Administrator {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Target {
  if (-not $Target) { throw 'Target is required for block/unblock.' }
  if ($Target -match '[;`$&|<>]') { throw 'Target contains unsafe characters.' }
  $addressPart = $Target
  if ($Target -match '^(.+)/(\d+)$') {
    $addressPart = $Matches[1]
    $prefix = [int]$Matches[2]
    if ($prefix -lt 0 -or $prefix -gt 128) { throw 'Invalid CIDR prefix length.' }
  } elseif ($Target.Contains('/')) { throw 'Invalid CIDR syntax.' }
  $parsed = $null
  if (-not [System.Net.IPAddress]::TryParse($addressPart, [ref]$parsed)) {
    throw 'Target must be an IP address or CIDR, not a hostname. Resolve and review DNS separately.'
  }
  $private = $Target -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|::1/|::1$|fe80:|fc00:|fd00:)'
  $sensitive = $Target -match '^(0\.0\.0\.0|255\.255\.255\.255|224\.|ff[0-9a-fA-F]{2}:|::$)'
  if ($sensitive -and -not $Force) { throw 'Refusing unspecified/multicast/broadcast target without -Force.' }
  if ($private -and -not $AllowPrivate) { throw 'Refusing private/loopback target without -AllowPrivate.' }
}

function Get-RuleDigest([string]$Text) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-','').Substring(0,10).ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Get-RuleName([string]$TargetValue, [string]$DirectionValue, [string]$ProtocolValue, [int]$PortValue) {
  $digest = Get-RuleDigest "$TargetValue|$DirectionValue|$ProtocolValue|$PortValue"
  return "$RulePrefix$DirectionValue-$digest"
}

function Show-Status {
  [pscustomobject]@{
    service = (Get-Service mpssvc).Status
    administrator = Test-Administrator
    profiles = @(Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" })
  } | Format-List
}

function List-Rules {
  Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue |
    Select-Object DisplayName,Direction,Action,Enabled,Description |
    Format-Table -AutoSize
}

function Invoke-Block {
  Assert-Target
  $directions = if ($Direction -eq 'both') { @('inbound','outbound') } else { @($Direction) }
  foreach ($dir in $directions) {
    $name = Get-RuleName $Target $dir $Protocol ([int]$Port)
    $plan = [ordered]@{
      DisplayName = $name
      Direction = $dir
      Action = 'Block'
      RemoteAddress = $Target
      Protocol = $Protocol
      Port = $Port
      Reason = $Reason
    }
    if (-not $Apply) {
      [pscustomobject]$plan
      continue
    }
    if (-not (Test-Administrator)) { throw 'Firewall modification requires an elevated PowerShell session.' }
    $params = @{
      DisplayName = $name
      Direction = $dir
      Action = 'Block'
      RemoteAddress = $Target
      Description = $Reason
    }
    if ($Protocol -ne 'any') {
      $params.Protocol = $Protocol.ToUpperInvariant()
      if ($Port) {
        if ($dir -eq 'inbound') { $params.LocalPort = $Port } else { $params.RemotePort = $Port }
      }
    }
    New-NetFirewallRule @params | Out-Null
    $audit = $plan + @{ ts = (Get-Date).ToUniversalTime().ToString('o'); action = 'block'; applied = $true }
    New-Item -ItemType Directory -Force 'C:\ProgramData\SentinelDiff\logs' | Out-Null
    ($audit | ConvertTo-Json -Compress) | Out-File -Append -Encoding utf8 'C:\ProgramData\SentinelDiff\logs\firewall-response.jsonl'
    Write-Output "created $name"
  }
  if (-not $Apply) { Write-Output 'dry-run only; repeat with -Apply after human/AI review' }
}

function Invoke-Unblock {
  Assert-Target
  $directions = if ($Direction -eq 'both') { @('inbound','outbound') } else { @($Direction) }
  foreach ($dir in $directions) {
    $name = Get-RuleName $Target $dir $Protocol ([int]$Port)
    if (-not $Apply) {
      Write-Output "would remove $name"
      continue
    }
    if (-not (Test-Administrator)) { throw 'Firewall modification requires an elevated PowerShell session.' }
    Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    Write-Output "removed $name if present"
  }
  if (-not $Apply) { Write-Output 'dry-run only; repeat with -Apply after human/AI review' }
}

switch ($Action) {
  'status' { Show-Status }
  'list' { List-Rules }
  'block' { Invoke-Block }
  'unblock' { Invoke-Unblock }
}
