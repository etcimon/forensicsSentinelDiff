#requires -Version 5.1
[CmdletBinding()]
param(
  [Parameter(Position=0)][ValidateSet('status','list','block','unblock','activate')]
  [string]$Action='status', [string]$Target,
  [ValidateSet('inbound','outbound','both')][string]$Direction='both',
  [ValidateSet('any','tcp','udp')][string]$Protocol='any', [int]$Port,
  [string]$Reason='SentinelDiff response', [switch]$Apply, [switch]$ConfirmPolicy, [switch]$AllowPrivate
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($Apply -and -not $ConfirmPolicy){throw 'ConfirmPolicy is required with Apply after completing the AGENTS-policy evidence review.'}
$Exe='C:\Program Files\simplewall\simplewall.exe'
$Dir=Join-Path $env:APPDATA 'Henry++\simplewall'
$Ini=Join-Path $Dir 'simplewall.ini'
$Xml=Join-Path $Dir 'profile.xml'
$BackupRoot='C:\ProgramData\SentinelDiff\logs\simplewall-backups'
$Prefix='SentinelDiff-simplewall-'
function Test-Admin{([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
function Write-Ini([string]$Key,[string]$Value){
  if(-not ('SwNative' -as [type])){Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public class SwNative { [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] public static extern bool WritePrivateProfileString(string s,string k,string v,string p); }'}
  [void][SwNative]::WritePrivateProfileString('simplewall',$Key,$Value,$Ini)
}
function Initialize-SentinelMode{
  New-Item -ItemType Directory -Force -Path $Dir,$BackupRoot|Out-Null
  if(-not(Test-Path $Ini)){New-Item -ItemType File -Force -Path $Ini|Out-Null}
  # Do not adopt simplewall default-deny. SentinelDiff uses blacklist semantics.
  @{BlockOutboundConnections='false';BlockInboundConnections='false';UseStealthMode='false';InstallBoottimeFilters='false';AllowLoopbackConnections='true';AllowIPv6='true';ProfileType='0'}.GetEnumerator()|%{Write-Ini $_.Key $_.Value}
}
function Backup-State{
  New-Item -ItemType Directory -Force -Path $BackupRoot|Out-Null
  $stamp=Get-Date -Format yyyyMMdd-HHmmss
  foreach($f in @($Ini,$Xml)){if(Test-Path $f){Copy-Item $f (Join-Path $BackupRoot ((Split-Path $f -Leaf)+".$stamp.bak")) -Force}}
}
function Assert-Target{
  if(-not $Target){throw 'Target is required.'}
  if($Target -match '[;`$&|<>]'){throw 'Unsafe target characters.'}
  $addr=$Target
  if($Target -match '^(.+)/(\d+)$'){$addr=$Matches[1]; if([int]$Matches[2] -gt 128){throw 'Bad CIDR prefix.'}}elseif($Target.Contains('/')){throw 'Bad CIDR syntax.'}
  $ip=$null; if(-not [System.Net.IPAddress]::TryParse($addr,[ref]$ip)){throw 'Target must be an IP/CIDR, not a hostname.'}
  if($Target -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|::1/|::1$|fe80:|fc00:|fd00:)' -and -not $AllowPrivate){throw 'Private/loopback target requires -AllowPrivate.'}
  if($Port -and($Port -lt 1 -or $Port -gt 65535)){throw 'Bad port.'}
}
function Stem{
  $sha=[Security.Cryptography.SHA256]::Create(); $b=[Text.Encoding]::UTF8.GetBytes("$Target|$Direction|$Protocol|$Port")
  return $Prefix+(([BitConverter]::ToString($sha.ComputeHash($b))).Replace('-','').ToLowerInvariant().Substring(0,10))
}
function Load-Profile{
  if(Test-Path $Xml){try{$d=New-Object Xml.XmlDocument;$d.PreserveWhitespace=$true;$d.Load($Xml);if($d.DocumentElement.Name -eq 'root'){return $d}}catch{Write-Warning "Unreadable profile will be backed up: $($_.Exception.Message)"}}
  $d=New-Object Xml.XmlDocument;[void]$d.AppendChild($d.CreateXmlDeclaration('1.0','UTF-8',$null))
  $r=$d.CreateElement('root');[void]$r.SetAttribute('timestamp',[string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds());[void]$r.SetAttribute('type','3');[void]$r.SetAttribute('version','5');[void]$d.AppendChild($r)
  foreach($n in 'apps','rules_custom','rules_config'){[void]$r.AppendChild($d.CreateElement($n))};return $d
}
function Remove-Rules($d,[string]$stem){
  $rules=$d.SelectSingleNode('/root/rules_custom');if(-not $rules){$rules=$d.CreateElement('rules_custom');[void]$d.DocumentElement.AppendChild($rules)}
  $n=0;foreach($x in @($rules.SelectNodes('item'))){if($x.GetAttribute('name').StartsWith($stem)){[void]$rules.RemoveChild($x);$n++}};return $n
}
function Add-Rule($d,[string]$stem,[string]$dir,[string]$remote,[string]$local){
  $rules=$d.SelectSingleNode('/root/rules_custom');$x=$d.CreateElement('item')
  [void]$x.SetAttribute('name',"$stem-$dir");[void]$x.SetAttribute('rule',$remote);if($local){[void]$x.SetAttribute('rule_local',$local)}
  [void]$x.SetAttribute('comment',"SentinelDiff: $Reason");if($dir -eq 'inbound'){[void]$x.SetAttribute('dir','1')}elseif($dir -eq 'any'){[void]$x.SetAttribute('dir','2')}
  if($Protocol -eq 'tcp'){[void]$x.SetAttribute('protocol','6')}elseif($Protocol -eq 'udp'){[void]$x.SetAttribute('protocol','17')}
  [void]$x.SetAttribute('is_block','true');[void]$x.SetAttribute('is_enabled','true');[void]$rules.AppendChild($x)
}
function RemoteRule{ if($Port){if($Target.Contains(':') -and -not $Target.Contains(']')){return "[$Target]:$Port"};return "$Target`:$Port"};return $Target }
function Save-Apply($d){
  if($Apply){
    # simplewall is single-instance and may rewrite profile.xml when its UI exits.
    # The UI is not required for enforcement; installed WFP filters persist without it.
    Get-Process simplewall -ErrorAction SilentlyContinue|Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
  }
  $d.Save($Xml)
  if($Apply){& $Exe -install -silent|Out-Null;if($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 575){throw "simplewall exited $LASTEXITCODE"}}
}
if(-not(Test-Path $Exe)){throw 'simplewall is not installed. Install with: choco install simplewall -y'}
switch($Action){
 'status'{[pscustomobject]@{simplewall_installed=(Test-Path $Exe);config_dir=$Dir;profile_exists=(Test-Path $Xml);elevated=(Test-Admin);sentinel_mode='blacklist-oriented custom WFP block rules';note='simplewall uses WFP directly and does not manage Defender Firewall rules'}|ConvertTo-Json -Compress}
 'list'{if(-not(Test-Path $Xml)){'[]';break};$d=Load-Profile;@($d.SelectNodes('/root/rules_custom/item'))|?{$_.GetAttribute('name').StartsWith($Prefix)}|%{[pscustomobject]@{name=$_.GetAttribute('name');rule=$_.GetAttribute('rule');rule_local=$_.GetAttribute('rule_local');dir=$_.GetAttribute('dir');protocol=$_.GetAttribute('protocol');comment=$_.GetAttribute('comment')}}|ConvertTo-Json}
 'block'{
   Assert-Target;$stem=Stem
   [ordered]@{action='block';backend='simplewall-wfp';target=$Target;direction=$Direction;protocol=$Protocol;port=$Port;rule_stem=$stem;profile=$Xml;apply=[bool]$Apply}|ConvertTo-Json -Compress
   if(-not $Apply){Write-Warning 'dry-run only; repeat with -Apply after review';break}
   if(-not(Test-Admin)){throw 'Elevation required.'}
   Backup-State;Initialize-SentinelMode;$d=Load-Profile;[void](Remove-Rules $d $stem)
   if($Direction -in @('outbound','both')){Add-Rule $d $stem 'outbound' (RemoteRule) ''}
   if($Direction -in @('inbound','both')){Add-Rule $d $stem 'inbound' $Target $(if($Port){[string]$Port}else{''})}
   Save-Apply $d;"applied simplewall WFP block rules with stem $stem"
 }
 'unblock'{
   Assert-Target;$stem=Stem
   if(-not $Apply){"dry-run: remove rules beginning $stem and re-apply simplewall profile";break}
   if(-not(Test-Admin)){throw 'Elevation required.'}
   Backup-State;Initialize-SentinelMode;$d=Load-Profile;$n=Remove-Rules $d $stem;Save-Apply $d;"removed $n simplewall rules with stem $stem"
 }
 'activate'{
   if(-not $Apply){'dry-run: configure blacklist-oriented simplewall mode and run simplewall.exe -install -silent';break}
   if(-not(Test-Admin)){throw 'Elevation required.'}
   Backup-State;Initialize-SentinelMode;$d=Load-Profile;Save-Apply $d;'simplewall WFP filters activated in SentinelDiff blacklist-oriented mode'
 }
}
