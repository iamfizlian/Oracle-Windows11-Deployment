#requires -Version 5.1
<#
Oracle - configure/verify Trusted Sites for the computer, every existing
non-special local user profile, and the Default user profile template.
No user needs to be signed in. No scheduled task, logon script, or blanket
Security_HKLM_only change. Existing unrelated settings preserved.
Audit mode does not write settings; it temporarily mounts offline NTUSER.DAT
hives to inspect them, and unloads only the hives it mounted.
Domain/roaming policies can override preferences; conflicting explicit
policies are reported, not overwritten. Run elevated / Datto SYSTEM, x64.
#>
[CmdletBinding()]
param([ValidateSet('Auto','Always','Never')][string]$ColorMode='Auto',[ValidateSet('Apply','Audit')][string]$Mode='Apply',[Parameter(Mandatory=$true)][ValidatePattern('^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')][string]$TrustedDomain,[ValidatePattern('^S-1-\d+(-\d+)+$')][string]$UserSid)
$ErrorActionPreference='Stop'

# Presentation only. In Auto mode use host colors only for a real interactive console.
# Never mode preserves plain success-stream output for RMM/pipeline capture.
$script:UseColor=$false
if($ColorMode -eq 'Always'){$script:UseColor=$true}
elseif($ColorMode -eq 'Auto'){
    try{$script:UseColor=($Host.Name -eq 'ConsoleHost' -and [Environment]::UserInteractive -and -not [Console]::IsOutputRedirected -and -not $env:NO_COLOR)}catch{$script:UseColor=$false}
}
$script:ChildColorMode=if($script:UseColor){'Always'}else{'Never'}
function Get-StatusColor([string]$Status) {
    switch($Status){
        'PASS' {'Green'}
        'FAIL' {'Red'}
        'REVIEW' {'Yellow'}
        'PENDING' {'Yellow'}
        'MANUAL' {'Magenta'}
        'INFO' {'Cyan'}
        'SKIP' {'Gray'}
        default {'White'}
    }
}
function Write-Display([AllowEmptyString()][string]$Text,[ConsoleColor]$Color,[switch]$Banner) {
    if($script:UseColor){
        if($Banner){Write-Host $Text -ForegroundColor White -BackgroundColor DarkBlue}
        elseif($PSBoundParameters.ContainsKey('Color')){Write-Host $Text -ForegroundColor $Color}
        else{Write-Host $Text}
    }else{Write-Output $Text}
}
function Write-Section([string]$Title) {
    Write-Display ''
    if($script:UseColor){
        $line=('  '+$Title).PadRight(76)
        Write-Display $line -Banner
        Write-Display ('-' * 76) -Color Cyan
    }else{
        Write-Display ('=' * 76)
        Write-Display ('  ' + $Title)
        Write-Display ('-' * 76)
    }
}
function Write-StatusLine([string]$Status,[string]$Label,[string]$Indent='  ') {
    $prefix=('{0}[{1,-7}] ' -f $Indent,$Status)
    if($script:UseColor){
        Write-Host $prefix -ForegroundColor (Get-StatusColor $Status) -NoNewline
        Write-Host $Label
    }else{Write-Output ($prefix+$Label)}
}
function Write-CountSummary([System.Collections.IDictionary]$Counts,[string]$Indent='  ') {
    $parts=@(foreach($key in $Counts.Keys){"$key $($Counts[$key])"})
    if($script:UseColor){
        Write-Host $Indent -NoNewline
        $i=0
        foreach($key in $Counts.Keys){
            if($i){Write-Host '  |  ' -NoNewline}
            Write-Host $parts[$i] -ForegroundColor (Get-StatusColor $key) -NoNewline
            $i++
        }
        Write-Host ''
    }else{Write-Output ($Indent+($parts -join '  |  '))}
}

if($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess){Write-Display 'FAIL: native x64 Windows PowerShell required' -Color Red;exit 1}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Write-Display 'FAIL: elevated PowerShell required' -Color Red;exit 1}
$view=[Microsoft.Win32.RegistryView]::Registry64
$lm=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
$hku=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users,$view)
$inet='Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$policy='Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
$reg=Join-Path $env:windir 'System32\reg.exe'
$script:fail=0;$script:pass=0;$script:review=0
$script:before=New-Object 'System.Collections.Generic.List[object]'
$backup=Join-Path (Join-Path $env:ProgramData 'OracleLegacySetup\TrustedSitesBackups') ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$PID)
function Report($Status,$Label,$Message){
 switch($Status){'PASS'{$script:pass++};'FAIL'{$script:fail++};'REVIEW'{$script:review++}}
 Write-StatusLine $Status $Label "    "
 Write-Display ("               {0}" -f $Message)
}
function Read-Reg($Root,[string]$Path,[string]$Name){
 $k=$Root.OpenSubKey($Path,$false)
 if(-not $k){return [pscustomobject]@{Exists=$false;Value=$null;Kind='Missing'}}
 try{
  if($k.GetValueNames() -notcontains $Name){return [pscustomobject]@{Exists=$false;Value=$null;Kind='Missing'}}
  [pscustomobject]@{Exists=$true;Value=$k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);Kind=[string]$k.GetValueKind($Name)}
 }finally{$k.Dispose()}
}
function Write-Verified($Root,[string]$Label,[string]$Path,[string]$Name,[int]$Value){
 $old=Read-Reg $Root $Path $Name
 if($old.Exists -and $old.Kind -eq 'DWord' -and $old.Value -eq $Value){return}
 $script:before.Add([pscustomobject]@{Profile=$Label;Path=$Path;Name=$Name;Exists=$old.Exists;Kind=$old.Kind;Value=$old.Value})
 ConvertTo-Json -InputObject @($script:before.ToArray()) -Depth 5 | Set-Content -LiteralPath (Join-Path $backup 'Registry-Before.json') -Encoding UTF8
 $k=$Root.CreateSubKey($Path)
 try{$k.SetValue($Name,$Value,[Microsoft.Win32.RegistryValueKind]::DWord)}finally{$k.Dispose()}
}
function Check-Policy($Root,[string]$Label){
 foreach($n in @("*.$TrustedDomain","http://*.$TrustedDomain","https://*.$TrustedDomain")){
  $p=Read-Reg $Root "$policy\ZoneMapKey" $n
  if($p.Exists -and [string]$p.Value -ne '2'){throw "$Label has conflicting site-to-zone policy $n=$($p.Value)"}
 }
 $p=Read-Reg $Root "$policy\Zones\2" 'Flags'
 if($p.Exists -and (([int]$p.Value -band 4) -ne 0)){throw "$Label has policy requiring HTTPS"}
}
function Process-Zone($Root,[string]$Label){
 Check-Policy $Root $Label
 $zone="$inet\Zones\2"
 $map="$inet\ZoneMap\Domains\$TrustedDomain\*"
 # Don't silently change an explicitly conflicting protocol assignment.
 foreach($path in @("$inet\ZoneMap\Domains\$TrustedDomain",$map)){
  foreach($protocol in @('http','https')){
   $v=Read-Reg $Root $path $protocol
   if($v.Exists -and [int]$v.Value -ne 2){throw "Existing explicit mapping $path\$protocol=$($v.Value); resolve separately."}
  }
 }
 $flags=Read-Reg $Root $zone 'Flags'
 if(-not $flags.Exists){$flags=Read-Reg $lm $zone 'Flags'}
 if(-not $flags.Exists -or $flags.Kind -ne 'DWord'){throw 'Trusted zone Flags missing or not DWORD; cannot preserve remaining bits'}
 $wanted=[int]$flags.Value -band (-bnot 4)
 if($Mode -eq 'Apply'){
  Write-Verified $Root $Label $map '*' 2
  Write-Verified $Root $Label $zone 'Flags' $wanted
 }
 $got=Read-Reg $Root $map '*'
 $actual=Read-Reg $Root $zone 'Flags'
 if($got.Exists -and $got.Kind -eq 'DWord' -and $got.Value -eq 2 -and $actual.Exists -and $actual.Kind -eq 'DWord' -and (([int]$actual.Value -band 4) -eq 0)){
  Report PASS $Label "*.$TrustedDomain=Zone 2; Flags=0x$('{0:X}' -f [int]$actual.Value)"
 }else{
  Report FAIL $Label "Expected wildcard Zone 2 and HTTPS flag clear; actual mapping=$($got.Value), flags=$($actual.Value)"
 }
}
function Process-Hive([string]$Sid,[string]$LocalPath,[string]$Label){
 $root=$null;$mount=$null
 try{
  if($Sid){$root=$hku.OpenSubKey($Sid,($Mode -eq 'Apply'))}
  if(-not $root){
   if(-not $LocalPath -or $LocalPath -notmatch '^[A-Za-z]:\\'){throw 'Profile path absent or not a local drive path'}
   $dir=Get-Item -LiteralPath $LocalPath -Force
   if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Profile directory is a reparse point; skipped for safety'}
   $nt=Join-Path $LocalPath 'NTUSER.DAT'
   $file=Get-Item -LiteralPath $nt -Force
   if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'NTUSER.DAT is a reparse point'}
   $mount='Oracle_'+[guid]::NewGuid().ToString('N')
   $p=Start-Process $reg -ArgumentList @('load',('HKU\'+$mount),('"{0}"' -f $nt)) -Wait -PassThru -NoNewWindow
   if($p.ExitCode -ne 0){$mount=$null;throw "Unable to mount profile hive (reg.exe exit $($p.ExitCode)); rerun after profile is available"}
   $root=$hku.OpenSubKey($mount,($Mode -eq 'Apply'))
   if(-not $root){throw 'Mounted registry hive could not be opened'}
  }
  Process-Zone $root $Label
 }catch{Report REVIEW $Label $_.Exception.Message}
 finally{
  if($root){$root.Dispose();$root=$null}
  if($mount){
   $p=Start-Process $reg -ArgumentList @('unload',('HKU\'+$mount)) -Wait -PassThru -NoNewWindow
   if($p.ExitCode -ne 0){[GC]::Collect();[GC]::WaitForPendingFinalizers();Start-Sleep -Milliseconds 250;$p=Start-Process $reg -ArgumentList @('unload',('HKU\'+$mount)) -Wait -PassThru -NoNewWindow}
   if($p.ExitCode -ne 0){Report REVIEW $Label "Temporary mount $mount failed to unload. Investigate before another run."}
  }
 }
}
Write-Section 'TRUSTED SITES | PROFILE CHECKS'
Write-Display "Oracle Trusted Sites - $Mode on $env:COMPUTERNAME"
try{
 if($Mode -eq 'Apply'){New-Item -ItemType Directory -Path $backup -Force|Out-Null}
 Check-Policy $lm 'HKLM'
 $only=Read-Reg $lm $policy 'Security_HKLM_only'
 $machineOnly=$only.Exists -and [int]$only.Value -eq 1
 if(-not $UserSid){
  # Computer-wide fallback, including standard new logins. No global
  # Security_HKLM_only setting is changed.
  Process-Zone $lm 'HKLM (machine)'
 }
 if($machineOnly){
  if($UserSid){Process-Zone $lm 'HKLM (enforced machine only)'}
  Report INFO 'Coverage' 'Existing policy enforces HKLM zones. Per-user zones are not effective; left unchanged.'
 }else{
  $profiles=@(Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and ($_.SID -match '^S-1-5-21-' -or $_.SID -match '^S-1-12-1-') })
  if($UserSid){
   $profiles=@($profiles|Where-Object{$_.SID -eq $UserSid})
   if(-not $profiles.Count){throw "No local profile found matching $UserSid"}
  }
  foreach($profile in $profiles){Process-Hive $profile.SID $profile.LocalPath "$($profile.LocalPath) [$($profile.SID)]"}
  if(-not $UserSid){
   $d=Read-Reg $lm 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' 'Default'
   $default=if($d.Exists){[Environment]::ExpandEnvironmentVariables([string]$d.Value)}else{Join-Path $env:SystemDrive 'Users\Default'}
   Process-Hive '' $default 'Default template (future local profiles)'
   Report INFO 'Coverage' "$($profiles.Count) existing non-special profiles plus machine and default template; roaming or domain policy can override on subsequent logon."
  }
 }
}catch{Report REVIEW 'Trusted Sites' $_.Exception.Message}
finally{$lm.Dispose();$hku.Dispose()}
if($Mode -eq 'Apply'){Write-Display "Original changed registry values: $backup"}
Write-Display '    PROFILE SUMMARY' -Color Cyan
Write-CountSummary ([ordered]@{PASS=$script:pass;FAIL=$script:fail;REVIEW=$script:review}) '    '
if($script:fail){exit 1}
if($script:review){exit 2}
exit 0
