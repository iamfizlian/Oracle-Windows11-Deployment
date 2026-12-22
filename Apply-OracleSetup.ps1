#requires -Version 5.1
<#
Apply Oracle Windows 11 setup; run elevated in native 64-bit PowerShell.
Use original package folder, or flat Datto attachments beside script.
Default writes mandatory Edge policy registry values. Supply Microsoft LGPO.exe
(-LGPOPath or beside script) to also persist actual Local GPO settings.
No forced restart or download. Legacy Java and SMB1 client are installed only
when missing. SMB1 server is separate opt-in, not needed to access shares.
#>
[CmdletBinding()]
param(
 [ValidateSet('Auto','Always','Never')][string]$ColorMode='Auto',
 [string]$PackageRoot=$PSScriptRoot,
 [string]$LGPOPath,
 [ValidatePattern('^S-1-\d+(-\d+)+$')][string]$UserSid,
 # Retained for compatibility: Trusted Sites is always applied.
 [switch]$ApplyTrustedSitesOnDomainJoined,
 [switch]$EnableSmb1Server,
 [switch]$ReplaceExistingSiteList,
 [switch]$ReplaceExistingTemplates
)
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

if($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess){Write-Display 'FAIL: native 64-bit Windows PowerShell required.' -Color Red;exit 1}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Write-Display 'FAIL: Administrator or SYSTEM required.' -Color Red;exit 1}
$script:Fail=0;$script:Review=0;$script:Reboot=$false
$script:Counts=[ordered]@{PASS=0;FAIL=0;REVIEW=0;PENDING=0;INFO=0}
$script:BackupRows=New-Object 'System.Collections.Generic.List[object]'
$lm=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$lm32=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry32)
$hku=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users,[Microsoft.Win32.RegistryView]::Registry64)
$backup=Join-Path (Join-Path $env:ProgramData 'OracleLegacySetup\Backups') ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$PID)
$edge='SOFTWARE\Policies\Microsoft\Edge'
$inet='Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$ipol='Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
$policies=[ordered]@{
 InternetExplorerIntegrationLevel=1
 InternetExplorerIntegrationSiteList='file:///C:/sites.xml'
 InternetExplorerIntegrationLocalSiteListExpirationDays=90
 InternetExplorerModeToolbarButtonEnabled=1
 InternetExplorerIntegrationReloadInIEModeAllowed=1
}
function Report([string]$State,[string]$Step,[string]$Detail){
 if($script:Counts.Contains($State)){$script:Counts[$State]++}
 if($State -eq 'FAIL'){$script:Fail++}
 if($State -eq 'REVIEW'){$script:Review++}
 Write-StatusLine $State $Step
 Write-Display ("             {0}" -f $Detail)
}
function Step([string]$Name,[scriptblock]$Work){try{& $Work}catch{Report FAIL $Name $_.Exception.Message}}
function Read-Reg($Root,[string]$Key,[string]$Name){
 $k=$Root.OpenSubKey($Key,$false)
 if(-not $k){return [pscustomobject]@{Exists=$false;Value=$null;Kind='Missing'}}
 try{
  if($k.GetValueNames() -notcontains $Name){return [pscustomobject]@{Exists=$false;Value=$null;Kind='Missing'}}
  [pscustomobject]@{Exists=$true;Value=$k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);Kind=[string]$k.GetValueKind($Name)}
 }finally{$k.Dispose()}
}
function Save-RegBackup($Root,[string]$Label,[string]$Key,[string]$Name){
 $old=Read-Reg $Root $Key $Name
 $script:BackupRows.Add([pscustomobject]@{Hive=$Label;Key=$Key;Name=$Name;Exists=$old.Exists;Kind=$old.Kind;Value=$old.Value})
 ConvertTo-Json -InputObject @($script:BackupRows.ToArray()) -Depth 6 | Set-Content -LiteralPath (Join-Path $backup 'Registry-Before.json') -Encoding UTF8
}
function Set-CheckedReg($Root,[string]$Label,[string]$Key,[string]$Name,$Value,[Microsoft.Win32.RegistryValueKind]$Kind,[switch]$AlreadyBackedUp){
 $old=Read-Reg $Root $Key $Name
 if($old.Exists -and $old.Kind -eq [string]$Kind -and $old.Value -eq $Value){Report PASS "$Label\$Key\$Name" "Already $Value [$Kind]";return}
 if(-not $AlreadyBackedUp){Save-RegBackup $Root $Label $Key $Name}
 $k=$Root.CreateSubKey($Key)
 try{$k.SetValue($Name,$Value,$Kind)}finally{$k.Dispose()}
 $now=Read-Reg $Root $Key $Name
 if(-not $now.Exists -or $now.Kind -ne [string]$Kind -or $now.Value -ne $Value){throw "Readback mismatch: $Label\$Key\$Name"}
 Report PASS "$Label\$Key\$Name" "Set $Value [$Kind]"
}
function Resolve-Payload([string]$Relative,[string]$Hash){
 $nested=Join-Path $PackageRoot $Relative
 $flat=Join-Path $PackageRoot ([IO.Path]::GetFileName($Relative))
 $path=if(Test-Path -LiteralPath $nested -PathType Leaf){$nested}elseif(Test-Path -LiteralPath $flat -PathType Leaf){$flat}else{throw "Missing package file: $Relative"}
 $actual=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
 if($actual -ine $Hash){throw "Source hash mismatch: $path. Actual $actual; expected $Hash"}
 return $path
}
function Copy-Checked([string]$Source,[string]$Target,[switch]$ReplaceDifferent){
 $hash=(Get-FileHash -LiteralPath $Source).Hash
 if(Test-Path -LiteralPath $Target -PathType Leaf){
  if((Get-FileHash -LiteralPath $Target).Hash -eq $hash){Report PASS $Target 'Already matches package';return}
  if(-not $ReplaceDifferent){Report REVIEW $Target 'Different existing file preserved; use replacement flag only after checking content/version.';return}
  $name=($Target -replace '[:\\/]','_')+'.before'
  Copy-Item -LiteralPath $Target -Destination (Join-Path $backup $name)
 }
 $dir=Split-Path -Parent $Target
 if(-not (Test-Path -LiteralPath $dir -PathType Container)){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
 Copy-Item -LiteralPath $Source -Destination $Target -Force
 if((Get-FileHash -LiteralPath $Target).Hash -ne $hash){throw "Copy validation failed: $Target"}
 Report PASS $Target 'Copied; SHA256 matches source'
}
function Check-Java {
 $v=Read-Reg $lm32 'SOFTWARE\JavaSoft\Java Runtime Environment\1.6.0_45' 'JavaHome'
 if(-not $v.Exists -or -not $v.Value){return $false}
 return (Test-Path -LiteralPath (Join-Path ([string]$v.Value) 'bin\java.exe') -PathType Leaf)
}
function Enable-CheckedFeature([string]$Name){
 $f=Get-WindowsOptionalFeature -Online -FeatureName $Name
 $state=[string]$f.State
 if($state -eq 'Enabled'){Report PASS $Name 'Already enabled';return}
 if($state -eq 'EnablePending'){$script:Reboot=$true;Report PENDING $Name 'Enable pending reboot';return}
 $result=Enable-WindowsOptionalFeature -Online -FeatureName $Name -All -NoRestart
 if($result.RestartNeeded){$script:Reboot=$true}
 $state=[string](Get-WindowsOptionalFeature -Online -FeatureName $Name).State
 if($state -eq 'Enabled'){Report PASS $Name 'Enabled'}
 elseif($state -eq 'EnablePending'){$script:Reboot=$true;Report PENDING $Name "$state; reboot and recheck"}
 else{throw "$Name returned state $state"}
}
Write-Section "ORACLE WORKSTATION | DEPLOYMENT"
Write-Display "Oracle deployment on $env:COMPUTERNAME at $(Get-Date -Format s)"
Write-Display 'WARNING: Java 6u45 and SMBv1 are unsupported legacy dependencies. Use only on authorized Oracle workstations.' -Color Yellow
Write-Section '01  Preflight and package validation'
try{
 $configPath=Join-Path $PSScriptRoot 'deployment.local.json'
 if(-not (Test-Path -LiteralPath $configPath -PathType Leaf)){throw 'Missing deployment.local.json. Copy deployment.example.json and supply your deployment values.'}
 $config=Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
 $TrustedDomain=[string]$config.TrustedDomain
 if($TrustedDomain -notmatch '^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$' -or $TrustedDomain -eq 'example.invalid'){throw 'Set TrustedDomain to your approved DNS domain.'}
 if([string]$config.SiteListSHA256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'Set the approved sites.xml SHA256 in deployment.local.json.'}
 $expectedSites=@($config.ExpectedSites)
 if(-not $expectedSites.Count -or @($expectedSites|Where-Object{$_ -isnot [string] -or -not $_ -or $_ -match 'example\.invalid'}).Count -or @($expectedSites|Select-Object -Unique).Count -ne $expectedSites.Count){throw 'Supply unique ExpectedSites from the approved XML.'}

 $os=Get-CimInstance Win32_OperatingSystem
 if($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000){throw "Not Windows 11: $($os.Caption)"}
 if(-not (Test-Path -LiteralPath 'C:\' -PathType Container)){throw 'C: required by guide.'}
 $cs=Get-CimInstance Win32_ComputerSystem
 $payload=@(
 @('Enterprise_IE_Mode\C-windows-PolicyDefinitions\msedge.admx','72f74f5425d90603992d1c67395db86973e78319cda1997552d4899c4cca4c75',"$env:windir\PolicyDefinitions\msedge.admx"),
 @('Enterprise_IE_Mode\C-windows-PolicyDefinitions\msedgeupdate.admx','fbc99747e102ac7ec323897d02bb600c57ae22db9eda90e989e0f975a5e08e58',"$env:windir\PolicyDefinitions\msedgeupdate.admx"),
 @('Enterprise_IE_Mode\C-windows-PolicyDefinitions-en-US\msedge.adml','bfc2932696d9ff9001863864b6e373ad7159ba557129923b5aa50ad4f4302c1b',"$env:windir\PolicyDefinitions\en-US\msedge.adml"),
 @('Enterprise_IE_Mode\C-windows-PolicyDefinitions-en-US\msedgeupdate.adml','0db5f58c4ab01b45627a18b995f46500fad633d5d58a9087e177f31f9aa8d4c4',"$env:windir\PolicyDefinitions\en-US\msedgeupdate.adml")
 )
 $resolved=@(foreach($row in $payload){[pscustomobject]@{Source=(Resolve-Payload $row[0] $row[1]);Target=$row[2]}})
 $null=Resolve-Payload 'Set-OracleTrustedSites.ps1' '27f2dda9e4c7c37e0831d41f5986519dc23465f948a47cc27e1bcc89f7ed15db'
 $siteSource=Resolve-Payload 'sites.xml' ([string]$config.SiteListSHA256)
 $jre=Resolve-Payload 'jre-6u45-windows-i586.exe' '48c2893738109b833b07ecc7129879dc900c272ebefdad41826ff93d543ca4e9'
 if(-not $LGPOPath -and (Test-Path -LiteralPath (Join-Path $PackageRoot 'LGPO.exe'))){$LGPOPath=Join-Path $PackageRoot 'LGPO.exe'}
 if($LGPOPath){
  $LGPOPath=(Resolve-Path -LiteralPath $LGPOPath).Path
  $sig=Get-AuthenticodeSignature -LiteralPath $LGPOPath
  if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation'){throw 'LGPO.exe must have valid Microsoft signature.'}
 }
 New-Item -Path $backup -ItemType Directory -Force|Out-Null
 Report PASS 'Preflight' "All six original files and Trusted Sites helper validated by SHA256. Backups: $backup"
}catch{Report FAIL 'Preflight' $_.Exception.Message;Write-Section 'DEPLOYMENT RESULT: FAILED (exit 1)';Write-Display 'Preflight did not pass; no deployment steps started.' -Color Yellow;exit 1}
Write-Section '02  Edge policy templates and site list'
# Step 1: avoid creating mismatched template pairs when an existing template differs.
$blockedTemplates=@($resolved|Where-Object{(Test-Path -LiteralPath $_.Target -PathType Leaf) -and ((Get-FileHash -LiteralPath $_.Target).Hash -ne (Get-FileHash -LiteralPath $_.Source).Hash)})
if($blockedTemplates.Count -and -not $ReplaceExistingTemplates){
 Report REVIEW 'Step 1' "Existing different templates preserved; no partial pair copied. $($blockedTemplates.Target -join '; ')"
}else{foreach($r in $resolved){Step "Step 1 $($r.Target)" {Copy-Checked $r.Source $r.Target -ReplaceDifferent:$ReplaceExistingTemplates}}}
# Step 3 before policy
Step 'Step 3 Copy site list' {Copy-Checked $siteSource 'C:\sites.xml' -ReplaceDifferent:$ReplaceExistingSiteList}
Write-Section '03  Microsoft Edge IE-mode policies'
# Steps 2,3,4,5,7. Microsoft documents the file URI for local XML.
Step 'Edge policy settings' {
 if(-not (Test-Path -LiteralPath 'C:\sites.xml')){throw 'C:\sites.xml missing.'}
 if((Get-FileHash -LiteralPath 'C:\sites.xml').Hash -ne (Get-FileHash -LiteralPath $siteSource).Hash){throw 'Existing sites.xml differs; resolve before applying Edge policy.'}
 $cloud=Read-Reg $lm $edge 'InternetExplorerIntegrationCloudSiteList'
 if($cloud.Exists -and [string]$cloud.Value -ne ''){throw 'Cloud site-list policy overrides local list. Resolve separately; not deleted automatically.'}
 if($LGPOPath){
  $gpo=Join-Path $env:windir 'System32\GroupPolicy'
  if(Test-Path -LiteralPath $gpo){Copy-Item -LiteralPath $gpo -Destination (Join-Path $backup 'GroupPolicy-before') -Recurse}
  $lines=@()
  foreach($name in $policies.Keys){
   Save-RegBackup $lm 'HKLM' $edge $name
   $kind=if($policies[$name] -is [int]){'DWORD'}else{'SZ'}
   $lines+=@('Computer',$edge,$name,('{0}:{1}' -f $kind,$policies[$name]),'')
  }
  $txt=Join-Path $backup 'Edge-LGPO.txt'
  $lines|Set-Content -LiteralPath $txt -Encoding Unicode
  $p=Start-Process -FilePath $LGPOPath -ArgumentList @('/t',('"{0}"' -f $txt)) -Wait -PassThru -NoNewWindow
  if($p.ExitCode -ne 0){throw "LGPO.exe exit $($p.ExitCode)"}
  Report PASS 'Local GPO' 'LGPO imported policy text.'
 }else{Report INFO 'Local GPO' 'Datto registry mode: effective mandatory policies, not Registry.pol/gpedit UI. Optional signed LGPO.exe makes actual local GPO persistent.'}
 foreach($name in $policies.Keys){
  $kind=if($policies[$name] -is [int]){'DWord'}else{'String'}
  Set-CheckedReg $lm 'HKLM' $edge $name $policies[$name] $kind -AlreadyBackedUp:([bool]$LGPOPath)
 }
}
Write-Section '04  Trusted Sites - machine and user profiles'
# Step 6: machine, existing profiles (loaded or offline), and Default profile.
Step 'Step 6 Trusted Sites - all profiles' {
 $helperPath=Join-Path $PackageRoot 'Set-OracleTrustedSites.ps1'
 if(-not (Test-Path -LiteralPath $helperPath -PathType Leaf)){throw "Missing Trusted Sites helper: $helperPath"}
 $argsList=@('-NoProfile','-NonInteractive','-File',('"{0}"' -f $helperPath),'-Mode','Apply','-TrustedDomain',$TrustedDomain)
 $argsList+=@('-ColorMode',$script:ChildColorMode)
 if($UserSid){$argsList+=@('-UserSid',$UserSid)}
 $process=Start-Process (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $argsList -Wait -PassThru -NoNewWindow
 if($process.ExitCode -eq 1){throw 'Trusted Sites failed for one or more profiles; see output above.'}
 elseif($process.ExitCode -ne 0){Report REVIEW 'Step 6' 'One or more profiles could not be verified; see output above.'}
 else{Report PASS 'Step 6' 'All targeted profiles and applicable machine/default settings verified.'}
}
Write-Section '05  Java runtime (x86)'
# Supplied Java6 x86. No install or reboot forced if exact version exists.
Step 'Java 6 Update 45 x86' {
 if(Check-Java){Report PASS 'Java 6u45 x86' 'Already registered and java.exe present';return}
 $p=Start-Process -FilePath $jre -ArgumentList '/s IEXPLORER=1 REBOOT=Suppress' -Wait -PassThru
 if($p.ExitCode -in @(3010,1641)){$script:Reboot=$true}
 elseif($p.ExitCode -ne 0){throw "Java installer exit $($p.ExitCode)"}
 if(Check-Java){Report PASS 'Java 6u45 x86' "Installed; exit $($p.ExitCode)"}
 elseif($p.ExitCode -in @(3010,1641)){Report PENDING 'Java' 'Recheck after reboot'}
 else{throw "Installer exit $($p.ExitCode) but x86 registry/binary missing"}
}
Write-Section '06  Windows SMB features'
# Screenshot shows SMB1 and SMB Direct. Client + parent by default.
Step 'SMB1 Client' {Enable-CheckedFeature 'SMB1Protocol-Client'}
Step 'SMB1 parent' {
 $state=[string](Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol').State
 if($state -eq 'Enabled'){Report PASS 'SMB1Protocol' $state}
 elseif($state -eq 'EnablePending'){$script:Reboot=$true;Report PENDING 'SMB1Protocol' $state}
 else{throw "Parent not enabled after client installation: $state"}
}
Step 'SMB Direct' {Enable-CheckedFeature 'SMBDirect'}
Step 'SMB1 server' {
 if($EnableSmb1Server){Enable-CheckedFeature 'SMB1Protocol-Server'}
 else{$f=Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol-Server';Report INFO 'SMB1 server' "Left unchanged ($($f.State)); only opt in if separately required."}
}
Write-Section 'DEPLOYMENT SUMMARY'
Write-CountSummary $script:Counts
Write-Display '  Counts are deployment check rows; detailed profile counts are shown above.'
Write-Display ("  Reboot required : {0}" -f $script:Reboot)
Write-Display ("  Backup location : {0}" -f $backup)
$lm.Dispose();$lm32.Dispose();$hku.Dispose()
if($script:Fail){Write-Display '  RESULT: FAILED (exit 1) - correct failed checks and rerun.' -Color Red;exit 1}
if($script:Review){Write-Display '  RESULT: REVIEW REQUIRED (exit 2) - resolve review items before acceptance.' -Color Yellow;exit 2}
if($script:Reboot){Write-Display '  RESULT: REBOOT REQUIRED (exit 3010) - reboot and rerun the audit.' -Color Yellow;exit 3010}
Write-Display '  RESULT: CONFIGURATION APPLIED (exit 0)' -Color Green
Write-Display '  Acceptance: restart Edge normally; confirm edge://policy,'
Write-Display '              edge://compat/enterprise, edge://compat/iediagnostic'
Write-Display '              and successful Oracle launch as the intended user.'
Write-Display '  No forced Edge or Windows restart.'
exit 0
