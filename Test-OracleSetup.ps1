#requires -Version 5.1
<#
.SYNOPSIS
Read-only Oracle setup audit for Windows 11.
Sources: approved Enterprise Mode site list, ADMX/ADML and JRE 6u45 x86.
Run as administrator or Datto SYSTEM (64-bit Windows PowerShell recommended).
Default checks all machine, existing and future local profile settings; optional -UserSid.
Offline profile hives are temporarily mounted to inspect Trusted Sites; no settings written.
-ConfigurationOnly ignores MANUAL checks for exit status, not in output.
Exit 0 = passed applicable configuration; 1 = FAIL; 2 = REVIEW or MANUAL outstanding.
No policy, registry, Java, Windows feature, browser or network changes.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^S-1-\d+(-\d+)+$')][string]$UserSid,
    [ValidateSet('Auto','Always','Never')][string]$ColorMode='Auto',
    [switch]$ConfigurationOnly,
    [switch]$Detailed,
    # Retained for compatibility: Trusted Sites is always checked.
    [switch]$CheckTrustedSitesOnDomainJoined
)
$ErrorActionPreference = 'Stop'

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

if ($env:OS -ne 'Windows_NT') { Write-Display 'ERROR: This audit must run on Windows.' -Color Red; exit 2 }
try {
$configPath=Join-Path $PSScriptRoot 'deployment.local.json'
if(-not (Test-Path -LiteralPath $configPath -PathType Leaf)){throw 'Missing deployment.local.json. Copy deployment.example.json and supply your deployment values.'}
$config=Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$TrustedDomain=[string]$config.TrustedDomain
if($TrustedDomain -notmatch '^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$' -or $TrustedDomain -eq 'example.invalid'){throw 'Set TrustedDomain to your approved DNS domain.'}
if([string]$config.SiteListSHA256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'Set the approved sites.xml SHA256 in deployment.local.json.'}
$expectedSites=@($config.ExpectedSites)
if(-not $expectedSites.Count -or @($expectedSites|Where-Object{$_ -isnot [string] -or -not $_ -or $_ -match 'example\.invalid'}).Count -or @($expectedSites|Select-Object -Unique).Count -ne $expectedSites.Count){throw 'Supply unique ExpectedSites from the approved XML.'}
} catch {Write-Display ('[FAIL] Configuration: '+$_.Exception.Message);exit 1}
$script:Results = New-Object 'System.Collections.Generic.List[object]'
$view = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Default }
$lm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
$users = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users,$view)
$lm32 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry32)
$win = $env:windir
$nativeSystem = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Join-Path $win 'Sysnative' } else { Join-Path $win 'System32' }
function Add-Result {
    param([string]$Id,[string]$Check,[ValidateSet('PASS','FAIL','REVIEW','SKIP','INFO','MANUAL')][string]$Status,[string]$Expected,[string]$Actual,[string]$Details='')
    $script:Results.Add([pscustomobject]@{ID=$Id;Check=$Check;Status=$Status;Expected=$Expected;Actual=$Actual;Details=$Details})
    Write-StatusLine $Status ("{0,-7} {1}" -f $Id,$Check)
    Write-Display ("             Actual   : {0}" -f $Actual)
    if ($Detailed -or $Status -ne 'PASS') {
        Write-Display ("             Expected : {0}" -f $Expected)
        if ($Details) { Write-Display ("             Details  : {0}" -f $Details) }
    }
}
function Read-Reg {
    param([Microsoft.Win32.RegistryKey]$Root,[string]$Path,[string]$Name)
    $k = $Root.OpenSubKey($Path,$false)
    if ($null -eq $k) { return [pscustomobject]@{Exists=$false;Value=$null;Kind='missing'} }
    try {
        if ($k.GetValueNames() -notcontains $Name) { return [pscustomobject]@{Exists=$false;Value=$null;Kind='missing'} }
        [pscustomobject]@{Exists=$true;Value=$k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);Kind=[string]$k.GetValueKind($Name)}
    } finally { $k.Dispose() }
}
function Format-Reg($v) { if ($v.Exists) { "$($v.Value) [$($v.Kind)]" } else { '<missing>' } }
function Compare-Reg {
    param([string]$Id,[string]$Check,[string]$Path,[string]$Name,$Expected,[string]$Kind)
    try {
        $v = Read-Reg $lm $Path $Name
        $ok = $v.Exists -and $v.Kind -eq $Kind -and $v.Value -eq $Expected
        Add-Result $Id $Check $(if ($ok) {'PASS'} else {'FAIL'}) "$Expected [$Kind]" (Format-Reg $v) "HKLM:\$Path\$Name (native registry view)"
    } catch { Add-Result $Id $Check REVIEW "$Expected [$Kind]" $_.Exception.Message "Unable to read registry." }
}
function Get-SafeXml([string]$Path) {
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $r = [System.Xml.XmlReader]::Create($Path,$settings)
    try { $d=New-Object System.Xml.XmlDocument; $d.XmlResolver=$null; $d.Load($r); return ,$d } finally { $r.Dispose() }
}
Write-Section 'ORACLE WORKSTATION | VALIDATION'
Write-Display ('ORACLE SETUP VALIDATION | ' + $env:COMPUTERNAME + ' | ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
Write-Section '01  Workstation and execution context'
$os = $null; $cs = $null
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $ok = [int]$os.BuildNumber -ge 22000 -and $os.ProductType -eq 1
    Add-Result '0.1' 'Windows 11 workstation' $(if($ok){'PASS'}else{'FAIL'}) 'Client OS build >=22000' "$($os.Caption), build $($os.BuildNumber), $($os.OSArchitecture)"
} catch { Add-Result '0.1' 'Windows 11 workstation' REVIEW 'Windows 11' $_.Exception.Message }
try {
    $cs = Get-CimInstance Win32_ComputerSystem
    Add-Result '0.2' 'Domain membership / console user' INFO 'Trusted Sites required regardless of domain membership' "PartOfDomain=$($cs.PartOfDomain); Domain=$($cs.Domain); Console=$($cs.UserName)"
} catch { Add-Result '0.2' 'Domain membership / console user' REVIEW 'CIM domain/user information' $_.Exception.Message }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add-Result '0.3' 'Audit context' INFO 'Elevated 64-bit PowerShell preferred' "$($identity.Name); elevated=$admin; PowerShell=$($PSVersionTable.PSVersion); 64bit process=$([Environment]::Is64BitProcess)"
Write-Section '02  Edge administrative templates'
# Step 1: validate exact files, XML type and supplied hash. A valid newer template
# can legitimately differ; mark REVIEW rather than overwrite it.
$templates = @(
    @('1.1','msedge.admx','72f74f5425d90603992d1c67395db86973e78319cda1997552d4899c4cca4c75','policyDefinitions'),
    @('1.2','msedgeupdate.admx','fbc99747e102ac7ec323897d02bb600c57ae22db9eda90e989e0f975a5e08e58','policyDefinitions'),
    @('1.3','en-US\msedge.adml','bfc2932696d9ff9001863864b6e373ad7159ba557129923b5aa50ad4f4302c1b','policyDefinitionResources'),
    @('1.4','en-US\msedgeupdate.adml','0db5f58c4ab01b45627a18b995f46500fad633d5d58a9087e177f31f9aa8d4c4','policyDefinitionResources')
)
$edgePolicies = @(
    @('2','Configure Internet Explorer integration','InternetExplorerIntegrationLevel',1,'DWord'),
    @('3.1','Configure Enterprise Mode Site List','InternetExplorerIntegrationSiteList','file:///C:/sites.xml','String'),
    @('4','Local IE mode site expiration days','InternetExplorerIntegrationLocalSiteListExpirationDays',90,'DWord'),
    @('5','Show IE mode Reload toolbar button','InternetExplorerModeToolbarButtonEnabled',1,'DWord'),
    @('7','Allow unconfigured sites to reload in IE mode','InternetExplorerIntegrationReloadInIEModeAllowed',1,'DWord')
)
foreach($t in $templates) {
    $path = Join-Path (Join-Path $win 'PolicyDefinitions') $t[1]
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Add-Result $t[0] "Template $($t[1])" FAIL $path 'Missing'; continue }
        $doc = Get-SafeXml $path
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $rootOk = $doc.DocumentElement.LocalName -eq $t[3]
        $missing = @()
        if ($t[1] -eq 'msedge.admx') {
            foreach($p in $edgePolicies) { if (-not $doc.SelectSingleNode("//*[local-name()='policy' and @name='$($p[2])']")) {$missing += $p[2]} }
        }
        if ($t[1] -eq 'en-US\msedge.adml') {
            foreach($p in $edgePolicies) { if (-not $doc.SelectSingleNode("//*[local-name()='string' and @id='$($p[2])']")) {$missing += $p[2]} }
        }
        $status = if (-not $rootOk -or $missing.Count) {'FAIL'} elseif ($hash -ne $t[2]) {'REVIEW'} else {'PASS'}
        Add-Result $t[0] "Template $($t[1])" $status "$path; valid XML; package SHA256 $($t[2])" "SHA256 $hash; XML=$($doc.DocumentElement.LocalName)" $(if($missing.Count){"Required policy definitions/resources missing: $($missing -join ', ')"}elseif($hash -ne $t[2]){'Hash differs from supplied package; verify newer compatible template pair, do not automatically downgrade.'}else{'Exact supplied file.'})
    } catch { Add-Result $t[0] "Template $($t[1])" FAIL $path $_.Exception.Message }
}
Add-Result '1.5' 'Local Group Policy editor' $(if(Test-Path (Join-Path $nativeSystem 'gpedit.msc')){'PASS'}else{'FAIL'}) 'gpedit.msc available' (Join-Path $nativeSystem 'gpedit.msc')
Write-Section '03  Microsoft Edge IE-mode policies'
$edgeKey = 'SOFTWARE\Policies\Microsoft\Edge'
foreach($p in $edgePolicies) { Compare-Reg $p[0] $p[1] $edgeKey $p[2] $p[3] $p[4] }
try {
    $cloud = Read-Reg $lm $edgeKey 'InternetExplorerIntegrationCloudSiteList'
    Add-Result '3.2' 'Cloud site list override' $(if($cloud.Exists -and [string]$cloud.Value -ne ''){'REVIEW'}else{'PASS'}) 'No conflicting cloud list policy' (Format-Reg $cloud) 'Cloud list takes precedence if configured. Confirm actual list in Edge.'
} catch { Add-Result '3.2' 'Cloud site list override' REVIEW 'No cloud override' $_.Exception.Message }
# Local GPO origin is not assumed from registry values; direct Datto registry
# deployment can pass the effective registry checks without writing Registry.pol.
$polPath=Join-Path $nativeSystem 'GroupPolicy\Machine\Registry.pol'
Add-Result 'GPO' 'Local policy file (source evidence)' INFO 'Effective registry values audited separately' $(if(Test-Path -LiteralPath $polPath){"Present: $polPath"}else{"Not present: $polPath"}) 'Presence alone does not establish local GPO contents. Datto registry deployment need not create Registry.pol.'
Write-Section '04  Enterprise Mode site list'
# Step 3: supplied site list, version and all required site/compatibility pairs.

$siteFile = 'C:\sites.xml'
$siteDoc = $null
try {
    if (-not (Test-Path -LiteralPath $siteFile -PathType Leaf)) { throw "File not found: $siteFile" }
    $siteDoc = Get-SafeXml $siteFile
    if ($siteDoc.DocumentElement.Name -ne 'site-list') { throw 'Root is not site-list' }
    $v = $siteDoc.DocumentElement.GetAttribute('version')
    $number = 0
    $valid = [int]::TryParse($v,[ref]$number) -and $number -ge 7
    Add-Result '3.3' 'Enterprise site-list XML' $(if($valid){'PASS'}else{'FAIL'}) 'C:\sites.xml, valid site-list XML, version >=7' "Version $v; $(@($siteDoc.SelectNodes('/site-list/site')).Count) entries" "SHA256: $((Get-FileHash -LiteralPath $siteFile -Algorithm SHA256).Hash)"
} catch { Add-Result '3.3' 'Enterprise site-list XML' FAIL 'Readable sites.xml' $_.Exception.Message }
$i = 0
foreach($url in $expectedSites) {
    $i++
    if ($null -eq $siteDoc) { Add-Result "3.4.$i" "Site: $url" FAIL 'IE8Enterprise / IE11' 'XML unavailable'; continue }
    $matches = @($siteDoc.SelectNodes('/site-list/site') | Where-Object { $_.GetAttribute('url') -ieq $url })
    $good = $matches.Count -eq 1 -and [string]$matches[0].'compat-mode' -eq 'IE8Enterprise' -and [string]$matches[0].'open-in' -eq 'IE11'
    $actual = if($matches.Count){($matches|ForEach-Object{"compat=$($_.'compat-mode'); open-in=$($_.'open-in')"}) -join ' | '}else{'Missing'}
    Add-Result "3.4.$i" "Site: $url" $(if($good){'PASS'}else{'FAIL'}) 'One exact entry; compat=IE8Enterprise; open-in=IE11' $actual
}
if($siteDoc) {
    $extra=@($siteDoc.SelectNodes('/site-list/site')|Where-Object{$expectedSites -notcontains $_.GetAttribute('url')})
    if($extra.Count){Add-Result '3.5' 'Additional site-list entries' REVIEW 'Only approved entries, or separately approved additions' (($extra|ForEach-Object{$_.GetAttribute('url')}) -join '; ')}
}
Write-Section '05  Trusted Sites - machine and user profiles'
# Step 6: inspect computer, existing profiles and Default profile.
# The helper temporarily mounts offline hives in Audit mode, writes no values,
# and unloads only its own temporary mounts.
try{
 $helperPath=Join-Path $PSScriptRoot 'Set-OracleTrustedSites.ps1'
 if(-not (Test-Path -LiteralPath $helperPath -PathType Leaf)){throw "Missing helper $helperPath"}
 if((Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash -ine "27f2dda9e4c7c37e0831d41f5986519dc23465f948a47cc27e1bcc89f7ed15db"){throw 'Trusted Sites helper hash mismatch'}
 $argsList=@('-NoProfile','-NonInteractive','-File',('"{0}"' -f $helperPath),'-Mode','Audit','-TrustedDomain',$TrustedDomain)
 $argsList+=@('-ColorMode',$script:ChildColorMode)
 if($UserSid){$argsList+=@('-UserSid',$UserSid)}
 $process=Start-Process (Join-Path $nativeSystem 'WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $argsList -Wait -PassThru -NoNewWindow
 $status=if($process.ExitCode -eq 0){'PASS'}elseif($process.ExitCode -eq 1){'FAIL'}else{'REVIEW'}
 Add-Result '6' 'Trusted Sites and HTTPS requirement across profiles' $status 'Machine, every existing user, Default template (unless specific SID supplied)' "Helper exit $($process.ExitCode); per-profile evidence above"
 Add-Result '6.4' 'Effective Trusted Sites in actual user session' MANUAL 'Internet Options: wildcard present and HTTPS required unchecked' 'Confirm actual user and browser; domain policies may override.'
}catch{Add-Result '6' 'Trusted Sites all profiles' REVIEW 'Successful per-profile audit' $_.Exception.Message}
Write-Section '06  Java runtime (x86)'
# Check the supplied 32-bit Java installation without executing the old runtime.
$javaVersion='1.6.0_45'
$javaKey="SOFTWARE\JavaSoft\Java Runtime Environment\$javaVersion"
try {
    $j=Read-Reg $lm32 $javaKey 'JavaHome'
    $javaHome=if($j.Exists){[string]$j.Value}else{''}
    Add-Result '8.1' 'JRE 6 Update 45 x86 registration' $(if($j.Exists -and $javaHome){'PASS'}else{'FAIL'}) "32-bit JavaSoft Runtime Environment\$javaVersion JavaHome" (Format-Reg $j)
    $jexe=if($javaHome){Join-Path $javaHome 'bin\java.exe'}else{''}
    if($jexe -and (Test-Path -LiteralPath $jexe -PathType Leaf)){
        $ver=(Get-Item -LiteralPath $jexe).VersionInfo
        $stream=[IO.File]::OpenRead($jexe);$reader=New-Object IO.BinaryReader($stream)
        try {
            $stream.Position=0x3c;$off=$reader.ReadInt32();$stream.Position=$off
            if($reader.ReadUInt32() -ne 0x4550){throw 'Invalid PE header'}
            $machine=$reader.ReadUInt16()
        } finally {$reader.Dispose();$stream.Dispose()}
        $vOk=("$($ver.FileVersion) $($ver.ProductVersion)" -match '6\.0\.45|1\.6\.0[_\.\-]45|6\.0\.450|6\.0\.45[0-9]*')
        $st=if($machine -ne 0x14c){'FAIL'}elseif($vOk){'PASS'}else{'REVIEW'}
        Add-Result '8.2' 'Java binary and architecture' $st 'Java 6 update 45, x86 (PE machine 0x014C)' "$jexe; FileVersion=$($ver.FileVersion); ProductVersion=$($ver.ProductVersion); Machine=0x$('{0:X4}' -f $machine)"
    }else{Add-Result '8.2' 'Java binary and architecture' FAIL 'Installed x86 java.exe' 'Not found'}
    $cur=Read-Reg $lm32 'SOFTWARE\JavaSoft\Java Runtime Environment' 'CurrentVersion'
    Add-Result '8.3' '32-bit Java current runtime' INFO 'Report active registry selection' (Format-Reg $cur)
    $uninstall=$lm32.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    $installed=@()
    if($uninstall){try{foreach($n in $uninstall.GetSubKeyNames()){
        $k=$uninstall.OpenSubKey($n);if($k){try{if([string]$k.GetValue('DisplayName') -match 'Java.*6 Update 45'){$installed+=("$($k.GetValue('DisplayName')) ($($k.GetValue('DisplayVersion')))")}}finally{$k.Dispose()}}
    }}finally{$uninstall.Dispose()}}
    Add-Result '8.4' 'Java installed-program registration' $(if($installed.Count){'PASS'}else{'REVIEW'}) 'Java(TM) 6 Update 45 (x86)' $(if($installed.Count){$installed -join '; '}else{'No matching 32-bit uninstall record'})
} catch { Add-Result '8' 'Java installation' REVIEW 'JRE 6u45 x86 registered and installed' $_.Exception.Message }
Write-Section '07  Windows SMB features'
# GPEDIT updates.docx screenshot highlights SMB1 parent; SMB Direct also checked.
# Other visible features were not highlighted instructions. Do not alter them.
try {
    $features=Get-WindowsOptionalFeature -Online -ErrorAction Stop
    foreach($item in @(@('9.1','SMB1Protocol','SMB 1.0/CIFS File Sharing Support','required'),@('9.2','SMB1Protocol-Client','SMB1 client','required'),@('9.3','SMB1Protocol-Server','SMB1 server','info'),@('9.4','SMB1Protocol-Deprecation','SMB1 automatic removal','info'),@('9.5','SMBDirect','SMB Direct (checked in screenshot)','required'))){
        $f=@($features|Where-Object{$_.FeatureName -eq $item[1]})
        $state=if($f.Count){[string]$f[0].State}else{'Not listed'}
        $st=if($item[3] -eq 'info'){'INFO'}elseif($state -eq 'Enabled'){'PASS'}elseif($state -match 'Pending'){'REVIEW'}else{'FAIL'}
        Add-Result $item[0] $item[2] $st $(if($item[3] -eq 'info'){'Report only; requirement not stated separately'}else{'Enabled'}) "$($item[1]): $state"
    }
} catch { Add-Result '9' 'Windows optional features' REVIEW 'SMB1Protocol / SMB1Protocol-Client / SMBDirect' $_.Exception.Message 'Run elevated, preferably 64-bit Windows PowerShell.' }
Write-Section '08  Browser and application acceptance'
# Edge installation and user-visible diagnostics.
$edgeCandidates=@()
foreach($base in @([Environment]::GetEnvironmentVariable('ProgramFiles(x86)'),[Environment]::GetEnvironmentVariable('ProgramW6432'),$env:ProgramFiles)){
    if($base){$edgeCandidates+=Join-Path $base 'Microsoft\Edge\Application\msedge.exe'}
}
$edgePath=@($edgeCandidates|Select-Object -Unique|Where-Object{Test-Path -LiteralPath $_ -PathType Leaf}|Select-Object -First 1)
if($edgePath.Count){Add-Result '10.1' 'Microsoft Edge installation' PASS 'msedge.exe exists' "$($edgePath[0]); version=$((Get-Item $edgePath[0]).VersionInfo.ProductVersion)"}
else{Add-Result '10.1' 'Microsoft Edge installation' REVIEW 'Machine-installed msedge.exe' 'Not found in standard locations'}
Add-Result '10.2' 'Edge restart after policy changes' MANUAL 'Restart Edge in intended user session' 'Not provable from registry or file timestamps' 'No browser processes were restarted.'
Add-Result '10.3' 'Enterprise Mode Site List loaded in Edge' MANUAL 'edge://compat/enterprise: version >=7; all approved URLs listed with correct engine' 'Disk XML and registry audited; browser loading not proven' 'Confirm in actual user browser.'
Add-Result '10.4' 'IE mode diagnostics / actual Oracle launch' MANUAL 'edge://compat/iediagnostic and successful intended Oracle session in IE mode' 'Interactive verification required' 'No network requests, logins or legacy executables launched.'
Write-Display ''
Write-Display 'SECURITY NOTE: Java 6u45 and SMBv1 are legacy high-risk dependencies. Audit only; no changes performed. Do not enable SMB1 server solely to satisfy a screenshot.' -Color Yellow
Write-Section 'AUDIT SUMMARY'
$counts=@{}
foreach($status in @('PASS','FAIL','REVIEW','MANUAL','SKIP','INFO')) { $counts[$status]=@($script:Results|Where-Object{$_.Status -eq $status}).Count }
Write-CountSummary ([ordered]@{PASS=$counts.PASS;FAIL=$counts.FAIL;REVIEW=$counts.REVIEW;MANUAL=$counts.MANUAL;SKIP=$counts.SKIP;INFO=$counts.INFO})
Write-Display '  Counts are audit checks; detailed profile counts are shown above.'
$fail=@($script:Results|Where-Object{$_.Status -eq 'FAIL'})
$review=@($script:Results|Where-Object{$_.Status -eq 'REVIEW'})
$manual=@($script:Results|Where-Object{$_.Status -eq 'MANUAL'})
Write-Display "  Outstanding checks:"
foreach($row in @($script:Results|Where-Object{$_.Status -in @('FAIL','REVIEW','MANUAL')})){Write-StatusLine $row.Status ("{0} {1}" -f $row.ID,$row.Check) "    "}
$lm.Dispose();$lm32.Dispose();$users.Dispose()
if($fail.Count){Write-Display '  RESULT: CONFIGURATION FAILED (exit 1)' -Color Red;exit 1}
if($review.Count -or ($manual.Count -and -not $ConfigurationOnly)){Write-Display '  RESULT: VERIFICATION INCOMPLETE (exit 2)' -Color Yellow;exit 2}
Write-Display '  RESULT: CONFIGURATION PASSED (exit 0); manual browser/user checks are still required for full deployment acceptance.' -Color Green
exit 0
