#requires -Version 5.1
# Exercises display-only functions without executing any Windows setup steps.
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent $PSScriptRoot
function Import-DisplayFunctions([string]$File,[string[]]$Names) {
    $tokens=$null;$errors=$null
    $ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $File),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw "Parse failed: $File"}
    foreach($name in $Names){
        $node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
        if(-not $node){throw "Missing display function $name"}
        Invoke-Expression ($node.Extent.Text -replace ("^function "+$name),("function global:"+$name))
    }
}
$names=@('Get-StatusColor','Write-Display','Write-Section','Write-StatusLine','Write-CountSummary')
Import-DisplayFunctions 'Apply-OracleSetup.ps1' ($names+@('Report'))
$script:UseColor=$false;$script:Counts=[ordered]@{PASS=0;FAIL=0;REVIEW=0;PENDING=0;INFO=0};$script:Fail=0;$script:Review=0
$plain=@(Write-Section '03  Microsoft Edge IE-mode policies';Report PASS 'IE mode' 'Already enabled';Report REVIEW 'Site list' 'Different existing file preserved';Report FAIL 'Java' 'Installer failed';Report PENDING 'SMB1' 'Reboot required';Write-CountSummary $script:Counts)
if($plain.Count -ne 13 -or $script:Counts.PASS -ne 1 -or $script:Fail -ne 1 -or $script:Review -ne 1 -or ($plain -join '' -match [regex]::Escape([string][char]27))){throw 'Plain formatting or summary counts failed'}
$script:UseColor=$true
$records=@(& {Write-Section 'Example section';Write-StatusLine PASS 'IE mode';Write-StatusLine FAIL 'Java';Write-StatusLine REVIEW 'Site list';Write-StatusLine MANUAL 'Browser launch'} 6>&1)
$seen=@($records|Where-Object{$_ -is [System.Management.Automation.InformationRecord]}|ForEach-Object{[pscustomobject]@{Message=$_.MessageData.Message;Foreground=[string]$_.MessageData.ForegroundColor;Background=[string]$_.MessageData.BackgroundColor}})
foreach($pair in @(@('PASS','Green'),@('FAIL','Red'),@('REVIEW','Yellow'),@('MANUAL','Magenta'))){
    if(-not @($seen|Where-Object{$_.Message -like ('*'+$pair[0]+'*') -and $_.Foreground -eq $pair[1]}).Count){throw "Missing color for $($pair[0])"}
}
if(-not @($seen|Where-Object{$_.Background -eq 'DarkBlue'}).Count){throw 'Blue section banner missing'}
Write-Output 'PASS: deployment display and counters.'
Import-DisplayFunctions 'Test-OracleSetup.ps1' ($names+@('Add-Result'))
$script:UseColor=$false;$script:Results=New-Object 'System.Collections.Generic.List[object]';$Detailed=$false
$pass=@(Add-Result 8.1 'Java registration' PASS 'x86' 'x86 installed' 'Exact version')
$fail=@(Add-Result 9.2 'SMB1 client' FAIL 'Enabled' 'Disabled' 'Review')
$Detailed=$true;$detail=@(Add-Result 8.2 'Java binary' PASS 'x86' 'x86' 'PE verified')
if($pass.Count -ne 2 -or $fail.Count -ne 4 -or $detail.Count -ne 4 -or $script:Results.Count -ne 3){throw 'Audit detail output incorrect'}
$script:UseColor=$true;$Detailed=$false
$res=@(& {Add-Result 10.2 'Browser restart' MANUAL 'Restart Edge' 'Not verified'} 6>&1)
if(-not @($res|Where-Object{$_ -is [System.Management.Automation.InformationRecord] -and $_.MessageData.ForegroundColor -eq 'Magenta'}).Count){throw 'Manual color missing'}
Write-Output 'PASS: audit details and manual color.'
Import-DisplayFunctions 'Set-OracleTrustedSites.ps1' ($names+@('Report'))
$script:UseColor=$false;$script:pass=0;$script:fail=0;$script:review=0
$res=@(Report PASS HKLM 'Verified';Report REVIEW 'Default' 'Cannot mount')
if($res.Count -ne 4 -or $script:pass -ne 1 -or $script:review -ne 1){throw 'Profile formatter incorrect'}
Write-Output 'PASS: profile formatter.'
