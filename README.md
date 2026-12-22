# Windows 11 legacy Oracle workstation deployment

Deploy and audit a legacy Oracle client on authorized Windows 11 workstations using one elevated PowerShell entry point. Supports existing and future ordinary local profiles; no individual user login is required.

**Warning:** Java 6 Update 45 and SMBv1 are unsupported legacy technologies. Use only for a documented legacy requirement on appropriately isolated endpoints. Clearing the HTTPS requirement applies to the Trusted Sites zone, not only the specified domain. SMB1 server is not enabled unless explicitly requested.

## Prerequisites

* A 64-bit Windows PowerShell 5.1 session as Administrator or Datto SYSTEM.
* The approved site-list XML (version 7 or later; entries IE8Enterprise / IE11), named `sites.xml`.
* The approved 32-bit Java 6u45 installer `jre-6u45-windows-i586.exe` and the four matching Edge ADMX/ADML files from the original deployment package. The scripts verify the original known SHA256 values; obtain approved vendor packages separately. The client XML, installer, policy templates and private config are deliberately not in this public repository.
* Copy `deployment.example.json` to `deployment.local.json`. Set your approved trusted DNS domain, exact site-list entry URLs, and independently verified SHA256 of the approved XML. The sample is intentionally invalid until configured.
* Place the payload files beside the scripts (flat Datto attachments supported) or in the original subdirectories (see Apply script). Optional signed Microsoft LGPO.exe beside the script creates actual local GPO policy records; otherwise the script writes effective machine policy registry values.

## Deploy

```powershell
.\Apply-OracleSetup.ps1
```

The apply script calls the Trusted Sites helper automatically, backs up changed registry values/files, and does not force a restart. Different existing templates/site lists are preserved unless you explicitly opt in to replacement. Domain policy may override local settings.

## Audit

```powershell
.\Test-OracleSetup.ps1
```

Use `-Detailed` to display expected values and details even for successful checks. Default output shows every check and its observed value; failure, review, and manual checks include expected values and supporting details. Interactive PowerShell displays blue section banners and colored status labels: green PASS, red FAIL, yellow REVIEW/PENDING, magenta MANUAL, cyan INFO. The final result and counts are colored as well. Both entry points accept `-ColorMode Auto` (default), `-ColorMode Always` (force host colors), or `-ColorMode Never` (plain success-stream output for Datto or piping/redirecting). Set `NO_COLOR` to suppress Auto colors. The Trusted Sites helper automatically follows the parent mode. No ANSI control codes are introduced into plain output.

The audit does not change settings; it temporarily mounts offline user registry hives and unloads its own mounts. Confirm the effective site list and policy in Edge after a normal restart and test the application in the intended user's browser.

Exit codes: apply 0 = config applied, 1 = failure, 2 = review, 3010 = reboot required. Audit 0 = pass, 1 = fail, 2 = review or manual acceptance outstanding. The `-ConfigurationOnly` audit switch excludes manual checks from the exit status.

## Validation status

Derived from a machine configuration pilot. Public configuration extraction and syntax checks do not establish successful Windows execution. Test the full deployment and the application on an authorized workstation before rollout.
