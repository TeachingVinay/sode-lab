# SODE lab: export the baseline recording from the virtual machine.
#
# Run inside the baseline virtual machine, in Terminal (Admin):
#   powershell -ExecutionPolicy Bypass -File C:\sode\Export-Baseline.ps1
#
# What it does:
#   1. Copies four event logs (Sysmon, Security and the two PowerShell logs)
#      into .evtx files, with Windows' own tool "wevtutil".
#   2. Packs the four files into one zip file next to the folder.
#
# It only copies the logs. It clears nothing and changes no settings.
# The .evtx files are then turned into the lab's dataset on another computer,
# with evtx2json.py and make_dataset.py (same folder).
#
# Why "wevtutil" and not PowerShell's Get-WinEvent:
#   The first version of this script read every event with PowerShell and
#   wrote it out as JSON. PowerShell module logging is switched on in the
#   baseline machine (Setup-Baseline.ps1 does that), so every event the script
#   read produced one new event in each PowerShell log. Within nine minutes
#   both logs had filled and started again from the front: the roughly
#   110,000 events left in each were all the exporter's own, and everything
#   those two logs had recorded before, including the administration session,
#   was overwritten. The exporter had become the loudest program in the
#   recording, and it destroyed part of what it was meant to save.
#   "wevtutil" copies the log files as they are and writes nothing into them.
#
# The published recording was exported on 18 December 2026 with the same four
# "wevtutil" commands, typed one at a time. This script holds them in one
# place; in this form it has not been run in the baseline machine.

param(
    # Folder for the .evtx files. It must not exist yet: wevtutil does not
    # overwrite a file.
    [string]$OutDir = "C:\sode\evtx-final",
    # The two PowerShell logs are exported from this moment on (UTC). In the
    # published recording everything before it in those two logs was the
    # first exporter's own noise (see above).
    [string]$PowerShellFrom = "2026-12-10T07:12:00.000Z"
)

$ErrorActionPreference = "Stop"

function Stop-Export($text) {
    Write-Host ""
    Write-Host ("STOPPED: " + $text)
    exit 1
}

if (Test-Path $OutDir) {
    Stop-Export ("the folder " + $OutDir + " exists already. Choose another one with -OutDir.")
}
New-Item -ItemType Directory -Path $OutDir | Out-Null

# Sysmon and Security are exported in full, the two PowerShell logs from the
# start time. The text after "/q:" is an event-log query (XPath).
$since = "/q:*[System[TimeCreated[@SystemTime>='" + $PowerShellFrom + "']]]"
$exports = @(
    @{ Log = "Microsoft-Windows-Sysmon/Operational";     File = "sysmon.evtx";                 Query = $null },
    @{ Log = "Security";                                 File = "security.evtx";               Query = $null },
    @{ Log = "Microsoft-Windows-PowerShell/Operational"; File = "powershell-operational.evtx"; Query = $since },
    @{ Log = "Windows PowerShell";                       File = "powershell-classic.evtx";     Query = $since }
)

foreach ($export in $exports) {
    $target = Join-Path $OutDir $export.File
    Write-Host ("exporting " + $export.Log)
    if ($export.Query) {
        & wevtutil.exe epl $export.Log $target $export.Query
    } else {
        & wevtutil.exe epl $export.Log $target
    }
    if ($LASTEXITCODE -ne 0) {
        Stop-Export ("wevtutil could not export " + $export.Log + " (exit code " + $LASTEXITCODE + "). Is this Terminal (Admin)?")
    }
}

$zip = $OutDir + ".zip"
Compress-Archive -Path (Join-Path $OutDir "*") -DestinationPath $zip -Force

Write-Host ""
Get-ChildItem $OutDir | ForEach-Object { Write-Host ("  {0,-32} {1,14:N0} bytes" -f $_.Name, $_.Length) }
Write-Host ""
Write-Host ("EXPORT COMPLETE: " + $zip)
Write-Host "Next, on another computer: evtx2json.py, then make_dataset.py."
