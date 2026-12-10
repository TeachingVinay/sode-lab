# SODE lab: export the baseline recording from the virtual machine.
#
# Run inside the baseline virtual machine, in Terminal (Admin):
#   powershell -ExecutionPolicy Bypass -File C:\sode\Export-Baseline.ps1
#
# What it does:
#   1. Reads four event logs (Sysmon, Security and the two PowerShell logs)
#      from the official start of the recording until now.
#   2. Writes every event as one line of JSON to C:\sode\export\baseline.json,
#      in the format the lab loader (tools/sode_replay.py) reads.
#   3. Writes a short manifest (times and counts) and copies the admin-day
#      action log next to it.
#   4. Packs the folder into C:\sode\export\baseline-export.zip.
#
# It only reads the logs. It clears nothing and changes no settings.
#
# Format of each line: the event's own data fields by name (Image,
# CommandLine, TargetUserName, ...), plus Channel, EventID, Hostname,
# TimeCreated (UTC), SourceName, and the record's housekeeping fields under
# names starting with "System." so that they cannot be confused with data.

param(
    # Official start of the recording, in the virtual machine's local time.
    [string]$Start = "2026-12-08 18:12:28",
    [string]$OutDir = "C:\sode\export"
)

$Logs = @(
    "Microsoft-Windows-Sysmon/Operational",
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell"
)

function Convert-EventXml([string]$xmlText) {
    # Turn one event's XML into a flat, ordered set of fields.
    $x = [xml]$xmlText
    $sys = $x.Event.System
    $out = [ordered]@{}

    $out["Channel"] = [string]$sys.Channel
    $eventId = $sys.EventID
    if ($eventId -is [System.Xml.XmlElement]) { $eventId = $eventId.InnerText }
    $out["EventID"] = [int]$eventId
    $out["Hostname"] = [string]$sys.Computer
    $out["TimeCreated"] = [string]$sys.TimeCreated.SystemTime
    $out["SourceName"] = [string]$sys.Provider.Name

    $out["System.EventRecordID"] = [string]$sys.EventRecordID
    if ($sys.Provider.Guid) { $out["System.ProviderGuid"] = [string]$sys.Provider.Guid }
    if ($sys.Execution) {
        $out["System.ProcessID"] = [string]$sys.Execution.ProcessID
        $out["System.ThreadID"] = [string]$sys.Execution.ThreadID
    }
    if ($sys.Security -and $sys.Security.UserID) { $out["System.UserID"] = [string]$sys.Security.UserID }
    foreach ($name in @("Version", "Level", "Task", "Opcode", "Keywords")) {
        $value = $sys.$name
        if ($null -ne $value -and "$value" -ne "") { $out["System." + $name] = [string]$value }
    }

    # The event's own data: named fields, or param1, param2, ... when unnamed.
    $position = 0
    $unnamed = @()
    $dataNodes = $x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")
    foreach ($node in $dataNodes) {
        $position++
        $name = $node.GetAttribute("Name")
        $text = $node.InnerText
        if ($name) {
            if (-not $out.Contains($name)) { $out[$name] = $text }
        } else {
            $out["param" + $position] = $text
            $unnamed += $text
        }
    }

    # A few events keep their data under UserData instead (for example
    # "the log was cleared"). Take the leaf values by element name.
    $userNodes = $x.SelectNodes("//*[local-name()='UserData']/*/*")
    foreach ($node in $userNodes) {
        if (-not $node.HasChildNodes -or $node.FirstChild.NodeType -eq [System.Xml.XmlNodeType]::Text) {
            if (-not $out.Contains($node.LocalName)) { $out[$node.LocalName] = $node.InnerText }
        }
    }

    # The classic "Windows PowerShell" log packs its details into one text
    # block of Name=Value lines. Unpack them into fields as well.
    if ($out["Channel"] -eq "Windows PowerShell" -and $unnamed.Count -gt 0) {
        $out["Data"] = ($unnamed -join "`n")
        foreach ($line in ($unnamed[-1] -split "`r?`n")) {
            $trimmed = $line.Trim()
            $cut = $trimmed.IndexOf("=")
            if ($cut -gt 0) {
                $key = $trimmed.Substring(0, $cut)
                if ($key -match '^[A-Za-z]+$' -and -not $out.Contains($key)) {
                    $out[$key] = $trimmed.Substring($cut + 1)
                }
            }
        }
    }
    return $out
}

function Export-Log([string]$logName, [DateTime]$from, [System.IO.StreamWriter]$writer) {
    $count = 0
    $filter = @{ LogName = $logName; StartTime = $from }
    Get-WinEvent -FilterHashtable $filter -Oldest -ErrorAction SilentlyContinue | ForEach-Object {
        $fields = Convert-EventXml $_.ToXml()
        $writer.WriteLine(($fields | ConvertTo-Json -Compress))
        $count++
        if ($count % 10000 -eq 0) { Write-Host ("    " + $count + " ...") }
    }
    return $count
}

# Stop here when the file is loaded only for its functions (used for testing).
if ($MyInvocation.InvocationName -eq ".") { return }

$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "STOPPED: this window is not running as administrator. Open Terminal (Admin) and run the command again."
    exit 1
}

$from = [DateTime]::Parse($Start)
$until = Get-Date
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$jsonPath = Join-Path $OutDir "baseline.json"
$manifestPath = Join-Path $OutDir "baseline-manifest.txt"
$zipPath = Join-Path $OutDir "baseline-export.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }

Write-Host ""
Write-Host ("Exporting events from " + $from.ToString("yyyy-MM-dd HH:mm:ss") + " to " + $until.ToString("yyyy-MM-dd HH:mm:ss") + " (local time)")
$manifest = @()
$manifest += "SODE baseline export"
$manifest += ("computer        : " + $env:COMPUTERNAME)
$manifest += ("from (local)    : " + $from.ToString("yyyy-MM-dd HH:mm:ss"))
$manifest += ("from (UTC)      : " + $from.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
$manifest += ("until (local)   : " + $until.ToString("yyyy-MM-dd HH:mm:ss"))
$manifest += ("until (UTC)     : " + $until.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))

$writer = New-Object System.IO.StreamWriter($jsonPath, $false, (New-Object System.Text.UTF8Encoding($false)))
$total = 0
try {
    foreach ($log in $Logs) {
        Write-Host ("  " + $log)
        $n = Export-Log $log $from $writer
        Write-Host ("    " + $n + " events")
        $manifest += ("events          : " + $n + "  " + $log)
        $total += $n
    }
} finally {
    $writer.Close()
}
$manifest += ("events in total : " + $total)
$manifest += ("file            : baseline.json, " + (Get-Item $jsonPath).Length + " bytes")
$manifest += ("sha256          : " + (Get-FileHash $jsonPath -Algorithm SHA256).Hash)
Set-Content -Path $manifestPath -Value $manifest -Encoding Ascii

$parts = @($jsonPath, $manifestPath)
if (Test-Path "C:\sode\adminday-log.csv") {
    Copy-Item "C:\sode\adminday-log.csv" (Join-Path $OutDir "adminday-log.csv") -Force
    $parts += (Join-Path $OutDir "adminday-log.csv")
}
Write-Host "  packing ..."
Compress-Archive -Path $parts -DestinationPath $zipPath -Force

Write-Host ""
Get-Content $manifestPath | ForEach-Object { Write-Host ("  " + $_) }
Write-Host ("  packed          : " + $zipPath + ", " + (Get-Item $zipPath).Length + " bytes")
Write-Host ""
Write-Host "EXPORT COMPLETE"
