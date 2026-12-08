# SODE lab: prepare a clean Windows 11 machine to record the benign baseline.
#
# Run inside the baseline virtual machine, in Terminal (Admin):
#   powershell -ExecutionPolicy Bypass -File C:\sode\Setup-Baseline.ps1
#
# What it does:
#   1. Applies the Sysmon configuration in sysmon-baseline.xml (same folder).
#   2. Enlarges four event logs so that several days of activity fit.
#   3. Turns on process-creation auditing, with command lines, in the Security log.
#   4. Turns on PowerShell script-block and module logging.
#   5. Stops the machine from going to sleep.
#   6. Prints a summary to check.
#
# It changes logging settings only. It installs nothing and downloads nothing.
# The built-in Sysmon feature must already be enabled (sysmon -i).

$ErrorActionPreference = "Stop"

function Step($text) {
    Write-Host ""
    Write-Host ("== " + $text)
}

function Stop-Setup($text) {
    Write-Host ""
    Write-Host ("STOPPED: " + $text)
    exit 1
}

function Set-DWord($path, $name, $value) {
    if (-not (Test-Path $path)) {
        New-Item -Path $path -Force | Out-Null
    }
    New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null
}

# Must be an administrator
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Setup "this window is not running as administrator. Open Terminal (Admin) and run the command again."
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$config = Join-Path $here "sysmon-baseline.xml"
if (-not (Test-Path $config)) {
    Stop-Setup "sysmon-baseline.xml is not in the same folder as this script."
}

Step "1 of 6: Sysmon configuration"
& sysmon -c $config
if ($LASTEXITCODE -ne 0) {
    Stop-Setup "Sysmon did not accept the configuration. Nothing else was changed."
}

Step "2 of 6: larger event logs"
$logs = @(
    @("Microsoft-Windows-Sysmon/Operational", 1073741824),
    @("Security", 1073741824),
    @("Microsoft-Windows-PowerShell/Operational", 268435456),
    @("Windows PowerShell", 268435456)
)
foreach ($log in $logs) {
    & wevtutil sl $log[0] ("/ms:" + $log[1])
    if ($LASTEXITCODE -ne 0) {
        Stop-Setup ("could not resize the log " + $log[0])
    }
    Write-Host ("  " + $log[0] + " -> " + [int]($log[1] / 1048576) + " MB")
}

Step "3 of 6: process-creation auditing with command lines"
& cmd /c 'auditpol /set /subcategory:"Process Creation" /success:enable'
if ($LASTEXITCODE -ne 0) {
    Stop-Setup "could not turn on process-creation auditing."
}
Set-DWord "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled" 1
Write-Host "  command lines will be included in Security event 4688"

Step "4 of 6: PowerShell logging"
Set-DWord "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging" 1
Set-DWord "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" "EnableModuleLogging" 1
& reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" /v "*" /t REG_SZ /d "*" /f | Out-Null
if ($LASTEXITCODE -ne 0) {
    Stop-Setup "could not turn on PowerShell module logging."
}
Write-Host "  script-block logging (event 4104) and module logging (event 4103) are on"

Step "5 of 6: no sleep while plugged in"
& powercfg /change standby-timeout-ac 0
& powercfg /change hibernate-timeout-ac 0
Write-Host "  sleep and hibernate timers set to never"

Step "6 of 6: summary"
Write-Host ("  computer name : " + $env:COMPUTERNAME)
Write-Host ("  user          : " + $env:USERNAME)
foreach ($log in $logs) {
    $info = Get-WinEvent -ListLog $log[0]
    Write-Host ("  log           : " + $info.LogName + "  max " + [int]($info.MaximumSizeInBytes / 1048576) + " MB, " + $info.RecordCount + " records so far")
}
& cmd /c 'auditpol /get /subcategory:"Process Creation"'

Write-Host ""
Write-Host "SETUP COMPLETE"
