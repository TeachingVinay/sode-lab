# SODE lab: one session of ordinary, harmless IT-administration work.
#
# Run once inside the baseline virtual machine, in Terminal (Admin):
#   powershell -ExecutionPolicy Bypass -File C:\sode\Invoke-AdminDay.ps1
#
# Why: detection rules are often written around commands that attackers use,
# and administrators use the very same commands every day. This script does a
# normal administrator's work (inventory, a temporary account, a scheduled
# task, a software install, a few scripts) so that the baseline recording
# contains honest look-alikes. Every action is legitimate. Nothing here is an
# attack tool, and everything temporary is removed again at the end.
#
# What stays behind: 7-Zip (installed from its official GitHub release) and
# the work files in C:\sode\adminday. The list of what was done, with times,
# is written to C:\sode\adminday-log.csv. That file is the answer key: every
# event inside those time windows is known to be benign.
#
# It takes about six minutes. Leave the window alone until it says
# ADMIN DAY COMPLETE.

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$work = "C:\sode\adminday"
$logFile = "C:\sode\adminday-log.csv"
$readmeUrl = "https://raw.githubusercontent.com/TeachingVinay/sode-lab/main/README.md"
$zipUrl = "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.msi"
$zipHash = "6DC822569E777D9A3ECD5FFCBC22B55600AF87E6C5D9810A64E8566CF5A4AF9F"
$sevenZip = "C:\Program Files\7-Zip\7z.exe"
$script:done = 0
$script:failed = 0

function UtcNow {
    return [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

function Act($id, $title, [scriptblock]$body) {
    $start = UtcNow
    Write-Host ("[" + $id + "] " + $title)
    $result = "ok"
    try {
        & $body
    } catch {
        $result = "failed"
        Write-Host ("      did not complete: " + $_.Exception.Message)
    }
    if ($result -eq "ok") { $script:done++ } else { $script:failed++ }
    Start-Sleep -Seconds 4
    Add-Content -Path $logFile -Encoding Ascii -Value ($id + ',"' + $title + '",' + $start + "," + (UtcNow) + "," + $result)
}

# Must be an administrator
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "STOPPED: this window is not running as administrator. Open Terminal (Admin) and run the command again."
    exit 1
}

New-Item -ItemType Directory -Path $work -Force | Out-Null
Set-Content -Path $logFile -Encoding Ascii -Value "id,title,start_utc,end_utc,result"
Write-Host ""
Write-Host ("Admin day started " + (UtcNow) + " (UTC)")
Write-Host ""

Act "A01" "Identify the machine and the signed-in account" {
    & whoami /all | Out-Null
    & hostname | Out-Null
    & systeminfo | Out-Null
}

Act "A02" "Check the network configuration" {
    & ipconfig /all | Out-Null
    & route print | Out-Null
    & arp -a | Out-Null
    & netstat -ano | Out-Null
    & nslookup github.com 2>$null | Out-Null
    Test-NetConnection github.com -Port 443 -WarningAction SilentlyContinue | Out-Null
}

Act "A03" "List local accounts, groups and password policy" {
    & net user | Out-Null
    & net localgroup administrators | Out-Null
    & net accounts | Out-Null
}

Act "A04" "List running programs, services and drivers" {
    & tasklist /svc | Out-Null
    & sc.exe query type= service state= all | Out-Null
    & driverquery | Out-Null
    Get-Process | Out-Null
    Get-Service | Out-Null
}

Act "A05" "List shared folders and connections" {
    & net share | Out-Null
    & net use | Out-Null
    & net session 2>$null | Out-Null
}

Act "A06" "Review the event log and audit settings" {
    & wevtutil el | Out-Null
    & wevtutil gl Security | Out-Null
    & auditpol /get /category:* | Out-Null
}

Act "A07" "Check disks, restore points and boot settings" {
    & vssadmin list shadows | Out-Null
    & bcdedit /enum | Out-Null
    & fsutil fsinfo drives | Out-Null
    Get-Volume | Out-Null
}

Act "A08" "Read the start-up entries in the registry" {
    & reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" | Out-Null
    & reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" 2>$null | Out-Null
    & reg query "HKLM\SYSTEM\CurrentControlSet\Services\Spooler" | Out-Null
}

Act "A09" "Create a temporary local account, then remove it" {
    # Fourteen characters at most: "net user" stops and asks a question for longer passwords.
    $secret = "Sd!" + [guid]::NewGuid().ToString("N").Substring(0, 8) + "aA1"
    & net user sode.temp $secret /add /comment:"SODE baseline temporary account" | Out-Null
    & net user sode.temp | Out-Null
    & net user sode.temp /delete | Out-Null
}

Act "A10" "Create a scheduled task, run it, then remove it" {
    & cmd /c 'schtasks /create /tn "SODE Inventory" /tr "cmd.exe /c echo inventory > C:\sode\adminday\inventory.txt" /sc daily /st 09:00 /ru SYSTEM /f' | Out-Null
    & cmd /c 'schtasks /run /tn "SODE Inventory"' | Out-Null
    Start-Sleep -Seconds 3
    & cmd /c 'schtasks /query /tn "SODE Inventory" /v /fo list' | Out-Null
    & cmd /c 'schtasks /delete /tn "SODE Inventory" /f' | Out-Null
}

Act "A11" "Register a Windows service, inspect it, then remove it" {
    & sc.exe create SodeDemoSvc binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand DisplayName= "SODE demo service" | Out-Null
    & sc.exe qc SodeDemoSvc | Out-Null
    & sc.exe delete SodeDemoSvc | Out-Null
}

Act "A12" "Add a firewall rule, show it, then remove it" {
    & cmd /c 'netsh advfirewall firewall add rule name="SODE demo rule" dir=in action=allow protocol=TCP localport=8088' | Out-Null
    & cmd /c 'netsh advfirewall firewall show rule name="SODE demo rule"' | Out-Null
    & cmd /c 'netsh advfirewall firewall delete rule name="SODE demo rule"' | Out-Null
}

Act "A13" "Add a start-up entry for Notepad, then remove it" {
    & reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SodeDemo /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f | Out-Null
    & reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SodeDemo | Out-Null
    & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SodeDemo /f | Out-Null
}

Act "A14" "Download a text file four different ways" {
    Invoke-WebRequest -Uri $readmeUrl -OutFile (Join-Path $work "readme-iwr.md") -UseBasicParsing
    $text = (New-Object System.Net.WebClient).DownloadString($readmeUrl)
    Set-Content -Path (Join-Path $work "readme-webclient.md") -Value $text -Encoding Ascii
    Start-BitsTransfer -Source $readmeUrl -Destination (Join-Path $work "readme-bits.md")
    & curl.exe -s -L -o (Join-Path $work "readme-curl.md") $readmeUrl
}

Act "A15" "Start PowerShell the way management tools start it" {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Get-Date | Out-File C:\sode\adminday\date.txt"
    $command = "Get-ChildItem C:\sode | Out-File C:\sode\adminday\listing.txt"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    & powershell.exe -NoProfile -EncodedCommand $encoded
}

Act "A16" "Run small batch and script files" {
    Set-Content -Path (Join-Path $work "hello.bat") -Encoding Ascii -Value "@echo off`r`necho hello from a batch file > C:\sode\adminday\hello-bat.txt"
    Set-Content -Path (Join-Path $work "hello.js") -Encoding Ascii -Value 'WScript.Echo("hello from a script file");'
    Set-Content -Path (Join-Path $work "hello.vbs") -Encoding Ascii -Value 'WScript.Echo "hello from a script file"'
    & cmd /c (Join-Path $work "hello.bat") | Out-Null
    & cscript.exe //nologo (Join-Path $work "hello.js") | Out-Null
    & cscript.exe //nologo (Join-Path $work "hello.vbs") 2>$null | Out-Null
}

Act "A17" "Fingerprint and encode a file with certutil" {
    $source = Join-Path $work "readme-iwr.md"
    & certutil -hashfile $source SHA256 | Out-Null
    & certutil -f -encode $source (Join-Path $work "readme.b64") | Out-Null
    & certutil -f -decode (Join-Path $work "readme.b64") (Join-Path $work "readme-decoded.md") | Out-Null
}

Act "A18" "Download and install 7-Zip" {
    $installer = Join-Path $work "7z2606-x64.msi"
    & curl.exe -s -L -o $installer $zipUrl
    $actual = (Get-FileHash -Path $installer -Algorithm SHA256).Hash
    if ($actual -ne $zipHash) {
        throw "the 7-Zip installer does not match its recorded fingerprint, so it was not installed"
    }
    Start-Process -FilePath "msiexec.exe" -ArgumentList ('/i "' + $installer + '" /qn /norestart') -Wait
    if (-not (Test-Path $sevenZip)) {
        throw "7-Zip was not found after the install"
    }
}

Act "A19" "Pack the work files into archives" {
    Compress-Archive -Path (Join-Path $work "*.md") -DestinationPath (Join-Path $work "notes.zip") -Force
    if (Test-Path $sevenZip) {
        & $sevenZip a -pDemoOnly -mhe=on (Join-Path $work "notes-protected.7z") (Join-Path $work "*.md") | Out-Null
        & $sevenZip l -pDemoOnly (Join-Path $work "notes-protected.7z") | Out-Null
    }
}

Act "A20" "Take a hardware and software inventory through WMI" {
    Get-CimInstance Win32_OperatingSystem | Out-Null
    Get-CimInstance Win32_ComputerSystem | Out-Null
    Get-CimInstance Win32_Process | Out-Null
    Get-CimInstance Win32_Service | Out-Null
    Get-WmiObject Win32_LogicalDisk | Out-Null
}

Act "A21" "Read the antivirus status" {
    Get-MpComputerStatus | Out-Null
    Get-MpPreference | Out-Null
}

Act "A22" "Open Notepad and two web pages, then close them" {
    $notepad = Start-Process notepad.exe -PassThru
    Start-Sleep -Seconds 4
    Stop-Process -Id $notepad.Id -Force -ErrorAction SilentlyContinue
    # Windows 11 starts Notepad through a launcher, so the window belongs to another process.
    Get-Process Notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Process msedge.exe "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon"
    Start-Sleep -Seconds 20
    Start-Process msedge.exe "https://github.com/TeachingVinay/sode-lab"
    Start-Sleep -Seconds 20
    Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

# Confirm that everything temporary is gone
Write-Host ""
Write-Host "Clean-up check"
$left = @()
& net user sode.temp 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { $left += "account sode.temp" }
& cmd /c 'schtasks /query /tn "SODE Inventory" >nul 2>nul'
if ($LASTEXITCODE -eq 0) { $left += "scheduled task SODE Inventory" }
& sc.exe query SodeDemoSvc 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { $left += "service SodeDemoSvc" }
& cmd /c 'netsh advfirewall firewall show rule name="SODE demo rule" >nul 2>nul'
if ($LASTEXITCODE -eq 0) { $left += "firewall rule SODE demo rule" }
& reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SodeDemo 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { $left += "start-up entry SodeDemo" }
if ($left.Count -eq 0) {
    Write-Host "  nothing temporary is left behind"
} else {
    Write-Host ("  STILL PRESENT, please tell Claude: " + ($left -join "; "))
}

Write-Host ""
Write-Host ("Actions completed : " + $script:done)
Write-Host ("Actions failed    : " + $script:failed)
Write-Host ("Action log        : " + $logFile)
Write-Host ("Finished          : " + (UtcNow) + " (UTC)")
Write-Host ""
Write-Host "ADMIN DAY COMPLETE"
