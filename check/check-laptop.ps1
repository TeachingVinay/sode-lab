# SODE lab: laptop check for Windows, v0.4
#
# Says whether this laptop can run the SODE lab, and what is still to do.
# It only reads facts about the laptop. It changes nothing, installs nothing
# and sends nothing anywhere. Read it before you run it: that is a good habit
# for any script you are asked to run.
#
# Run it in a terminal (Windows PowerShell or PowerShell 7).
#   From the sode-lab folder:
#     powershell -ExecutionPolicy Bypass -File check\check-laptop.ps1
#   "-ExecutionPolicy Bypass" lets this one run of this one file happen.
#   It does not change the setting of your laptop.
#
# You can run it before anything is installed (it then lists what to install)
# and again afterwards, as often as you like.

$ErrorActionPreference = 'Continue'

$script:Count = @{ 'OK' = 0; 'WARN' = 0; 'FAIL' = 0; 'TODO' = 0 }

function Say([string]$Status, [string]$Name, [string]$Text, [string]$Todo) {
    $script:Count[$Status] = $script:Count[$Status] + 1
    $label = '[' + $Status.PadRight(4) + ']'
    Write-Host ('  ' + $label + '  ' + $Name.PadRight(16) + $Text)
    if ($Todo) {
        Write-Host ('          ' + ''.PadRight(16) + '-> ' + $Todo)
    }
}

function Run-Quiet([string]$Program, [string[]]$Arguments) {
    # Runs a program and returns its output as text.
    # Returns $null if the program is not installed or reports an error.
    $found = Get-Command $Program -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) { return $null }
    try {
        $output = & $found.Path @Arguments 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        return (($output | Out-String).Trim())
    } catch {
        return $null
    }
}

function Test-PortFree([int]$Port) {
    # True if nothing on this laptop is listening on 127.0.0.1:Port.
    try {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        $listener.Stop()
        return $true
    } catch {
        return $false
    }
}

function Test-Reach([string]$HostName) {
    # True if this laptop can open a connection to HostName on port 443 (HTTPS).
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, 443)
        if ($task.Wait(6000)) { return $client.Connected }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

Write-Host ''
Write-Host 'SODE lab: laptop check for Windows, v0.4'
Write-Host '(This check only reads. It changes nothing on your laptop.)'
Write-Host ''

# --- 1. Windows ------------------------------------------------------------
$os = $null
try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { }
$isArm = $false
if ($os) {
    $build = 0
    try { $build = [int]$os.BuildNumber } catch { }
    $arch = [string]$os.OSArchitecture
    if ($arch -match 'ARM') { $isArm = $true }
    $text = ([string]$os.Caption).Trim() + ', build ' + $build + ', ' + $arch
    if ($arch -notmatch '64') {
        Say 'FAIL' 'Windows' $text 'The lab needs 64-bit Windows.'
    } elseif ($build -lt 19045) {
        Say 'FAIL' 'Windows' $text 'Docker Desktop needs Windows 10 version 22H2 or Windows 11. Run Windows Update.'
    } elseif ($build -ge 22000 -and $build -lt 22631) {
        Say 'WARN' 'Windows' $text 'Docker Desktop asks for Windows 11 version 23H2 or later. Run Windows Update.'
    } else {
        Say 'OK' 'Windows' $text ''
    }
} else {
    Say 'WARN' 'Windows' 'the version could not be read' ''
}

# --- 2. Processor ----------------------------------------------------------
$system = $null
try { $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { }
$processor = $null
try { $processor = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 } catch { }

$cpus = 0
if ($system) { try { $cpus = [int]$system.NumberOfLogicalProcessors } catch { } }
if ($cpus -lt 1) { $cpus = [Environment]::ProcessorCount }
$cpuName = ''
if ($processor) { $cpuName = ([string]$processor.Name).Trim() }
$text = '' + $cpus + ' logical processors'
if ($cpuName) { $text = $text + ' (' + $cpuName + ')' }
if ($cpus -lt 2) {
    Say 'FAIL' 'Processor' $text 'The lab needs at least 2 processors, and 4 to work comfortably.'
} elseif ($cpus -lt 4) {
    Say 'WARN' 'Processor' $text 'The lab runs, but slowly. 4 or more is comfortable.'
} else {
    Say 'OK' 'Processor' $text ''
}
if ($isArm) {
    Say 'WARN' 'Processor type' 'ARM (for example Snapdragon)' 'Docker Desktop for Windows on ARM is newer and less tested with this lab. Tell your instructor.'
}

# --- 3. Memory -------------------------------------------------------------
$bytes = 0
try {
    $bytes = (Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop | Measure-Object -Property Capacity -Sum).Sum
} catch { }
if (-not $bytes -and $system) { $bytes = $system.TotalPhysicalMemory }
if ($bytes) {
    $gb = [math]::Round($bytes / 1GB, 1)
    $text = '' + $gb + ' GB'
    if ($gb -lt 7) {
        Say 'FAIL' 'Memory' $text 'The lab needs 8 GB. Ask your instructor about the hosted lab.'
    } elseif ($gb -lt 15) {
        Say 'WARN' 'Memory' $text 'Enough, but tight: close other programs (browser tabs, Teams) while you use the lab.'
    } else {
        Say 'OK' 'Memory' $text ''
    }
} else {
    Say 'WARN' 'Memory' 'could not be read' ''
}

# --- 4. Disk ---------------------------------------------------------------
# Before the installation the disk must hold Docker and the lab (about 15 GB).
# Once the lab is installed, those programs are on the disk already, and only
# room for more data is needed.
$labInstalled = $false
$allNames = Run-Quiet 'docker' @('ps', '-a', '--format', '{{.Names}}')
if ($allNames -and ($allNames -match 'sode-elasticsearch')) { $labInstalled = $true }
$driveLetter = $env:SystemDrive
if ($env:LOCALAPPDATA -and $env:LOCALAPPDATA.Length -ge 2) { $driveLetter = $env:LOCALAPPDATA.Substring(0, 2) }
$disk = $null
try { $disk = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='" + $driveLetter + "'") -ErrorAction Stop } catch { }
if ($disk -and $disk.FreeSpace) {
    $freeGb = [math]::Round($disk.FreeSpace / 1GB, 1)
    $text = '' + $freeGb + ' GB free on drive ' + $driveLetter
    if ($labInstalled -and $freeGb -lt 2) {
        Say 'FAIL' 'Disk space' $text 'The lab is installed, but the disk is almost full. Free some space.'
    } elseif ($labInstalled -and $freeGb -lt 5) {
        Say 'WARN' 'Disk space' $text 'The lab is installed. Keep about 5 GB free for the later datasets.'
    } elseif ($labInstalled) {
        Say 'OK' 'Disk space' ($text + ' (the lab is installed already)') ''
    } elseif ($freeGb -lt 15) {
        Say 'FAIL' 'Disk space' $text 'Docker Desktop and the lab need about 15 GB. Free some space first.'
    } elseif ($freeGb -lt 20) {
        Say 'WARN' 'Disk space' $text 'Enough to start. 20 GB free or more leaves room for the later datasets.'
    } else {
        Say 'OK' 'Disk space' $text ''
    }
} else {
    Say 'WARN' 'Disk space' ('could not be read for drive ' + $driveLetter) ''
}

# --- 5. Virtualisation -----------------------------------------------------
$hypervisor = $false
$firmware = $false
if ($system) { try { $hypervisor = [bool]$system.HypervisorPresent } catch { } }
if ($processor) { try { $firmware = [bool]$processor.VirtualizationFirmwareEnabled } catch { } }
if ($hypervisor) {
    Say 'OK' 'Virtualisation' 'on (Windows is already using it)' ''
} elseif ($firmware) {
    Say 'OK' 'Virtualisation' 'switched on in the firmware' ''
} else {
    Say 'FAIL' 'Virtualisation' 'appears to be switched off' 'Docker needs it. It is switched on once, in the firmware settings (BIOS/UEFI) of your laptop. The setup guide says how, in the section "If the check says virtualisation is switched off".'
}

# --- 6. Git ----------------------------------------------------------------
$git = Run-Quiet 'git' @('--version')
if ($git) {
    Say 'OK' 'Git' $git ''
} else {
    Say 'TODO' 'Git' 'not installed' 'Install Git for Windows (see the setup guide), open a new terminal, run this check again.'
}

# --- 7. Docker -------------------------------------------------------------
$dockerFound = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$engine = $null
$labRunning = $false
if (-not $dockerFound) {
    Say 'TODO' 'Docker Desktop' 'not installed' 'Install Docker Desktop (see the setup guide), start it, open a new terminal, run this check again.'
    $wslPath = Join-Path $env:ProgramFiles 'WSL\wsl.exe'
    if (Test-Path $wslPath) {
        Say 'OK' 'WSL 2' 'installed (Docker Desktop uses it)' ''
    } else {
        Say 'TODO' 'WSL 2' 'not found' 'Docker Desktop needs it. If Docker Desktop says "Virtual Machine Platform is not enabled" or "WSL not installed" when you start it, do point 2 of Step 4 in the setup guide: two commands in an administrator window, then a restart.'
    }
} else {
    $client = Run-Quiet 'docker' @('--version')
    # When the engine is not running, "docker info" can still print a line with
    # empty values, so the engine counts as running only if it names its version.
    $engine = Run-Quiet 'docker' @('info', '--format', '{{.NCPU}}|{{.MemTotal}}|{{.ServerVersion}}')
    if ($engine) {
        $pieces = $engine.Split('|')
        if ($pieces.Count -lt 3 -or -not $pieces[2]) { $engine = $null }
    }
    if (-not $engine) {
        Say 'TODO' 'Docker Desktop' ('installed (' + $client + ') but not running') 'Start Docker Desktop, wait until it says "Engine running", run this check again. If it says "Virtual Machine Platform is not enabled" or "WSL not installed" instead, do point 2 of Step 4 in the setup guide.'
    } else {
        $parts = $engine.Split('|')
        $dockerCpus = 0
        $dockerBytes = 0
        try { $dockerCpus = [int]$parts[0] } catch { }
        try { $dockerBytes = [double]$parts[1] } catch { }
        Say 'OK' 'Docker Desktop' ('running, engine version ' + $parts[2]) ''

        $text = '' + $dockerCpus + ' processors'
        if ($dockerCpus -lt 2) {
            Say 'FAIL' 'Docker CPUs' $text 'The lab needs Docker to have at least 2. Raise it in Docker Desktop: Settings, Resources.'
        } else {
            Say 'OK' 'Docker CPUs' $text ''
        }

        $dockerGb = [math]::Round($dockerBytes / 1GB, 1)
        $text = '' + $dockerGb + ' GB'
        if ($dockerGb -lt 3) {
            Say 'FAIL' 'Docker memory' $text 'The lab needs Docker to have at least 3.5 GB. Raise it in Docker Desktop: Settings, Resources.'
        } elseif ($dockerGb -lt 3.5) {
            Say 'WARN' 'Docker memory' $text 'Tight. The lab uses about 2.5 GB. Close other programs while you use it.'
        } else {
            Say 'OK' 'Docker memory' $text ''
        }

        $compose = Run-Quiet 'docker' @('compose', 'version', '--short')
        if ($compose) {
            Say 'OK' 'Docker Compose' ('version ' + $compose) ''
        } else {
            Say 'FAIL' 'Docker Compose' 'the command "docker compose" does not work' 'Update Docker Desktop to a current version.'
        }

        $names = Run-Quiet 'docker' @('ps', '--format', '{{.Names}}')
        if ($names -and ($names -match 'sode-elasticsearch')) { $labRunning = $true }
    }
}

# --- 8. The two ports the lab uses -----------------------------------------
foreach ($port in @(9200, 5601)) {
    $name = 'Port ' + $port
    if (Test-PortFree $port) {
        Say 'OK' $name 'free' ''
    } elseif ($labRunning) {
        Say 'OK' $name 'in use by the lab itself (the lab is running)' ''
    } else {
        Say 'FAIL' $name 'in use or reserved by another program' 'The lab needs this port. Close the program that uses it, or tell your instructor.'
    }
}

# --- 9. The download sites -------------------------------------------------
$sites = @(
    @('docker.elastic.co', 'Elasticsearch and Kibana'),
    @('registry-1.docker.io', 'the base of the tools image'),
    @('pypi.org', 'the Sigma tools'),
    @('files.pythonhosted.org', 'the Sigma tools'),
    @('github.com', 'the lab kit and the public rules'),
    @('raw.githubusercontent.com', 'the datasets'),
    @('release-assets.githubusercontent.com', 'the lab''s own recording')
)
$blocked = @()
foreach ($site in $sites) {
    if (-not (Test-Reach $site[0])) { $blocked += ($site[0] + ' (' + $site[1] + ')') }
}
if ($blocked.Count -eq 0) {
    Say 'OK' 'Download sites' ('all ' + $sites.Count + ' can be reached from this network') ''
} else {
    Say 'WARN' 'Download sites' ('not reachable: ' + ($blocked -join ', ')) 'Try another network (for example home instead of campus, or without VPN) for the installation.'
}

# --- 10. The lab folder (only when the check is run from inside it) --------
$labFolder = $null
if ($PSScriptRoot) { $labFolder = Split-Path -Parent $PSScriptRoot }
if ($labFolder -and (Test-Path (Join-Path $labFolder 'docker-compose.yml'))) {
    if (Test-Path (Join-Path $labFolder '.env')) {
        Say 'OK' 'Lab settings' 'the file .env exists' ''
    } else {
        Say 'TODO' 'Lab settings' 'the file .env does not exist yet' 'In the sode-lab folder run:  Copy-Item .env.example .env'
    }
}

# --- Result ----------------------------------------------------------------
Write-Host ''
$fails = $script:Count['FAIL']
$todos = $script:Count['TODO']
$warns = $script:Count['WARN']
if ($fails -gt 0) {
    Write-Host ('Result: NOT READY. ' + $fails + ' problem(s) marked FAIL must be solved first.')
    $code = 2
} elseif ($todos -gt 0) {
    Write-Host ('Result: NOT YET. ' + $todos + ' step(s) marked TODO are still to do. Then run this check again.')
    $code = 1
} elseif ($warns -gt 0) {
    Write-Host ('Result: READY, with ' + $warns + ' warning(s). Read the lines marked WARN.')
    $code = 0
} else {
    Write-Host 'Result: READY.'
    $code = 0
}
Write-Host 'If a line is not clear, copy all of this output and send it to your instructor.'
Write-Host ''
exit $code
