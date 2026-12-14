<#
.SYNOPSIS
    NemeSweep - Read-only IOC & patch check for CVE-2026-142748 (NemesIIS) and CVE-2026-105519 (IIS Auth Bypass)
    on Windows Server 2016, 2019, 2022, and 2025.

.DESCRIPTION
    Checks:
      1. IIS logs for CVE-2026-142748 (#If, aspnet_webadmin, Unicode line sep, /.../)
         and CVE-2026-105519 (cookieless session + path traversal / desync) + known attacker IPs.
      2. web.config exposure check for ASP.NET Forms Authentication (CVE-2026-105519).
      3. Local user nmsadm + Security Event 4720.
      4. Nms* firewall rules + WinRM/RDP exposure.
      5. LocalAccountTokenFilterPolicy registry value.
      6. Dropped files in Windows\Temp + SHA256 hashes + new web scripts.
      7. Defender detections (IISNemes, AsyncRat, SuspWebShellz, IISMemLeak, IISLeak).
      8. w3wp.exe crash events (Application 1000).
      9. Active TCP connections to known attacker IPs.
     10. Patch status for BOTH CVEs (Server 2016/2019/2022/2025) + pending reboot.
     11. Automatically saves a TXT report to the running user's Desktop.

    Makes NO changes to the system. Output is plain ASCII English.
    Exit codes: 0 = no indicators, 1 = suspicious, 2 = compromised indicators found, 3 = not admin.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\NemeSweep.ps1
    powershell -ExecutionPolicy Bypass -File .\NemeSweep.ps1 -Since 2026-12-08 -ReportPath C:\Temp\nemesweep.json
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-12-09', [string]$ReportPath
)

$ErrorActionPreference = 'SilentlyContinue'$script:Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param([string]$Severity, [string]$Check, [string]$Detail)
    $script:Findings.Add([pscustomobject]@{ Severity =$Severity; Check = $Check; Detail =$Detail })
    $color = switch ($Severity) {
        'COMPROMISED' { 'Red' }
        'SUSPICIOUS'  { 'Yellow' }
        'WARN'        { 'Yellow' }
        'OK'          { 'Green' }
        default       { 'Gray' }
    }
    Write-Host ("[{0}] {1}: {2}" -f $Severity,$Check, $Detail) -ForegroundColor$color
}

# ---------------- IOC & Patch Data ----------------
$BadIPs = @(
    '104.168.114.154','107.189.10.95','23.94.139.112','43.92.123.8','142.202.189.81','157.254.222.237',
    '2.26.145.136','103.36.121.196','103.47.145.180','51.146.240.30','176.65.149.139','103.190.178.65',
    '68.183.213.199','154.40.43.73','46.101.104.156','51.158.203.95','189.24.5.165','51.84.148.170',
    '217.9.250.102','130.12.182.25','45.12.53.205'
)
$BadHashes = @(
    'd7a626dcd4a3ccfc0ab8ed4823d734731ed0578663b25130f65c50d9af6bdddc',
    '87a1fc265bc2a5c3ce607f988853c93adf5ebf70624fc7ffba38d0445db8aaa9'
)

# Dec 8, 2026 .NET Framework updates (CVE-2026-142748 / NemesIIS)
$DotNetPatchKBs = @{
    14393 = @('KB5137295')                             # Server 2016
    17763 = @('KB5137289','KB5137290','KB5139772')     # Server 2019
    20348 = @('KB5137287','KB5137284','KB5139776')     # Server 2022
    26100 = @('KB5137282')                             # Server 2025
}

# Dec 10, 2026 Out-of-Band Windows updates (CVE-2026-105519 / IIS Auth Bypass)
$OobIisPatchKBs = @{
    14393 = @('KB5143581')                             # Server 2016
    17763 = @('KB5143582')                             # Server 2019
    20348 = @('KB5143584')                             # Server 2022
    26100 = @('KB5143580','KB5143588')                 # Server 2025 (Standard / Hotpatch)
}

$DefenderNames = 'IISNemes|AsyncRat|SuspWebShellz|IISMemLeak|IISLeak'

$ipRegex        = '(?<![\d.])(' + (($BadIPs | ForEach-Object { [regex]::Escape($_) }) -join '\vert{}') + ')(?![\d.])'$nemesRegex     = '(?i)((%23|#)(end)?if\b|%e2%80%a8|/\.\.\./)'
$bypassRegex    = '(?i)\([xs]\([^)]+\)\)[^\s]*(\.\.\?|\\|\.\.%5c|%5c\.\.)'
$combined       = "(?i)((%23|#)(end)?if\b|%e2%80%a8|/\.\.\./|aspnet_webadmin|\([xs]\([^)]+\)\))|$ipRegex"

# ---------------- Preconditions ----------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole( [Security.Principal.WindowsBuiltInRole]::Administrator)$os = Get-CimInstance Win32_OperatingSystem
Write-Host "=== NemeSweep | IIS Dec-2026 CVE Check (CVE-2026-142748 & CVE-2026-105519) ==="
Write-Host "Host: $env:COMPUTERNAME \vert{} OS:$($os.Caption) (Build$($os.BuildNumber)) \vert{} Run:$(Get-Date -Format 's') | Since: $($Since.ToString('yyyy-MM-dd'))"

if (-not $isAdmin) {
    Write-Host '[ERROR] Must run as Administrator / SYSTEM.' -ForegroundColor Red
    exit 3
}

$iisPresent = [bool](Get-Service -Name W3SVC)
if ($iisPresent) { Add-Finding 'INFO' 'IIS' 'W3SVC service present on this host' }
else             { Add-Finding 'INFO' 'IIS' 'W3SVC not found - IIS log/web root checks will be skipped' }

# ---------------- Discover IIS log dirs and web roots ----------------
$logDirs  = @([Environment]::ExpandEnvironmentVariables('\%SystemDrive\%\inetpub\logs\LogFiles'))$webRoots = @()
$cfgPath  = Join-Path$env:windir 'System32\inetsrv\config\applicationHost.config'
if (Test-Path $cfgPath) {
    try {
        [xml]$x = Get-Content$cfgPath -Raw
        $sites =$x.configuration.'system.applicationHost'.sites
        if ($sites.siteDefaults.logFile.directory) { $logDirs +=$sites.siteDefaults.logFile.directory }
        foreach ($s in$sites.site) {
            if ($s.logFile.directory) { $logDirs +=$s.logFile.directory }
            foreach ($a in$s.application) {
                foreach ($v in $a.virtualDirectory) { if ($v.physicalPath) { $webRoots +=$v.physicalPath } }
            }
        }
    } catch { Add-Finding 'WARN' 'IIS config' "Could not parse applicationHost.config: $($_.Exception.Message)" }
}
$logDirs  =$logDirs  | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } \vert{} Sort-Object -Unique \vert{} Where-Object { Test-Path$_ }
$webRoots =$webRoots | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } \vert{} Sort-Object -Unique \vert{} Where-Object { Test-Path$_ }

# ---------------- 1. IIS logs: CVE-2026-142748, CVE-2026-105519 & Attacker IPs ----------------
if ($iisPresent) {$logFiles = @()
    foreach ($d in$logDirs) {
        $logFiles += Get-ChildItem -Path$d -Recurse -Filter *.log -File | Where-Object { $_.LastWriteTime -ge$Since }
    }
    if ($logFiles.Count -eq 0) {
        Add-Finding 'WARN' 'IIS logs' 'No IIS log files found since start date (logs missing or cleared?)'
    } else {
        $nemesHits  = New-Object System.Collections.Generic.List[object]$bypassHits = New-Object System.Collections.Generic.List[object]
        $webadm     = New-Object System.Collections.Generic.List[object]$ipHits     = New-Object System.Collections.Generic.List[object]

        foreach ($f in$logFiles) {
            $hdr = Select-String -Path$f.FullName -Pattern '^#Fields:' -List
            $fields = @()
            if ($hdr) { $fields = ($hdr.Line -replace '^#Fields:\s*', '').Trim() -split '\s+' }
            $iStatus = [array]::IndexOf($fields, 'sc-status')
            $iIp     = [array]::IndexOf($fields, 'c-ip')
            $iDate   = [array]::IndexOf($fields, 'date')
            $iTime   = [array]::IndexOf($fields, 'time')

            $hits = Select-String -Path $f.FullName -Pattern$combined
            foreach ($m in$hits) {
                $line =$m.Line
                if ($line.StartsWith('#')) { continue }
                $p = $line -split ' '$date = if ($iDate -ge 0 -and$p.Count -gt $iDate) {$p[$iDate] } else { '' }$time = if ($iTime -ge 0 -and$p.Count -gt $iTime) {$p[$iTime] } else { '' }$dt = [datetime]::MinValue
                if ($date -and [datetime]::TryParse($date, [ref]$dt) -and $dt -lt$Since.Date) { continue }
                $status = if ($iStatus -ge 0 -and $p.Count -gt$iStatus) { $p[$iStatus] } else { '?' }
                $cip    = if ($iIp -ge 0 -and $p.Count -gt$iIp) { $p[$iIp] } else { '?' }
                $o = [pscustomobject]@{ When = "$date $time"; Status = $status; Ip = $cip; File =$f.Name }

                if ($line -match$nemesRegex)       { $nemesHits.Add($o) }
                if ($line -match$bypassRegex)      { $bypassHits.Add($o) }
                if ($line -match 'aspnet_webadmin') { $webadm.Add($o) }
                foreach ($im in [regex]::Matches($line, $ipRegex)) {$ipHits.Add([pscustomobject]@{ BadIp = $im.Value; When = "$date $time"; Status = $status; File = $f.Name }) } } } Add-Finding 'INFO' 'IIS logs' ("Scanned {0} log file(s). Timestamps are UTC (Israel = UTC+2)" -f $
