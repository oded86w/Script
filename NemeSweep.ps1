<#
.SYNOPSIS
    NemeSweep - Read-only IOC & patch check for CVE-2026-142748 (NemesIIS) and CVE-2026-105519 (IIS Auth Bypass)
    on Windows Server 2016, 2019, 2022, and 2025.

.DESCRIPTION
    Checks:
      1. IIS logs for CVE-2026-142748 (#If, aspnet_webadmin, Unicode line sep, /.../),
         CVE-2026-105519 (cookieless session + path traversal / desync),
         known attacker IPs + 194.60.201.0/24 range + scanner User-Agents (NemesIIS-Scan/1.0, nemesiis-py).
      2. web.config exposure check for ASP.NET Forms Authentication (CVE-2026-105519).
      3. Local user nmsadm + Security Event 4720.
      4. Nms* firewall rules + WinRM/RDP exposure.
      5. LocalAccountTokenFilterPolicy registry value.
      6. Dropped files in Windows\Temp + SHA256 hashes + new web scripts + .sorry ransomware files.
      7. Defender detections (IISNemes, AsyncRat, SuspWebShellz, IISMemLeak, IISLeak).
      8. w3wp.exe crash events (Application 1000).
      9. Active TCP connections to known attacker IPs / 194.60.201.0/24.
     10. Patch status for BOTH CVEs (Server 2016/2019/2022/2025) + pending reboot.
     11. Automatically saves a TXT report to the running user's Desktop.

    Makes NO changes to the system. Output is plain ASCII English.
    Exit codes: 0 = no indicators, 1 = suspicious, 2 = compromised indicators found, 3 = not admin.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\NemeSweep.ps1
    powershell -ExecutionPolicy Bypass -File .\NemeSweep.ps1 -Since 2026-12-08 -ExtraIpsFile .\more_ips.txt
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-12-09',
    [string]$ReportPath,
    [string]$ExtraIpsFile
)

$ErrorActionPreference = 'SilentlyContinue'
$script:Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param([string]$Severity, [string]$Check, [string]$Detail)
    $script:Findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Detail = $Detail })
    $color = switch ($Severity) {
        'COMPROMISED' { 'Red' }
        'SUSPICIOUS'  { 'Yellow' }
        'WARN'        { 'Yellow' }
        'OK'          { 'Green' }
        default       { 'Gray' }
    }
    Write-Host ("[{0}] {1}: {2}" -f $Severity, $Check, $Detail) -ForegroundColor $color
}

# ---------------- IOC & Patch Data ----------------
$BadIPs = @(
    '104.168.114.154','107.189.10.95','23.94.139.112','43.92.123.8','142.202.189.81','157.254.222.237',
    '2.26.145.136','103.36.121.196','103.47.145.180','51.146.240.30','176.65.149.139','103.190.178.65',
    '68.183.213.199','154.40.43.73','46.101.104.156','51.158.203.95','189.24.5.165','51.84.148.170',
    '217.9.250.102','130.12.182.25','45.12.53.205'
)

if ($ExtraIpsFile -and (Test-Path $ExtraIpsFile)) {
    $extra = Get-Content $ExtraIpsFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' }
    if ($extra) { $BadIPs = @($BadIPs + $extra | Sort-Object -Unique) }
}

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

$badIpPatterns  = @($BadIPs | ForEach-Object { [regex]::Escape($_) }) + @('194\.60\.201\.\d{1,3}')
$ipRegex        = '(?<![\d.])(' + ($badIpPatterns -join '|') + ')(?![\d.])'
$nemesRegex     = '(?i)((%23|#)(end)?if\b|%e2%80%a8|/\.\.\./)'
$bypassRegex    = '(?i)\([xs]\([^)]+\)\)[^\s]*(\.\.\?|\\|\.\.%5c|%5c\.\.)'
$badUaRegex     = '(?i)(NemesIIS-Scan/1\.0|nemesiis-py)'
$combined       = "(?i)((%23|#)(end)?if\b|%e2%80%a8|/\.\.\./|aspnet_webadmin|\([xs]\([^)]+\)\)|NemesIIS-Scan/1\.0|nemesiis-py)|$ipRegex"

# ---------------- Preconditions ----------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "=== NemeSweep | IIS Dec-2026 CVE Check (CVE-2026-142748 & CVE-2026-105519) ==="
Write-Host "Host: $env:COMPUTERNAME | OS: $($os.Caption) (Build $($os.BuildNumber)) | Run: $(Get-Date -Format 's') | Since: $($Since.ToString('yyyy-MM-dd'))"

if (-not $isAdmin) {
    Write-Host '[ERROR] Must run as Administrator / SYSTEM.' -ForegroundColor Red
    exit 3
}

$iisPresent = [bool](Get-Service -Name W3SVC)
if ($iisPresent) { Add-Finding 'INFO' 'IIS' 'W3SVC service present on this host' }
else             { Add-Finding 'INFO' 'IIS' 'W3SVC not found - IIS log/web root checks will be skipped' }

# ---------------- Discover IIS log dirs and web roots ----------------
$logDirs  = @([Environment]::ExpandEnvironmentVariables('%SystemDrive%\inetpub\logs\LogFiles'))
$webRoots = @()
$cfgPath  = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
if (Test-Path $cfgPath) {
    try {
        [xml]$x = Get-Content $cfgPath -Raw
        $sites = $x.configuration.'system.applicationHost'.sites
        if ($sites.siteDefaults.logFile.directory) { $logDirs += $sites.siteDefaults.logFile.directory }
        foreach ($s in $sites.site) {
            if ($s.logFile.directory) { $logDirs += $s.logFile.directory }
            foreach ($a in $s.application) {
                foreach ($v in $a.virtualDirectory) { if ($v.physicalPath) { $webRoots += $v.physicalPath } }
            }
        }
    } catch { Add-Finding 'WARN' 'IIS config' "Could not parse applicationHost.config: $($_.Exception.Message)" }
}
$logDirs  = $logDirs  | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique | Where-Object { Test-Path $_ }
$webRoots = $webRoots | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique | Where-Object { Test-Path $_ }

# ---------------- 1. IIS logs: CVE-2026-142748, CVE-2026-105519, UAs & Attacker IPs ----------------
if ($iisPresent) {
    $logFiles = @()
    foreach ($d in $logDirs) {
        $logFiles += Get-ChildItem -Path $d -Recurse -Filter *.log -File | Where-Object { $_.LastWriteTime -ge $Since }
    }
    if ($logFiles.Count -eq 0) {
        Add-Finding 'WARN' 'IIS logs' 'No IIS log files found since start date (logs missing or cleared?)'
    } else {
        $nemesHits  = New-Object System.Collections.Generic.List[object]
        $bypassHits = New-Object System.Collections.Generic.List[object]
        $uaHits     = New-Object System.Collections.Generic.List[object]
        $webadm     = New-Object System.Collections.Generic.List[object]
        $ipHits     = New-Object System.Collections.Generic.List[object]

        foreach ($f in $logFiles) {
            $hdr = Select-String -Path $f.FullName -Pattern '^#Fields:' -List
            $fields = @()
            if ($hdr) { $fields = ($hdr.Line -replace '^#Fields:\s*', '').Trim() -split '\s+' }
            $iStatus = [array]::IndexOf($fields, 'sc-status')
            $iIp     = [array]::IndexOf($fields, 'c-ip')
            $iDate   = [array]::IndexOf($fields, 'date')
            $iTime   = [array]::IndexOf($fields, 'time')

            $hits = Select-String -Path $f.FullName -Pattern $combined
            foreach ($m in $hits) {
                $line = $m.Line
                if ($line.StartsWith('#')) { continue }
                $p = $line -split ' '
                $date = if ($iDate -ge 0 -and $p.Count -gt $iDate) { $p[$iDate] } else { '' }
                $time = if ($iTime -ge 0 -and $p.Count -gt $iTime) { $p[$iTime] } else { '' }
                $dt = [datetime]::MinValue
                if ($date -and [datetime]::TryParse($date, [ref]$dt) -and $dt -lt $Since.Date) { continue }
                $status = if ($iStatus -ge 0 -and $p.Count -gt $iStatus) { $p[$iStatus] } else { '?' }
                $cip    = if ($iIp -ge 0 -and $p.Count -gt $iIp) { $p[$iIp] } else { '?' }
                $o = [pscustomobject]@{ When = "$date $time"; Status = $status; Ip = $cip; File = $f.Name }

                if ($line -match $nemesRegex)       { $nemesHits.Add($o) }
                if ($line -match $bypassRegex)      { $bypassHits.Add($o) }
                if ($line -match $badUaRegex)       { $uaHits.Add($o) }
                if ($line -match 'aspnet_webadmin') { $webadm.Add($o) }
                foreach ($im in [regex]::Matches($line, $ipRegex)) {
                    $ipHits.Add([pscustomobject]@{ BadIp = $im.Value; When = "$date $time"; Status = $status; File = $f.Name })
                }
            }
        }
        Add-Finding 'INFO' 'IIS logs' ("Scanned {0} log file(s). Timestamps are UTC (Israel = UTC+2)" -f $logFiles.Count)

        if ($nemesHits.Count -gt 0) {
            $ok = @($nemesHits | Where-Object { $_.Status -eq '200' })
            $when = $nemesHits | Sort-Object When
            $ips = ($nemesHits | Select-Object -ExpandProperty Ip -Unique | Select-Object -First 20) -join ', '
            $detail = "{0} NemesIIS pattern request(s); {1} returned 200. First: {2} UTC, last: {3} UTC. IPs: {4}" -f `
                $nemesHits.Count, $ok.Count, $when[0].When, $when[-1].When, $ips
            if ($ok.Count -gt 0) { Add-Finding 'COMPROMISED' 'CVE-2026-142748 logs' $detail }
            else                 { Add-Finding 'SUSPICIOUS' 'CVE-2026-142748 logs' ($detail + ' (no 200 seen - attempts only)') }
        } else {
            Add-Finding 'OK' 'CVE-2026-142748 logs' 'No NemesIIS exploit patterns (#If / %E2%80%A8 / /.../) found'
        }

        if ($bypassHits.Count -gt 0) {
            $okB = @($bypassHits | Where-Object { $_.Status -eq '200' })
            $ipsB = ($bypassHits | Select-Object -ExpandProperty Ip -Unique | Select-Object -First 20) -join ', '
            $detailB = "{0} cookieless path-desync request(s); {1} returned 200. IPs: {2}" -f $bypassHits.Count, $okB.Count, $ipsB
            if ($okB.Count -gt 0) { Add-Finding 'COMPROMISED' 'CVE-2026-105519 logs' $detailB }
            else                  { Add-Finding 'SUSPICIOUS' 'CVE-2026-105519 logs' $detailB }
        } else {
            Add-Finding 'OK' 'CVE-2026-105519 logs' 'No cookieless path-desync bypass patterns found'
        }

        if ($uaHits.Count -gt 0) {
            $ipsUa = ($uaHits | Select-Object -ExpandProperty Ip -Unique | Select-Object -First 20) -join ', '
            Add-Finding 'SUSPICIOUS' 'Scanner User-Agent' ("{0} request(s) with NemesIIS-Scan/1.0 or nemesiis-py UA. IPs: {1}" -f $uaHits.Count, $ipsUa)
        } else {
            Add-Finding 'OK' 'Scanner User-Agent' 'No NemesIIS-Scan/1.0 or nemesiis-py User-Agents found'
        }

        if ($webadm.Count -gt 0) {
            Add-Finding 'SUSPICIOUS' 'aspnet_webadmin' ("{0} request(s) to aspnet_webadmin. Statuses: {1}" -f `
                $webadm.Count, (($webadm | Select-Object -ExpandProperty Status -Unique) -join ','))
        }
        if ($ipHits.Count -gt 0) {
            $grp = $ipHits | Group-Object BadIp | ForEach-Object { "{0} x{1}" -f $_.Name, $_.Count }
            Add-Finding 'SUSPICIOUS' 'Attacker IPs in IIS logs' ("Known attacker IPs/ranges seen: " + ($grp -join '; '))
        } else {
            Add-Finding 'OK' 'Attacker IPs in IIS logs' 'No known attacker IPs or 194.60.201.0/24 found'
        }
    }

    # ---------------- 1b. CVE-2026-105519 Exposure (Forms Auth in web.config) ----------------
    $formsApps = @()
    foreach ($w in $webRoots) {
        $wc = Join-Path $w 'web.config'
        if (Test-Path $wc) {
            $raw = Get-Content $wc -Raw
            if ($raw -match '(?i)<authentication[^>]+mode\s*=\s*["'']Forms["'']') {
                $formsApps += $wc
            }
        }
    }
    if ($formsApps.Count -gt 0) {
        Add-Finding 'WARN' 'CVE-2026-105519 exposure' ("Forms Authentication detected in: " + ($formsApps -join '; '))
    } else {
        Add-Finding 'INFO' 'CVE-2026-105519 exposure' 'No root web.config with Forms Authentication found'
    }
}

# ---------------- 2. Local user nmsadm + event 4720 ----------------
$null = & net user nmsadm 2>&1
if ($LASTEXITCODE -eq 0) { Add-Finding 'COMPROMISED' 'Local user' 'Local user "nmsadm" exists' }
else                     { Add-Finding 'OK' 'Local user' 'No local user "nmsadm"' }

$ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = $Since }
if ($ev) {
    foreach ($e in $ev) {
        $d = @{}
        ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $txt = "account '{0}' created by '{1}' at {2}" -f $d['TargetUserName'], $d['SubjectUserName'], $e.TimeCreated.ToString('s')
        if ($d['TargetUserName'] -eq 'nmsadm' -or ($d['TargetUserName'] -notmatch '\$$' -and $d['SubjectUserName'] -match '^(IIS APPPOOL|DefaultAppPool)|\$$')) {
            Add-Finding 'COMPROMISED' 'Event 4720' $txt
        } else {
            Add-Finding 'INFO' 'Event 4720' ($txt + ' - verify legitimate')
        }
    }
} else {
    Add-Finding 'OK' 'Event 4720' 'No user-creation events since start date'
}

# ---------------- 3. Firewall rules ----------------
$nmsRules = Get-NetFirewallRule | Where-Object { $_.DisplayName -like 'Nms*' -or $_.Name -like 'Nms*' }
if ($nmsRules) {
    foreach ($r in $nmsRules) { Add-Finding 'COMPROMISED' 'Firewall rule' ("Rule '{0}' (enabled={1}, dir={2}, action={3})" -f $r.DisplayName, $r.Enabled, $r.Direction, $r.Action) }
} else {
    Add-Finding 'OK' 'Firewall rule' 'No Nms* firewall rules'
}
$exposed = @()
foreach ($pf in (Get-NetFirewallPortFilter -Protocol TCP | Where-Object { (@($_.LocalPort) -contains '5985') -or (@($_.LocalPort) -contains '3389') })) {
    $r = $pf | Get-NetFirewallRule
    if ($r -and $r.Enabled -eq 'True' -and $r.Direction -eq 'Inbound' -and $r.Action -eq 'Allow') {
        $af = $r | Get-NetFirewallAddressFilter
        if (@($af.RemoteAddress) -contains 'Any') { $exposed += ("{0} (port {1})" -f $r.DisplayName, (@($pf.LocalPort) -join ',')) }
    }
}
if ($exposed.Count -gt 0) {
    Add-Finding 'WARN' 'WinRM/RDP exposure' ("Inbound allow-from-ANY rules for 5985/3389: " + ($exposed -join '; '))
}

# ---------------- 4. Registry ----------------
$lat = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy).LocalAccountTokenFilterPolicy
if ($lat -eq 1) { Add-Finding 'SUSPICIOUS' 'Registry' 'LocalAccountTokenFilterPolicy = 1 (confirm if intentional)' }
else            { Add-Finding 'OK' 'Registry' 'LocalAccountTokenFilterPolicy not set to 1' }

# ---------------- 5. Dropped files + hashes + new web scripts + .sorry ransomware ----------------
$tempDir = Join-Path $env:windir 'Temp'
$found = @(Get-ChildItem -Path $tempDir -Recurse -Force -File | Where-Object {
    $_.Name -like 'nms*.txt' -or $_.Name -ieq 'nms_stage.exe' -or $_.Name -ceq 'o' -or $_.Name -ceq 'e'
})
if ($found.Count -gt 0) {
    foreach ($f in $found) { Add-Finding 'COMPROMISED' 'Dropped file' ("{0} (created {1})" -f $f.FullName, $f.CreationTime.ToString('s')) }
} else {
    Add-Finding 'OK' 'Dropped file' 'No nms*.txt / nms_stage.exe / o / e in Windows\Temp'
}

$sorryFiles = @()
foreach ($p in (@($tempDir) + $webRoots)) {
    $sorryFiles += Get-ChildItem -Path $p -Recurse -Force -File -Filter '*.sorry' | Where-Object { $_.LastWriteTime -ge $Since } | Select-Object -First 20
}
if ($sorryFiles.Count -gt 0) {
    Add-Finding 'COMPROMISED' 'Ransomware (.sorry)' ("Found {0}+ .sorry file(s), e.g.: {1}" -f $sorryFiles.Count, $sorryFiles[0].FullName)
} else {
    Add-Finding 'OK' 'Ransomware (.sorry)' 'No .sorry encrypted files found in Temp or web roots'
}

$hashCandidates = @()
$hashCandidates += Get-ChildItem -Path $tempDir -Recurse -Force -File | Where-Object { $_.Length -lt 100MB } | Select-Object -First 3000
foreach ($w in $webRoots) {
    $hashCandidates += Get-ChildItem -Path $w -Recurse -File -Include *.aspx,*.ashx,*.asmx,*.asp,*.exe,*.dll |
        Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since } | Select-Object -First 3000
}
$hashHit = $false
foreach ($f in ($hashCandidates | Sort-Object FullName -Unique)) {
    $h = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash
    if ($h -and ($BadHashes -contains $h.ToLower())) {
        $hashHit = $true
        Add-Finding 'COMPROMISED' 'SHA256 match' ("{0} matches malicious hash {1}" -f $f.FullName, $h.ToLower())
    }
}
if (-not $hashHit) { Add-Finding 'OK' 'SHA256 match' ("Hashed {0} file(s) - no known malicious hash" -f $hashCandidates.Count) }

foreach ($w in $webRoots) {
    Get-ChildItem -Path $w -Recurse -File -Include *.aspx,*.ashx,*.asmx,*.asp |
        Where-Object { $_.CreationTime -ge $Since } | Select-Object -First 50 | ForEach-Object {
            Add-Finding 'WARN' 'New web script' ("{0} created {1} - verify deployment" -f $_.FullName, $_.CreationTime.ToString('s'))
        }
}

# ---------------- 6. Defender detections ----------------
$defHit = $false
if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
    $names = @{}
    Get-MpThreat | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName }
    $det = Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $Since }
    foreach ($d in $det) {
        $n = $names[[string]$d.ThreatID]
        if ($n -match $DefenderNames) {
            $defHit = $true
            Add-Finding 'COMPROMISED' 'Defender detection' ("{0} at {1}" -f $n, $d.InitialDetectionTime.ToString('s'))
        }
    }
}
$defEv = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116,1117; StartTime = $Since } |
    Where-Object { $_.Message -match $DefenderNames }
foreach ($e in ($defEv | Select-Object -First 20)) {
    $defHit = $true
    $nm = [regex]::Match($e.Message, "(?i)(Exploit:\S*(IISNemes|IISMemLeak|IISLeak)\S*|Trojan:\S*(AsyncRat|SuspWebShellz)\S*)").Value
    Add-Finding 'COMPROMISED' 'Defender event' ("Event {0} at {1}: {2}" -f $e.Id, $e.TimeCreated.ToString('s'), $nm)
}
if (-not $defHit) { Add-Finding 'OK' 'Defender' 'No IISNemes / IISMemLeak / IISLeak / AsyncRat / SuspWebShellz detections found' }

# ---------------- 7. w3wp.exe crashes (CVE-2026-105519 side-effect) ----------------
if ($iisPresent) {
    $crashes = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $Since } |
        Where-Object { $_.Message -match 'w3wp\.exe' })
    if ($crashes.Count -gt 0) {
        Add-Finding 'WARN' 'w3wp.exe crashes' ("{0} w3wp.exe crash event(s) since {1} (can indicate CVE-2026-105519 probes)" -f $crashes.Count, $Since.ToString('yyyy-MM-dd'))
    } else {
        Add-Finding 'OK' 'w3wp.exe crashes' 'No w3wp.exe crash events (Event 1000) since start date'
    }
}

# ---------------- 8. Active connections to attacker IPs / 194.60.201.0/24 ----------------
$conn = Get-NetTCPConnection | Where-Object { ($BadIPs -contains $_.RemoteAddress) -or ($_.RemoteAddress -like '194.60.201.*') }
if ($conn) {
    foreach ($c in $conn) { Add-Finding 'SUSPICIOUS' 'Active connection' ("{0}:{1} state={2} pid={3}" -f $c.RemoteAddress, $c.RemotePort, $c.State, $c.OwningProcess) }
} else {
    Add-Finding 'OK' 'Active connection' 'No current TCP connections to known attacker IPs or 194.60.201.0/24'
}

# ---------------- 9. Patch status (BOTH CVEs) & Reboot check ----------------
if ($iisPresent) {
    $build = [int]$os.BuildNumber
    $allHotfixes = Get-HotFix

    # Check CVE-2026-142748 (.NET Dec 8)
    if ($DotNetPatchKBs.ContainsKey($build)) {
        $instDotNet = @($allHotfixes | Where-Object { $DotNetPatchKBs[$build] -contains $_.HotFixID })
        if ($instDotNet.Count -gt 0) {
            Add-Finding 'OK' 'Patch CVE-2026-142748' ("Installed: " + (($instDotNet.HotFixID) -join ', '))
        } else {
            Add-Finding 'WARN' 'Patch CVE-2026-142748' ("Missing .NET fix ({0}) for build {1} - VULNERABLE to NemesIIS" -f ($DotNetPatchKBs[$build] -join '/'), $build)
        }
    } else {
        Add-Finding 'INFO' 'Patch CVE-2026-142748' "OS build $build not in KB table - verify manually"
    }

    # Check CVE-2026-105519 (OOB Windows Dec 10)
    if ($OobIisPatchKBs.ContainsKey($build)) {
        $instOob = @($allHotfixes | Where-Object { $OobIisPatchKBs[$build] -contains $_.HotFixID })
        if ($instOob.Count -gt 0) {
            Add-Finding 'OK' 'Patch CVE-2026-105519' ("Installed: " + (($instOob.HotFixID) -join ', '))
        } else {
            Add-Finding 'WARN' 'Patch CVE-2026-105519' ("Missing OOB IIS fix ({0}) for build {1} - VULNERABLE to CVE-2026-105519" -f ($OobIisPatchKBs[$build] -join '/'), $build)
        }
    } else {
        Add-Finding 'INFO' 'Patch CVE-2026-105519' "OS build $build not in KB table - verify manually"
    }

    if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
        Add-Finding 'WARN' 'Reboot' 'Reboot pending - security updates are NOT active until full server restart'
    } else {
        Add-Finding 'OK' 'Reboot' ("No reboot pending (LastBoot: {0})" -f $os.LastBootUpTime.ToString('s'))
    }
}

# ---------------- Verdict ----------------
$cCnt = @($script:Findings | Where-Object { $_.Severity -eq 'COMPROMISED' }).Count
$sCnt = @($script:Findings | Where-Object { $_.Severity -eq 'SUSPICIOUS' }).Count
$wCnt = @($script:Findings | Where-Object { $_.Severity -eq 'WARN' }).Count

Write-Host ''
if ($cCnt -gt 0) {
    $verdictLine = "VERDICT: LIKELY COMPROMISED ($cCnt strong, $sCnt suspicious, $wCnt warnings) - preserve evidence first, then isolate, clean & rotate machineKey/passwords."
    Write-Host $verdictLine -ForegroundColor Red
    $code = 2
} elseif ($sCnt -gt 0) {
    $verdictLine = "VERDICT: SUSPICIOUS ($sCnt suspicious, $wCnt warnings) - investigate manually."
    Write-Host $verdictLine -ForegroundColor Yellow
    $code = 1
} else {
    $verdictLine = "VERDICT: no indicators found ($wCnt warnings). Verify both patches + reboot, and rotate machineKey if ever exposed."
    Write-Host $verdictLine -ForegroundColor Green
    $code = 0
}

# ---------------- Save TXT report to current user's Desktop ----------------
$desktop = [Environment]::GetFolderPath('Desktop')
if (-not $desktop) { $desktop = Join-Path $env:USERPROFILE 'Desktop' }

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$txtReport = Join-Path $desktop ("NemeSweep_{0}_{1}.txt" -f $env:COMPUTERNAME, $stamp)

$reportLines = @(
    "=== NemeSweep | IIS Dec-2026 CVE Check (CVE-2026-142748 & CVE-2026-105519) ==="
    "Host: $env:COMPUTERNAME | OS: $($os.Caption) (Build $($os.BuildNumber))"
    "Run:  $(Get-Date -Format 's') | Since: $($Since.ToString('yyyy-MM-dd'))"
    ""
)
foreach ($f in $script:Findings) {
    $reportLines += ("[{0}] {1}: {2}" -f $f.Severity, $f.Check, $f.Detail)
}
$reportLines += ""
$reportLines += $verdictLine

try {
    if (-not (Test-Path $desktop)) { New-Item -Path $desktop -ItemType Directory -Force | Out-Null }
    $reportLines | Set-Content -Path $txtReport -Encoding UTF8
    Write-Host "Report saved to: $txtReport" -ForegroundColor Cyan
} catch {
    Write-Host "[WARN] Could not save report to $txtReport : $($_.Exception.Message)" -ForegroundColor Yellow
}

if ($ReportPath) {
    try { $script:Findings | ConvertTo-Json -Depth 3 | Set-Content -Path $ReportPath -Encoding UTF8 } catch {}
}
exit $code
