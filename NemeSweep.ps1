<#
.SYNOPSIS
    NemeSweep - Read-only IOC & patch check for CVE-2026-142748 (NemesIIS / NEMGUARD)
    and CVE-2026-105519 (IIS Auth Bypass) on Windows Server 2016, 2019, 2022, and 2025.

.DESCRIPTION
    Checks:
      1. IIS logs (UTF-8) for CVE-2026-142748 (#If, %E2%80%A8/A9, decoded U+2028/U+2029 & curly quotes, /.../),
         NEMGUARD self-patch (_useLegacyPathHandling, AppContextSwitches, nemesiis-local-guard),
         CVE-2026-105519 (cookieless session + path traversal / desync), scanner UAs, and known attacker IPs
         (local incident report + watchTowr Labs + Lupovis NEMGUARD).
      2. ASP.NET build artifacts (*.compiled) in Temporary ASP.NET Files for injected U+2028/U+2029 virtualPath.
      3. web.config exposure check for ASP.NET Forms Authentication (CVE-2026-105519).
      4. Running processes (Win32_Process) for NEMGUARD PowerShell guard / Chrome-2.exe.
      5. Local user nmsadm + Security Event 4720 + Security Event 4688 (w3wp.exe child processes & obfuscated certutil).
      6. Nms* firewall rules + WinRM/RDP exposure + LocalAccountTokenFilterPolicy registry value.
      7. Dropped files (nms*, poc_nemesiis_rce.txt, o_yavah0.txt, C:\ProgramData\b\p.ps1, 1hu1.exe,
         w.exe/wx.exe/xm.log, Chrome-2.exe, C:\tmp\system, .sorry) + SHA256 hashes + new web scripts.
      8. Defender detections (IISNemes, AsyncRat, SuspWebShellz, IISMemLeak, IISLeak).
      9. w3wp.exe crash events (Application 1000).
     10. Active TCP connections to known attacker IPs & C2 servers.
     11. Patch status for BOTH CVEs (Server 2016/2019/2022/2025) + pending reboot.
     12. Automatically saves a TXT report to the running user's Desktop.

    Makes NO changes to the system. Pure ASCII source (safe for copy/paste & RDP).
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
    # Local incident report (Priority)
    '104.168.114.154','107.189.10.95','23.94.139.112','43.92.123.8','142.202.189.81','157.254.222.237',
    '2.26.145.136','103.36.121.196','103.47.145.180','51.146.240.30','176.65.149.139','103.190.178.65',
    '68.183.213.199','154.40.43.73','46.101.104.156','51.158.203.95','189.24.5.165','51.84.148.170',
    '217.9.250.102','130.12.182.25','45.12.53.205',
    # watchTowr Labs - Malware Payload / C2 Hosts
    '194.60.201.40','2.57.122.129',
    # watchTowr Labs - Source IPs
    '187.15.134.252','68.164.5.119','27.130.115.161','77.216.191.205','74.208.24.179',
    '134.209.196.5','134.209.214.41','137.184.195.44','138.197.154.169','143.110.248.102',
    '159.65.90.60','159.223.33.120','162.243.114.228','178.62.196.82','178.128.46.165','64.227.158.5',
    '143.198.48.159','143.198.150.210','146.190.35.59','64.23.190.1','147.182.206.187',
    '185.220.100.242','185.220.100.244','185.220.101.130','185.220.101.184',
    '192.42.116.17','192.42.116.49','192.42.116.52','192.42.116.94','192.42.116.98',
    '178.20.55.16','203.55.81.2','162.33.179.204','89.117.1.18','42.200.172.254','172.86.84.235',
    # Lupovis - NEMGUARD crew
    '89.40.145.75','135.148.169.50','54.36.62.45'
)

if ($ExtraIpsFile -and (Test-Path $ExtraIpsFile)) {
    $extra = Get-Content $ExtraIpsFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' }
    if ($extra) { $BadIPs = @($BadIPs + $extra | Sort-Object -Unique) }
}

$BadHashes = @(
    # Local incident report
    'd7a626dcd4a3ccfc0ab8ed4823d734731ed0578663b25130f65c50d9af6bdddc',
    '87a1fc265bc2a5c3ce607f988853c93adf5ebf70624fc7ffba38d0445db8aaa9',
    # watchTowr Labs (1hu1.exe, Online.dll, inst178490.hta, p.ps1, w.exe/wx.exe)
    '62521ed82230a0ea3b995bd11719521e5bf17abb70f67a94d01fb638ab79ed45',
    '581a0c3368a327af66becd559c2741d7ef92e9c52ace9526b8f2bc8867e9cb7d',
    '43acb92c5b662f95037a3fa7cfe5fb321c4907364e120b6e13e2ed42c024bd21',
    'b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe',
    'd2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1',
    # Lupovis NEMGUARD (Chrome-2.exe)
    '30d8a30a0a9606cf7b4813eed6ed7f7e031b899718f608194a0a90364caeff8f'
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

# Build Unicode character classes safely in pure ASCII
$uQuote = "[$([char]0x201C)$([char]0x201D)$([char]0xFF02)]"
$uSep   = "[$([char]0x2028)$([char]0x2029)]"

$badIpPatterns = @($BadIPs | ForEach-Object { [regex]::Escape($_) }) + @('194\.60\.201\.\d{1,3}')
$ipRegex       = '(?<![\d.])(' + ($badIpPatterns -join '|') + ')(?![\d.])'
$nemesRegex    = "(?i)((%23|#)(end)?if\b|%e2%80%a[89]|/\.\.\./|$uQuote[^ ]{0,24},[^ ]{1,24}\)[^ ]{0,24}$uSep|$uSep)"
$nemguardRegex = '(?i)(_useLegacyPathHandling|AppContextSwitches|nemesiis-local-guard)'
$bypassRegex   = '(?i)\([xs]\([^)]+\)\)[^\s]*(\.\.\?|\\|\.\.%5c|%5c\.\.)'
$badUaRegex    = '(?i)(NemesIIS-Scan/1\.0|nemesiis-py|nemesiis-cve-2026-142748-poc)'
$combined      = "(?i)((%23|#)(end)?if\b|%e2%80%a[89]|/\.\.\./|aspnet_webadmin|\([xs]\([^)]+\)\)|_useLegacyPathHandling|AppContextSwitches|nemesiis-local-guard|nemesiis-cve-2026-142748-poc|NemesIIS-Scan/1\.0|nemesiis-py|$uSep)|$ipRegex"

# ---------------- Preconditions ----------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "=== NemeSweep | IIS Dec-2026 CVE Check (CVE-2026-142748 / NEMGUARD & CVE-2026-105519) ==="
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

# ---------------- 1. IIS logs: CVE-2026-142748, NEMGUARD, CVE-2026-105519, UAs & Attacker IPs ----------------
if ($iisPresent) {
    $logFiles = @()
    foreach ($d in $logDirs) {
        $logFiles += Get-ChildItem -Path $d -Recurse -Filter *.log -File | Where-Object { $_.LastWriteTime -ge $Since }
    }
    if ($logFiles.Count -eq 0) {
        Add-Finding 'WARN' 'IIS logs' 'No IIS log files found since start date (logs missing or cleared?)'
    } else {
        $nemesHits    = New-Object System.Collections.Generic.List[object]
        $nemguardHits = New-Object System.Collections.Generic.List[object]
        $bypassHits   = New-Object System.Collections.Generic.List[object]
        $uaHits       = New-Object System.Collections.Generic.List[object]
        $webadm       = New-Object System.Collections.Generic.List[object]
        $ipHits       = New-Object System.Collections.Generic.List[object]

        foreach ($f in $logFiles) {
            $hdr = Select-String -Path $f.FullName -Pattern '^#Fields:' -List
            $fields = @()
            if ($hdr) { $fields = ($hdr.Line -replace '^#Fields:\s*', '').Trim() -split '\s+' }
            $iStatus = [array]::IndexOf($fields, 'sc-status')
            $iIp     = [array]::IndexOf($fields, 'c-ip')
            $iDate   = [array]::IndexOf($fields, 'date')
            $iTime   = [array]::IndexOf($fields, 'time')

            $hits = Select-String -Path $f.FullName -Encoding UTF8 -Pattern $combined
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
                if ($line -match $nemguardRegex)    { $nemguardHits.Add($o) }
                if ($line -match $bypassRegex)      { $bypassHits.Add($o) }
                if ($line -match $badUaRegex)       { $uaHits.Add($o) }
                if ($line -match 'aspnet_webadmin') { $webadm.Add($o) }
                foreach ($im in [regex]::Matches($line, $ipRegex)) {
                    $ipHits.Add([pscustomobject]@{ BadIp = $im.Value; When = "$date $time"; Status = $status; File = $f.Name })
                }
            }
        }
        Add-Finding 'INFO' 'IIS logs' ("Scanned {0} log file(s) in UTF-8. Timestamps are UTC (Israel = UTC+2)" -f $logFiles.Count)

        if ($nemesHits.Count -gt 0) {
            $ok = @($nemesHits | Where-Object { $_.Status -eq '200' })
            $when = $nemesHits | Sort-Object When
            $ips = ($nemesHits | Select-Object -ExpandProperty Ip -Unique | Select-Object -First 20) -join ', '
            $detail = "{0} NemesIIS pattern request(s); {1} returned 200. First: {2} UTC, last: {3} UTC. IPs: {4}" -f `
                $nemesHits.Count, $ok.Count, $when[0].When, $when[-1].When, $ips
            if ($ok.Count -gt 0) { Add-Finding 'COMPROMISED' 'CVE-2026-142748 logs' $detail }
            else                 { Add-Finding 'SUSPICIOUS' 'CVE-2026-142748 logs' ($detail + ' (no 200 seen - attempts only)') }
        } else {
            Add-Finding 'OK' 'CVE-2026-142748 logs' 'No NemesIIS exploit patterns (#If / U+2028 / U+2029 / /.../) found'
        }

        if ($nemguardHits.Count -gt 0) {
            $ipsNg = ($nemguardHits | Select-Object -ExpandProperty Ip -Unique | Select-Object -First 20) -join ', '
            Add-Finding 'COMPROMISED' 'NEMGUARD logs' ("{0} NEMGUARD self-patch/local-guard request(s) (_useLegacyPathHandling / AppContextSwitches / nemesiis-local-guard). IPs: {1}" -f $nemguardHits.Count, $ipsNg)
        } else {
            Add-Finding 'OK' 'NEMGUARD logs' 'No NEMGUARD self-patch or nemesiis-local-guard requests found'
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
            Add-Finding 'SUSPICIOUS' 'Scanner User-Agent' ("{0} request(s) with NemesIIS scanner/PoC UA. IPs: {1}" -f $uaHits.Count, $ipsUa)
        } else {
            Add-Finding 'OK' 'Scanner User-Agent' 'No known NemesIIS scanner/PoC User-Agents found'
        }

        if ($webadm.Count -gt 0) {
            Add-Finding 'SUSPICIOUS' 'aspnet_webadmin' ("{0} request(s) to aspnet_webadmin. Statuses: {1}" -f `
                $webadm.Count, (($webadm | Select-Object -ExpandProperty Status -Unique) -join ','))
        }
        if ($ipHits.Count -gt 0) {
            $grp = $ipHits | Group-Object BadIp | ForEach-Object { "{0} x{1}" -f $_.Name, $_.Count }
            Add-Finding 'SUSPICIOUS' 'Attacker IPs in IIS logs' ("Known attacker IPs/ranges seen: " + ($grp -join '; '))
        } else {
            Add-Finding 'OK' 'Attacker IPs in IIS logs' 'No known attacker IPs (Priority + watchTowr + Lupovis) found'
        }
    }

    # ---------------- 1b. ASP.NET .compiled build artifacts (watchTowr forensic check) ----------------
    $aspTempRoots = @(
        "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
        "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
        "$env:windir\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files",
        "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files"
    ) | Where-Object { Test-Path $_ }

    $compiledHits = @()
    foreach ($r in $aspTempRoots) {
        $compiledHits += Get-ChildItem -LiteralPath $r -Recurse -Force -Filter '*.compiled' -File |
            Select-String -Encoding UTF8 -List -Pattern "virtualPath=`"[^`"]*$uSep"
    }
    if ($compiledHits.Count -gt 0) {
        foreach ($ch in ($compiledHits | Select-Object -First 20)) {
            Add-Finding 'COMPROMISED' 'ASP.NET .compiled artifact' ("Injected U+2028/U+2029 virtualPath in: " + $ch.Path)
        }
    } else {
        Add-Finding 'OK' 'ASP.NET .compiled artifact' 'No malicious U+2028/U+2029 .compiled build records found'
    }

    # ---------------- 1c. CVE-2026-105519 Exposure (Forms Auth in web.config) ----------------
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

# ---------------- 2. Running processes (NEMGUARD PowerShell guard / Chrome-2.exe) ----------------
$suspProcs = @(Get-CimInstance Win32_Process | Where-Object {
    ($_.Name -ieq 'Chrome-2.exe') -or
    ($_.CommandLine -match '(?i)(NEMGUARD|NEMESIIS-EXEC|NEMESIIS-RUN|nemesiis-local-guard|alphaprod\.s3\.amazonaws)') -or
    ($_.Name -match '(?i)^(powershell|pwsh)\.exe$' -and $_.CommandLine -match '(?i)GzipStream' -and $_.CommandLine -match '(?i)(Hidden|FromBase64String)')
})
if ($suspProcs.Count -gt 0) {
    foreach ($sp in $suspProcs) {
        Add-Finding 'COMPROMISED' 'Running process' ("PID {0} ({1}): {2}" -f $sp.ProcessId, $sp.Name, ($sp.CommandLine -replace '\s+', ' ').Substring(0, [Math]::Min(180, ($sp.CommandLine -replace '\s+', ' ').Length)))
    }
} else {
    Add-Finding 'OK' 'Running process' 'No NEMGUARD PowerShell guard or Chrome-2.exe process running'
}

# ---------------- 3. Local user nmsadm + Event 4720 + Event 4688 ----------------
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

if ($iisPresent) {
    $ev4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since }
    $suspChildren = New-Object System.Collections.Generic.List[string]
    foreach ($e in $ev4688) {
        $d = @{}
        ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $cmdLine = [string]$d['CommandLine']
        if (($d['ParentProcessName'] -like '*\w3wp.exe' -and $d['NewProcessName'] -match '(?i)\\(cmd|powershell|pwsh|whoami|mshta|certutil|vbc)\.exe$') -or
            ($cmdLine -match '(?i)(NEMGUARD|c"e""r""t""u""t""i""l"|Chrome-2\.exe)')) {
            $suspChildren.Add(("{0} spawned {1} at {2}" -f $d['SubjectUserName'], (Split-Path $d['NewProcessName'] -Leaf), $e.TimeCreated.ToString('s')))
        }
    }
    if ($suspChildren.Count -gt 0) {
        Add-Finding 'SUSPICIOUS' 'Event 4688 (w3wp/NEMGUARD)' ("{0} suspicious process event(s): {1}" -f $suspChildren.Count, (($suspChildren | Select-Object -First 10) -join '; '))
    } else {
        Add-Finding 'OK' 'Event 4688 (w3wp/NEMGUARD)' 'No suspicious w3wp.exe/NEMGUARD process events in Security log (requires 4688 auditing)'
    }
}

# ---------------- 4. Firewall rules ----------------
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

# ---------------- 5. Registry ----------------
$lat = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy).LocalAccountTokenFilterPolicy
if ($lat -eq 1) { Add-Finding 'SUSPICIOUS' 'Registry' 'LocalAccountTokenFilterPolicy = 1 (confirm if intentional)' }
else            { Add-Finding 'OK' 'Registry' 'LocalAccountTokenFilterPolicy not set to 1' }

# ---------------- 6. Dropped files + hashes + new web scripts + .sorry ransomware ----------------
$tempDir    = Join-Path $env:windir 'Temp'
$inetsrvDir = Join-Path $env:windir 'System32\inetsrv'
$pdPoller   = 'C:\ProgramData\b\p.ps1'
$tmpSystem  = Join-Path $env:SystemDrive 'tmp\system'

$found = @()
if (Test-Path $pdPoller)  { $found += Get-Item $pdPoller -Force }
if (Test-Path $tmpSystem) { Add-Finding 'COMPROMISED' 'Dropped folder' ("NEMGUARD working folder exists: $tmpSystem") }

$found += Get-ChildItem -Path $tempDir -Recurse -Force -File | Where-Object {
    $_.Name -like 'nms*.txt' -or $_.Name -ieq 'nms_stage.exe' -or $_.Name -ceq 'o' -or $_.Name -ceq 'e' -or
    $_.Name -ieq 'poc_nemesiis_rce.txt' -or $_.Name -ieq 'o_yavah0.txt' -or
    $_.Name -ieq '1hu1.exe' -or $_.Name -ieq 'inst178490.hta' -or
    $_.Name -ieq 'w.exe' -or $_.Name -ieq 'wx.exe' -or $_.Name -ieq 'xm.log' -or
    $_.Name -ieq 'Chrome-2.exe'
}
foreach ($dir in (@($inetsrvDir, 'C:\ProgramData\b', $tmpSystem) + $webRoots | Where-Object { Test-Path $_ })) {
    $found += Get-ChildItem -Path $dir -Force -File | Where-Object {
        $_.Name -ieq '1hu1.exe' -or $_.Name -ieq 'w.exe' -or $_.Name -ieq 'wx.exe' -or
        $_.Name -ieq 'xm.log' -or $_.Name -ieq 'Chrome-2.exe' -or $_.Name -ieq 'lake'
    }
}
if ($found.Count -gt 0) {
    foreach ($f in ($found | Sort-Object FullName -Unique)) {
        Add-Finding 'COMPROMISED' 'Dropped file' ("{0} (created {1})" -f $f.FullName, $f.CreationTime.ToString('s'))
    }
} else {
    Add-Finding 'OK' 'Dropped file' 'No known dropped files (nms*, Chrome-2.exe, lake, p.ps1, 1hu1.exe, w/wx.exe) found'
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
if (Test-Path 'C:\ProgramData\b') {
    $hashCandidates += Get-ChildItem -Path 'C:\ProgramData\b' -Recurse -Force -File | Where-Object { $_.Length -lt 100MB }
}
foreach ($w in $webRoots) {
    $hashCandidates += Get-ChildItem -Path $w -Recurse -File -Include *.aspx,*.ashx,*.asmx,*.asp,*.exe,*.dll,*.ps1,*.hta |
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

# ---------------- 7. Defender detections ----------------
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

# ---------------- 8. w3wp.exe crashes (CVE-2026-105519 side-effect) ----------------
if ($iisPresent) {
    $crashes = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $Since } |
        Where-Object { $_.Message -match 'w3wp\.exe' })
    if ($crashes.Count -gt 0) {
        Add-Finding 'WARN' 'w3wp.exe crashes' ("{0} w3wp.exe crash event(s) since {1} (can indicate CVE-2026-105519 probes)" -f $crashes.Count, $Since.ToString('yyyy-MM-dd'))
    } else {
        Add-Finding 'OK' 'w3wp.exe crashes' 'No w3wp.exe crash events (Event 1000) since start date'
    }
}

# ---------------- 9. Active connections to attacker IPs / C2 ----------------
$conn = Get-NetTCPConnection | Where-Object { ($BadIPs -contains $_.RemoteAddress) -or ($_.RemoteAddress -like '194.60.201.*') }
if ($conn) {
    foreach ($c in $conn) { Add-Finding 'SUSPICIOUS' 'Active connection' ("{0}:{1} state={2} pid={3}" -f $c.RemoteAddress, $c.RemotePort, $c.State, $c.OwningProcess) }
} else {
    Add-Finding 'OK' 'Active connection' 'No current TCP connections to known attacker IPs or C2 hosts'
}

# ---------------- 10. Patch status (BOTH CVEs) & Reboot check ----------------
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
    "=== NemeSweep | IIS Dec-2026 CVE Check (CVE-2026-142748 / NEMGUARD & CVE-2026-105519) ==="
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
