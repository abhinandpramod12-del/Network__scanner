<#
.SYNOPSIS
    Scans a local IPv4 /24 subnet for live hosts, hostnames, MAC/vendors, and common open ports.

.DESCRIPTION
    Uses Nmap when available (with XML parsing for structured output) and falls back to
    native .NET async ICMP ping + ARP table + reverse DNS + async TCP port checks.
    Exports results to CSV and JSON in the output directory and prints a console summary.

.PARAMETER Subnet
    CIDR subnet to scan (default: 192.168.1.0/24).

.PARAMETER Gateway
    Gateway IPv4 address for annotation (default: 192.168.1.1).

.PARAMETER LocalIP
    Local host IPv4 address for annotation (default: 192.168.1.185).

.PARAMETER OutputDir
    Directory where CSV/JSON/XML reports are saved (default: <ScriptDir>\reports).

.PARAMETER CommonPorts
    Ports checked in PowerShell fallback mode or when -UseFallback is set.

.PARAMETER UseFallback
    Force the native PowerShell/.NET scanner instead of Nmap.
#>
[CmdletBinding()]
param(
    [string]$Subnet = "192.168.1.0/24",
    [string]$Gateway = "192.168.1.1",
    [string]$LocalIP = "192.168.1.185",
    [string]$OutputDir = "",
    [int[]]$CommonPorts = @(21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 548, 554, 1883, 3306, 3389, 5000, 5353, 8000, 8080, 8443, 9100),
    [switch]$UseFallback
)

$ErrorActionPreference = "Stop"

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $scriptRoot "reports"
}
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csvPath = Join-Path $OutputDir "network_scan_$timestamp.csv"
$jsonPath = Join-Path $OutputDir "network_scan_$timestamp.json"
$xmlPath = Join-Path $OutputDir "nmap_raw_$timestamp.xml"

function Find-NmapExecutable {
    $cmd = Get-Command nmap.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        "C:\Program Files (x86)\Nmap\nmap.exe",
        "C:\Program Files\Nmap\nmap.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

function Get-HostRole {
    param([string]$IP)
    if ($IP -eq $Gateway) { return "Gateway" }
    if ($IP -eq $LocalIP) { return "This Host" }
    return "LAN Device"
}

function Get-HostIpv4SortKey {
    param([string]$IP)
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($IP, [ref]$parsed)) {
        $bytes = $parsed.GetAddressBytes()
        return ([uint32]$bytes[0] -shl 24) -bor ([uint32]$bytes[1] -shl 16) -bor ([uint32]$bytes[2] -shl 8) -bor [uint32]$bytes[3]
    }
    return [uint32]::MaxValue
}

function Get-ArpMap {
    $map = @{}
    try {
        $neighbors = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne "00-00-00-00-00-00" -and $_.State -ne "Unreachable" }
        foreach ($n in $neighbors) {
            $map[$n.IPAddress] = ($n.LinkLayerAddress -replace "-", ":").ToUpper()
        }
    } catch {
        # Fallback to arp -a if Get-NetNeighbor is unavailable
        $arpLines = arp -a 2>$null
        foreach ($line in $arpLines) {
            if ($line -match "^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})\s+") {
                $map[$matches[1]] = ($matches[2] -replace "-", ":").ToUpper()
            }
        }
    }
    return $map
}

function Resolve-HostnameSafe {
    param([string]$IP)
    try {
        $entry = [System.Net.Dns]::GetHostEntry($IP)
        if ($entry -and $entry.HostName -and $entry.HostName -ne $IP) {
            return $entry.HostName
        }
    } catch {
        # Reverse DNS lookup failed or timed out
    }
    return ""
}

function Invoke-NmapScan {
    param(
        [string]$NmapPath,
        [string]$TargetSubnet,
        [string]$XmlOutputPath
    )

    Write-Host "[*] Running Nmap host discovery + common port scan on $TargetSubnet..." -ForegroundColor Cyan
    $portList = ($CommonPorts | Sort-Object -Unique) -join ","
    $nmapArgs = @(
        "-sT",
        "-T4",
        "-p", $portList,
        "-PE",
        "-PS22,80,443,445,3389",
        "-PA80,443",
        "-R",
        "--open",
        "-oX", $XmlOutputPath,
        $TargetSubnet
    )

    & $NmapPath @nmapArgs | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $XmlOutputPath)) {
        throw "Nmap exited with code $LASTEXITCODE"
    }

    [xml]$doc = Get-Content -Path $XmlOutputPath -Raw
    $arpMap = Get-ArpMap
    $results = @()

    foreach ($h in $doc.nmaprun.host) {
        if ($h.status.state -ne "up") { continue }

        $ip = ""
        $mac = ""
        $vendor = ""
        foreach ($addr in $h.address) {
            if ($addr.addrtype -eq "ipv4") { $ip = $addr.addr }
            elseif ($addr.addrtype -eq "mac") {
                $mac = $addr.addr.ToUpper()
                if ($addr.vendor) { $vendor = $addr.vendor }
            }
        }
        if (-not $ip) { continue }

        if (-not $mac -and $arpMap.ContainsKey($ip)) {
            $mac = $arpMap[$ip]
        }

        $hostname = ""
        if ($h.hostnames -and $h.hostnames.hostname) {
            $firstHost = @($h.hostnames.hostname)[0]
            if ($firstHost.name) { $hostname = $firstHost.name }
        }
        if (-not $hostname) {
            $hostname = Resolve-HostnameSafe -IP $ip
        }

        $openPorts = @()
        if ($h.ports -and $h.ports.port) {
            foreach ($p in @($h.ports.port)) {
                if ($p.state.state -eq "open") {
                    $svcName = if ($p.service -and $p.service.name) { $p.service.name } else { "" }
                    if ($svcName) {
                        $openPorts += "$($p.portid)/$svcName"
                    } else {
                        $openPorts += "$($p.portid)"
                    }
                }
            }
        }

        $results += [PSCustomObject]@{
            IPAddress = $ip
            Role      = Get-HostRole -IP $ip
            Hostname  = $hostname
            MAC       = $mac
            Vendor    = $vendor
            OpenPorts = ($openPorts -join ", ")
            Scanner   = "Nmap"
        }
    }

    return $results
}

function Get-SubnetHosts {
    param([string]$Cidr)
    if ($Cidr -notmatch "^(\d+\.\d+\.\d+\.\d+)/(\d+)$") {
        throw "Invalid CIDR format '$Cidr'. Expected e.g. 192.168.1.0/24."
    }

    $baseIp = [System.Net.IPAddress]::Parse($matches[1]).GetAddressBytes()
    [int]$prefix = $matches[2]
    if ($prefix -lt 16 -or $prefix -gt 30) {
        throw "Prefix /$prefix is outside safe local scan range (/16 to /30)."
    }

    [uint32]$ipInt = ([uint32]$baseIp[0] -shl 24) -bor ([uint32]$baseIp[1] -shl 16) -bor ([uint32]$baseIp[2] -shl 8) -bor [uint32]$baseIp[3]
    [uint32]$mask = ([uint32]::MaxValue) -shl (32 - $prefix)
    [uint32]$network = $ipInt -band $mask
    [uint32]$broadcast = $network -bor (-bnot $mask)

    $ips = New-Object System.Collections.Generic.List[string]
    for ([uint32]$i = $network + 1; $i -lt $broadcast; $i++) {
        $b0 = ($i -shr 24) -band 0xFF
        $b1 = ($i -shr 16) -band 0xFF
        $b2 = ($i -shr 8) -band 0xFF
        $b3 = $i -band 0xFF
        $ips.Add("$b0.$b1.$b2.$b3")
    }
    return $ips
}

function Test-TcpPortAsync {
    param(
        [string]$IP,
        [int]$Port,
        [int]$TimeoutMs = 350
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($IP, $Port)
        if ($task.Wait($TimeoutMs) -and $client.Connected) {
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Invoke-PowerShellFallbackScan {
    param([string]$TargetSubnet)

    Write-Host "[*] Running native PowerShell/.NET scan on $TargetSubnet..." -ForegroundColor Cyan
    $hosts = Get-SubnetHosts -Cidr $TargetSubnet

    # Async ICMP sweep across the subnet
    $pingTasks = @{}
    $pingers = New-Object System.Collections.Generic.List[System.Net.NetworkInformation.Ping]
    try {
        foreach ($ip in $hosts) {
            $pinger = New-Object System.Net.NetworkInformation.Ping
            $pingers.Add($pinger)
            $pingTasks[$ip] = $pinger.SendPingAsync($ip, 500)
        }
        [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$pingTasks.Values)
    } finally {
        foreach ($p in $pingers) { $p.Dispose() }
    }

    $arpMap = Get-ArpMap
    $liveIps = New-Object System.Collections.Generic.HashSet[string]
    foreach ($ip in $hosts) {
        $reply = $pingTasks[$ip].Result
        if ($reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
            [void]$liveIps.Add($ip)
        } elseif ($arpMap.ContainsKey($ip) -or $ip -eq $LocalIP -or $ip -eq $Gateway) {
            [void]$liveIps.Add($ip)
        }
    }

    $results = @()
    foreach ($ip in ($liveIps | Sort-Object { Get-HostIpv4SortKey $_ })) {
        $hostname = Resolve-HostnameSafe -IP $ip
        $mac = if ($arpMap.ContainsKey($ip)) { $arpMap[$ip] } else { "" }

        $openPorts = @()
        foreach ($port in $CommonPorts) {
            if (Test-TcpPortAsync -IP $ip -Port $port) {
                $openPorts += "$port"
            }
        }

        $results += [PSCustomObject]@{
            IPAddress = $ip
            Role      = Get-HostRole -IP $ip
            Hostname  = $hostname
            MAC       = $mac
            Vendor    = ""
            OpenPorts = ($openPorts -join ", ")
            Scanner   = "PowerShell"
        }
    }

    return $results
}

Write-Host "=== Local Network Scanner ===" -ForegroundColor Green
Write-Host "Subnet : $Subnet"
Write-Host "Gateway: $Gateway"
Write-Host "Host IP: $LocalIP"

$scanResults = @()
$nmapExe = if (-not $UseFallback) { Find-NmapExecutable } else { $null }

if ($nmapExe) {
    try {
        $scanResults = Invoke-NmapScan -NmapPath $nmapExe -TargetSubnet $Subnet -XmlOutputPath $xmlPath
    } catch {
        Write-Warning "Nmap scan failed ($($_.Exception.Message)). Falling back to PowerShell scanner."
        $scanResults = Invoke-PowerShellFallbackScan -TargetSubnet $Subnet
    }
} else {
    Write-Warning "Nmap not found. Using native PowerShell fallback scanner."
    $scanResults = Invoke-PowerShellFallbackScan -TargetSubnet $Subnet
}

$sortedResults = $scanResults | Sort-Object { Get-HostIpv4SortKey $_.IPAddress }

if ($sortedResults.Count -eq 0) {
    Write-Warning "No live hosts discovered on $Subnet."
} else {
    $sortedResults | Format-Table IPAddress, Role, Hostname, MAC, Vendor, OpenPorts -AutoSize
}

$sortedResults | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
$sortedResults | ConvertTo-Json -Depth 4 | Set-Content -Path $jsonPath -Encoding UTF8

Write-Host "Discovered $($sortedResults.Count) host(s)." -ForegroundColor Green
Write-Host "CSV Report : $csvPath"
Write-Host "JSON Report: $jsonPath"
if (Test-Path $xmlPath) {
    Write-Host "Nmap XML   : $xmlPath"
}
