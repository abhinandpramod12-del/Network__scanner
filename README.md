# LAN Network Scanner (`network_scan.ps1`)

A PowerShell script to scan a local IPv4 subnet for active devices, hostnames, MAC addresses, hardware vendors, and common open TCP ports.

It automatically uses **Nmap** when installed (parsing XML output for structured results) and falls back to a native **PowerShell / .NET** scanner (async ICMP ping sweep, ARP cache lookup, reverse DNS, and async TCP port checks) when Nmap is unavailable or `-UseFallback` is specified.

## Features

- **Dual-mode scanning:**
  - **Nmap mode (default when Nmap is detected):** Runs host discovery + TCP connect scan (`-sT -T4`) across common ports with reverse DNS (`-R`) and MAC/vendor detection.
  - **Native PowerShell fallback:** Uses async `.NET` `Ping.SendPingAsync`, `Get-NetNeighbor` / `arp -a`, `[System.Net.Dns]::GetHostEntry`, and `TcpClient.ConnectAsync`.
- **Host role tagging:** Labels the `Gateway`, `This Host`, and `LAN Device` entries.
- **Structured exports:** Saves timestamped **CSV**, **JSON**, and raw **Nmap XML** reports to a `reports/` directory.
- **Customizable parameters:** Supports custom subnets (`/16` to `/30` in fallback mode), port lists, and output directories.

## Requirements

- **OS:** Windows (PowerShell 5.1 or PowerShell 7+)
- **Optional (recommended):** [Nmap](https://nmap.org/) installed in `PATH` or `C:\Program Files (x86)\Nmap\nmap.exe` / `C:\Program Files\Nmap\nmap.exe`

## Usage

Run with default parameters:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\network_scan.ps1
```

Scan a different subnet or force the native PowerShell scanner:

```powershell
# Custom subnet and gateway
.\network_scan.ps1 -Subnet "192.168.0.0/24" -Gateway "192.168.0.1" -LocalIP "192.168.0.50"

# Force PowerShell/.NET fallback without Nmap
.\network_scan.ps1 -UseFallback

# Custom port list and output directory
.\network_scan.ps1 -CommonPorts 22,80,443,3389 -OutputDir "C:\Logs\NetScans"
```

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-Subnet` | `192.168.1.0/24` | Target IPv4 CIDR subnet to scan |
| `-Gateway` | `192.168.1.1` | Gateway IPv4 address for role tagging |
| `-LocalIP` | `192.168.1.185` | Local machine IPv4 address for role tagging |
| `-OutputDir` | `<ScriptDir>\reports` | Output folder for CSV, JSON, and XML reports |
| `-CommonPorts` | `21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 548, 554, 1883, 3306, 3389, 5000, 5353, 8000, 8080, 8443, 9100` | TCP ports checked on discovered hosts |
| `-UseFallback` | `$false` | Forces the native PowerShell/.NET scanner instead of Nmap |

## Output

Each run prints a sorted table to the console and creates:
- `reports/network_scan_YYYYMMDD_HHMMSS.csv`
- `reports/network_scan_YYYYMMDD_HHMMSS.json`
- `reports/nmap_raw_YYYYMMDD_HHMMSS.xml` *(when using Nmap)*

## Disclaimer

Only run this script on networks you own or have explicit permission to scan.
