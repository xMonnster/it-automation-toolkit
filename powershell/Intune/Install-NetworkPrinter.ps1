<#
.SYNOPSIS
    Installs network printers on Intune-managed Windows devices (packaged as a Win32 app).

.DESCRIPTION
    Driver INF files ship inside the .intunewin package. The script stages the driver with
    pnputil, creates a TCP/IP port and the printer, and is idempotent (safe to re-run).
    Logs go to the IME log folder so they are collected with "Collect diagnostics".

    Install command:   powershell.exe -ExecutionPolicy Bypass -File Install-NetworkPrinter.ps1 -ConfigPath printers.json
    Detection rule:    registry key HKLM\SOFTWARE\Contoso\Printers\<version> exists

.EXAMPLE
    printers.json:
    [ { "Name": "Office-2F-Color", "Address": "10.10.20.15", "DriverName": "HP Universal Printing PCL 6",
        "Inf": "drivers\\hpcu270u.inf" } ]
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ConfigPath,
    [string] $DetectionVersion = '1.0',
    [string] $LogDir = "$env:ProgramData\Microsoft\IntuneManagementExtension\Logs"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-PrinterConfig {
    param([Parameter(Mandatory)] [object[]] $Printers)
    foreach ($p in $Printers) {
        foreach ($field in 'Name', 'Address', 'DriverName', 'Inf') {
            if (-not $p.PSObject.Properties[$field] -or [string]::IsNullOrWhiteSpace($p.$field)) {
                throw "Printer entry is missing '$field': $($p | ConvertTo-Json -Compress)"
            }
        }
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($p.Address, [ref]$ip) -and $p.Address -notmatch '^[a-zA-Z0-9.-]+$') {
            throw "Invalid address '$($p.Address)' for $($p.Name)"
        }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

Start-Transcript -Path (Join-Path $LogDir 'Install-NetworkPrinter.log') -Append | Out-Null
try {
    $printers = @(Get-Content -Raw -Path (Join-Path $PSScriptRoot $ConfigPath) | ConvertFrom-Json)
    Test-PrinterConfig -Printers $printers

    foreach ($p in $printers) {
        if (-not (Get-PrinterDriver -Name $p.DriverName -ErrorAction SilentlyContinue)) {
            & pnputil.exe /add-driver (Join-Path $PSScriptRoot $p.Inf) /install | Out-Null
            Add-PrinterDriver -Name $p.DriverName
        }
        $port = "IP_$($p.Address)"
        if (-not (Get-PrinterPort -Name $port -ErrorAction SilentlyContinue)) {
            Add-PrinterPort -Name $port -PrinterHostAddress $p.Address
        }
        if (-not (Get-Printer -Name $p.Name -ErrorAction SilentlyContinue)) {
            Add-Printer -Name $p.Name -DriverName $p.DriverName -PortName $port
            Write-Output "Installed $($p.Name)"
        }
        else { Write-Output "$($p.Name) already present" }
    }

    New-Item -Path "HKLM:\SOFTWARE\Contoso\Printers\$DetectionVersion" -Force | Out-Null
    exit 0
}
catch {
    Write-Output "Failed: $($_.Exception.Message)"
    exit 1
}
finally {
    Stop-Transcript | Out-Null
}
