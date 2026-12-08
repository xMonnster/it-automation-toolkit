<#
.SYNOPSIS
    Daily Identity Protection digest: risky users and their latest risk detections.

.DESCRIPTION
    Pulls users at risk from Entra ID Protection, enriches them with the most recent
    detections (impossible travel, leaked credentials, unfamiliar sign-in properties...)
    and prints a triage list. Optionally exports JSON for a SIEM / ticket.

    Remediation stays a human decision: confirm compromise (forces password reset and
    revokes sessions) or dismiss. This script only reports.

    Graph permissions: IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All (Entra ID P2)

.EXAMPLE
    ./Get-RiskyUsersReport.ps1 -MinimumRisk medium -JsonPath ./risky.json
#>
[CmdletBinding()]
param(
    [ValidateSet('low', 'medium', 'high')]
    [string] $MinimumRisk = 'medium',

    [ValidateRange(1, 90)]
    [int] $DetectionDays = 7,

    [string] $JsonPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$riskOrder = @{ low = 1; medium = 2; high = 3 }

if (-not (Get-MgContext)) { throw 'Run Connect-MgGraph first.' }

$since = (Get-Date).ToUniversalTime().AddDays(-$DetectionDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
$risky = Get-MgRiskyUser -All -Filter "riskState eq 'atRisk'" |
    Where-Object { $riskOrder[[string]$_.RiskLevel] -ge $riskOrder[$MinimumRisk] }

$report = foreach ($u in $risky) {
    $detections = @(Get-MgRiskDetection -All -Filter "userId eq '$($u.Id)' and detectedDateTime ge $since" |
        Sort-Object DetectedDateTime -Descending)
    [pscustomobject]@{
        User           = $u.UserPrincipalName
        RiskLevel      = [string]$u.RiskLevel
        LastUpdated    = ([datetime]$u.RiskLastUpdatedDateTime).ToString('yyyy-MM-dd HH:mm')
        Detections     = $detections.Count
        LatestTypes    = ($detections | Select-Object -First 3 -ExpandProperty RiskEventType) -join ', '
        LatestLocation = if ($detections) { "$($detections[0].Location.City), $($detections[0].Location.CountryOrRegion)" } else { '' }
        LatestIp       = if ($detections) { $detections[0].IPAddress } else { '' }
    }
}
$report = @($report | Sort-Object { $riskOrder[$_.RiskLevel] }, Detections -Descending)

if (-not $report) {
    Write-Information "No users at risk ($MinimumRisk+)." -InformationAction Continue
    return
}
$report | Format-Table -AutoSize
if ($JsonPath) { $report | ConvertTo-Json -Depth 3 | Set-Content -Path $JsonPath -Encoding utf8 }
