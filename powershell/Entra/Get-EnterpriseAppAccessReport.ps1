<#
.SYNOPSIS
    Who has access to which enterprise application (SSO apps) - for access reviews and audits.

.DESCRIPTION
    Lists app role assignments of every enterprise application (or the ones matching -AppName),
    resolves the role name, and flags direct user assignments: in a well-run tenant access is
    granted through groups, so direct assignments are usually leftovers worth reviewing.

    Graph permissions: Application.Read.All, Directory.Read.All

.EXAMPLE
    ./Get-EnterpriseAppAccessReport.ps1 -AppName 'Jira*' -CsvPath ./jira-access.csv
#>
[CmdletBinding()]
param(
    [string] $AppName = '*',

    [string] $CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-AppRoleName {
    param([Parameter(Mandatory)] $ServicePrincipal, [Parameter(Mandatory)] [guid] $AppRoleId)
    if ($AppRoleId -eq [guid]::Empty) { return 'Default Access' }
    $role = @($ServicePrincipal.AppRoles) | Where-Object { $_.Id -eq $AppRoleId }
    if ($role) { return $role.DisplayName }
    return "Unknown role $AppRoleId"
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Get-MgContext)) { throw 'Run Connect-MgGraph first.' }

# Enterprise apps = service principals tagged as integrated apps (excludes Microsoft first-party noise)
$apps = Get-MgServicePrincipal -All -Filter "tags/any(t:t eq 'WindowsAzureActiveDirectoryIntegratedApp')" |
    Where-Object { $_.DisplayName -like $AppName }

$report = foreach ($sp in $apps) {
    foreach ($a in Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $sp.Id -All) {
        [pscustomobject]@{
            Application   = $sp.DisplayName
            Principal     = $a.PrincipalDisplayName
            PrincipalType = $a.PrincipalType
            Role          = Resolve-AppRoleName -ServicePrincipal $sp -AppRoleId $a.AppRoleId
            AssignedOn    = ([datetime]$a.CreatedDateTime).ToString('yyyy-MM-dd')
            Review        = if ($a.PrincipalType -eq 'User') { 'Direct user assignment - move to a group?' } else { '' }
        }
    }
}
$report = @($report | Sort-Object Application, PrincipalType, Principal)

$report | Format-Table -AutoSize
$direct = @($report | Where-Object PrincipalType -eq 'User').Count
Write-Information "$($report.Count) assignments across $(@($apps).Count) apps, $direct direct user assignments." -InformationAction Continue
if ($CsvPath) { $report | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8 }
