<#
.SYNOPSIS
    Access review helper: finds enabled accounts that have not signed in for N days.

.DESCRIPTION
    Uses signInActivity (interactive and non-interactive) from Microsoft Graph.
    Typical use: quarterly access review / ISO 27001 / DORA evidence, or cleaning up
    guest accounts nobody uses. Output is a CSV for the review, nothing is changed.

    Graph permissions: User.Read.All, AuditLog.Read.All (Entra ID P1 for signInActivity).

.EXAMPLE
    ./Get-StaleEntraAccounts.ps1 -Days 90 -IncludeGuests -CsvPath ./stale.csv
#>
[CmdletBinding()]
param(
    [ValidateRange(7, 730)]
    [int] $Days = 90,

    [switch] $IncludeGuests,

    [string] $CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-AccountStaleness {
    <# Pure classification so it can be unit-tested without a tenant. #>
    param(
        [Parameter(Mandatory)] $User,
        [Parameter(Mandatory)] [datetime] $Now,
        [Parameter(Mandatory)] [int] $Days
    )
    $activity = $User.SignInActivity
    $dates = @(
        if ($activity) { $activity.LastSignInDateTime; $activity.LastNonInteractiveSignInDateTime }
    ) | Where-Object { $_ } | ForEach-Object { [datetime]$_ }

    $last = if ($dates) { ($dates | Measure-Object -Maximum).Maximum } else { $null }
    $created = [datetime]$User.CreatedDateTime

    if (-not $last) {
        # A brand-new account that has not been used yet is not stale - it may be a future hire.
        if (($Now - $created).TotalDays -lt $Days) { return $null }
        return [pscustomobject]@{ Reason = 'NeverSignedIn'; LastSignIn = $null; DaysInactive = [int]($Now - $created).TotalDays }
    }
    $inactive = [int]($Now - $last).TotalDays
    if ($inactive -lt $Days) { return $null }
    return [pscustomobject]@{ Reason = 'Inactive'; LastSignIn = $last.ToString('yyyy-MM-dd'); DaysInactive = $inactive }
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Get-MgContext)) { throw 'Run Connect-MgGraph first.' }

$filter = if ($IncludeGuests) { 'accountEnabled eq true' } else { "accountEnabled eq true and userType eq 'Member'" }
$users = Get-MgUser -All -Filter $filter -ConsistencyLevel eventual -CountVariable total `
    -Property Id, DisplayName, UserPrincipalName, UserType, CreatedDateTime, SignInActivity, Department

$now = Get-Date
$report = foreach ($u in $users) {
    $s = Get-AccountStaleness -User $u -Now $now -Days $Days
    if (-not $s) { continue }
    [pscustomobject]@{
        UserPrincipalName = $u.UserPrincipalName
        DisplayName       = $u.DisplayName
        Type              = $u.UserType
        Department        = $u.Department
        Reason            = $s.Reason
        LastSignIn        = $s.LastSignIn
        DaysInactive      = $s.DaysInactive
    }
}
$report = @($report | Sort-Object DaysInactive -Descending)

Write-Information ("{0} of {1} enabled accounts inactive for {2}+ days" -f $report.Count, $total, $Days) -InformationAction Continue
$report | Format-Table -AutoSize
if ($CsvPath) { $report | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8 }
