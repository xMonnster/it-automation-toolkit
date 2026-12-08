<#
.SYNOPSIS
    Intune Remediations - remediation: removes unexpected members from local Administrators.

.DESCRIPTION
    Pair of Detect-UnauthorizedLocalAdmins.ps1. Users who legitimately need elevation get it
    through Endpoint Privilege Management or a time-limited group, not permanent local admin.
    Every removal is written to the Windows Application event log for auditing.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
. "$PSScriptRoot/Detect-UnauthorizedLocalAdmins.ps1"   # reuse the allow-list and logic

$source = 'IntuneRemediation'
if (-not [System.Diagnostics.EventLog]::SourceExists($source)) {
    New-EventLog -LogName Application -Source $source
}

try {
    $group = Get-LocalGroup -SID 'S-1-5-32-544'
    $bad = @(Get-UnauthorizedMember -Members @(Get-LocalGroupMember -Group $group))
    foreach ($m in $bad) {
        Remove-LocalGroupMember -Group $group -Member $m.SID
        Write-EventLog -LogName Application -Source $source -EntryType Warning -EventId 4001 `
            -Message "Removed $($m.Name) ($($m.SID)) from local Administrators."
    }
    Write-Output "Removed: $(if ($bad) { $bad.Name -join ', ' } else { 'nothing' })"
    exit 0
}
catch {
    Write-Output "Remediation failed: $($_.Exception.Message)"
    exit 1
}
