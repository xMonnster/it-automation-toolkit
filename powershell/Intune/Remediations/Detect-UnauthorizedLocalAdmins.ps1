<#
.SYNOPSIS
    Intune Remediations - detection: are there unexpected members in the local Administrators group?

.DESCRIPTION
    Exit 0 = compliant, exit 1 = non-compliant (Intune then runs the remediation script).
    The allow-list contains the built-in Administrator (managed by Windows LAPS) and the
    Entra ID roles that Windows adds automatically (Global Administrator / Device Administrators).
    Output on stdout is shown in the Intune portal, so keep it to one line.

    Runs as SYSTEM, 64-bit PowerShell.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest

# Well-known SID patterns that are allowed to be local admins
$AllowedSidPatterns = @(
    '^S-1-5-21-\d+-\d+-\d+-500$'   # built-in Administrator (LAPS)
    '^S-1-12-1-'                    # Entra ID role/group SIDs added by Entra join (GA, Device Admins)
)

function Get-UnauthorizedMember {
    param([Parameter(Mandatory)] [object[]] $Members, [string[]] $AllowedPatterns = $AllowedSidPatterns)
    foreach ($m in $Members) {
        $sid = [string]$m.SID
        $allowed = $false
        foreach ($p in $AllowedPatterns) { if ($sid -match $p) { $allowed = $true; break } }
        if (-not $allowed) { $m }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

try {
    # Group name is localised ("Administratorzy" in PL) - resolve it by its well-known SID.
    $group = Get-LocalGroup -SID 'S-1-5-32-544'
    $members = @(Get-LocalGroupMember -Group $group)
    $bad = @(Get-UnauthorizedMember -Members $members)
    if ($bad) {
        Write-Output "Non-compliant: $($bad.Name -join ', ')"
        exit 1
    }
    Write-Output 'Compliant'
    exit 0
}
catch {
    Write-Output "Detection error: $($_.Exception.Message)"
    exit 1
}
