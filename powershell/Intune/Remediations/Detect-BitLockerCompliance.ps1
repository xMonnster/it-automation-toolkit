<#
.SYNOPSIS
    Intune Remediations - detection: OS drive encrypted with BitLocker and recovery key escrowed?

.DESCRIPTION
    Compliance policies only report "encrypted yes/no". This also checks protection is ON
    (not suspended after a BIOS update), the encryption method and that a recovery password
    protector exists (needed to escrow the key to Entra ID).
    Exit 0 = compliant, exit 1 = non-compliant.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest

function Test-BitLockerVolume {
    param([Parameter(Mandatory)] $Volume)
    $issues = [System.Collections.Generic.List[string]]::new()
    if ([string]$Volume.VolumeStatus -ne 'FullyEncrypted') { $issues.Add("status $($Volume.VolumeStatus)") }
    if ([string]$Volume.ProtectionStatus -ne 'On') { $issues.Add('protection suspended/off') }
    if ([string]$Volume.EncryptionMethod -notin 'XtsAes128', 'XtsAes256') { $issues.Add("weak method $($Volume.EncryptionMethod)") }
    if (-not (@($Volume.KeyProtector) | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' })) {
        $issues.Add('no recovery password protector')
    }
    return $issues
}

if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $issues = Test-BitLockerVolume -Volume (Get-BitLockerVolume -MountPoint $env:SystemDrive)
    if ($issues.Count) { Write-Output "Non-compliant: $($issues -join '; ')"; exit 1 }
    Write-Output 'Compliant'
    exit 0
}
catch {
    Write-Output "Detection error: $($_.Exception.Message)"
    exit 1
}
