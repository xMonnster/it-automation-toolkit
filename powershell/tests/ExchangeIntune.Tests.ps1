BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . "$root/Exchange/Get-MailboxSizeReport.ps1"
    . "$root/Exchange/Set-LeaverMailbox.ps1" -Identity x -Manager y -ReplyTo z
    . "$root/Intune/Remediations/Detect-UnauthorizedLocalAdmins.ps1"
    . "$root/Intune/Remediations/Detect-BitLockerCompliance.ps1"
    . "$root/Intune/Install-NetworkPrinter.ps1" -ConfigPath none.json
}

Describe 'ConvertTo-ByteCount' {
    It 'parses Exchange size strings' {
        ConvertTo-ByteCount '12.34 GB (13,249,846,231 bytes)' | Should -Be 13249846231
        ConvertTo-ByteCount 'Unlimited' | Should -Be ([int64]::MaxValue)
    }
}

Describe 'Format-AutoReplyMessage' {
    It 'HTML-encodes user-controlled values' {
        Format-AutoReplyMessage -DisplayName '<script>' -ReplyTo 'team@contoso.com' | Should -Not -Match '<script>'
    }
}

Describe 'Get-UnauthorizedMember' {
    It 'allows LAPS admin and Entra role SIDs, flags everything else' {
        $members = @(
            [pscustomobject]@{ Name = 'PC\Administrator'; SID = 'S-1-5-21-111-222-333-500' }
            [pscustomobject]@{ Name = 'AzureAD\GlobalAdmins'; SID = 'S-1-12-1-1111-2222-3333-4444' }
            [pscustomobject]@{ Name = 'AzureAD\jan.kowalski'; SID = 'S-1-12-1-9-9-9-9' }
            [pscustomobject]@{ Name = 'PC\helpdesk'; SID = 'S-1-5-21-111-222-333-1001' }
        )
        # direct user sign-in SIDs are S-1-12-1 too, so the real allow-list is passed per tenant:
        $allowed = '^S-1-5-21-\d+-\d+-\d+-500$', '^S-1-12-1-1111-'
        (Get-UnauthorizedMember -Members $members -AllowedPatterns $allowed).Name |
            Should -Be @('AzureAD\jan.kowalski', 'PC\helpdesk')
    }
}

Describe 'Test-BitLockerVolume' {
    It 'is compliant for a protected XTS-AES volume with a recovery password' {
        $v = [pscustomobject]@{ VolumeStatus = 'FullyEncrypted'; ProtectionStatus = 'On'; EncryptionMethod = 'XtsAes256'
            KeyProtector = @([pscustomobject]@{ KeyProtectorType = 'Tpm' }, [pscustomobject]@{ KeyProtectorType = 'RecoveryPassword' }) }
        Test-BitLockerVolume -Volume $v | Should -BeNullOrEmpty
    }
    It 'reports suspended protection and a missing recovery password' {
        $v = [pscustomobject]@{ VolumeStatus = 'FullyEncrypted'; ProtectionStatus = 'Off'; EncryptionMethod = 'XtsAes128'
            KeyProtector = @([pscustomobject]@{ KeyProtectorType = 'Tpm' }) }
        Test-BitLockerVolume -Volume $v | Should -Be @('protection suspended/off', 'no recovery password protector')
    }
}

Describe 'Test-PrinterConfig' {
    It 'rejects an entry without a driver' {
        { Test-PrinterConfig -Printers @([pscustomobject]@{ Name = 'P1'; Address = '10.0.0.5'; DriverName = ''; Inf = 'x.inf' }) } |
            Should -Throw '*DriverName*'
    }
    It 'accepts a valid entry' {
        { Test-PrinterConfig -Printers @([pscustomobject]@{ Name = 'P1'; Address = '10.0.0.5'; DriverName = 'HP UPD'; Inf = 'x.inf' }) } |
            Should -Not -Throw
    }
}
