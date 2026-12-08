BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . "$root/Entra/New-EntraUserFromCsv.ps1" -Path "$root/samples/new-users.csv" -Domain contoso.com
    . "$root/Entra/Get-StaleEntraAccounts.ps1"
    . "$root/Entra/Get-EnterpriseAppAccessReport.ps1"
}

Describe 'ConvertTo-AsciiName' {
    It 'transliterates "<in>" to "<out>"' -ForEach @(
        @{ in = 'Łukasz'; out = 'lukasz' }
        @{ in = 'Żółć'; out = 'zolc' }
        @{ in = 'Gęślarz-Wiśniewska'; out = 'geslarz-wisniewska' }
        @{ in = "O'Brien"; out = 'obrien' }
        @{ in = 'Müller'; out = 'muller' }
    ) {
        ConvertTo-AsciiName $in | Should -Be $out
    }
}

Describe 'Get-UniqueUpn' {
    It 'adds a numeric suffix when the UPN is taken' {
        $taken = @('jan.kowalski@contoso.com', 'jan.kowalski2@contoso.com')
        Get-UniqueUpn -FirstName Jan -LastName Kowalski -Domain contoso.com -Exists { param($u) $u -in $taken } |
            Should -Be 'jan.kowalski3@contoso.com'
    }
}

Describe 'Test-OnboardingRow' {
    BeforeAll { $rows = Import-Csv "$(Split-Path $PSScriptRoot -Parent)/samples/new-users.csv" -Encoding utf8 }

    It 'accepts a complete row' {
        Test-OnboardingRow -Row $rows[0] | Should -BeNullOrEmpty
    }
    It 'reports a missing manager' {
        Test-OnboardingRow -Row $rows[2] | Should -Contain 'missing ManagerUpn'
    }
    It 'rejects a wrong date format' {
        $bad = $rows[0].PSObject.Copy(); $bad.StartDate = '04.01.2027'
        Test-OnboardingRow -Row $bad | Should -Contain 'StartDate must be yyyy-MM-dd'
    }
}

Describe 'Get-AccountStaleness' {
    BeforeAll { $now = [datetime]'2026-12-01' }

    It 'ignores recently created accounts that never signed in (future hires)' {
        $u = [pscustomobject]@{ CreatedDateTime = '2026-11-20'; SignInActivity = $null }
        Get-AccountStaleness -User $u -Now $now -Days 90 | Should -BeNullOrEmpty
    }
    It 'flags old accounts that never signed in' {
        $u = [pscustomobject]@{ CreatedDateTime = '2026-01-01'; SignInActivity = $null }
        (Get-AccountStaleness -User $u -Now $now -Days 90).Reason | Should -Be 'NeverSignedIn'
    }
    It 'uses the newest of interactive and non-interactive sign-ins' {
        $u = [pscustomobject]@{
            CreatedDateTime = '2025-01-01'
            SignInActivity  = [pscustomobject]@{ LastSignInDateTime = '2026-01-01'; LastNonInteractiveSignInDateTime = '2026-11-25' }
        }
        Get-AccountStaleness -User $u -Now $now -Days 90 | Should -BeNullOrEmpty
    }
    It 'flags inactive accounts' {
        $u = [pscustomobject]@{
            CreatedDateTime = '2025-01-01'
            SignInActivity  = [pscustomobject]@{ LastSignInDateTime = '2026-05-01'; LastNonInteractiveSignInDateTime = $null }
        }
        (Get-AccountStaleness -User $u -Now $now -Days 90).DaysInactive | Should -Be 214
    }
}

Describe 'Resolve-AppRoleName' {
    It 'maps the empty GUID to Default Access and resolves named roles' {
        $id = [guid]::NewGuid()
        $sp = [pscustomobject]@{ AppRoles = @([pscustomobject]@{ Id = $id; DisplayName = 'Admin' }) }
        Resolve-AppRoleName -ServicePrincipal $sp -AppRoleId ([guid]::Empty) | Should -Be 'Default Access'
        Resolve-AppRoleName -ServicePrincipal $sp -AppRoleId $id | Should -Be 'Admin'
    }
}
