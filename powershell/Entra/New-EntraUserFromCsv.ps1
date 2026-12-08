<#
.SYNOPSIS
    Bulk onboarding of new hires into Entra ID from an HR CSV export.

.DESCRIPTION
    For each row: validates input, builds a unique UPN (Polish diacritics are transliterated),
    creates the account, sets manager and department attributes, adds the user to groups
    (licenses come from group-based licensing) and issues a one-time Temporary Access Pass
    for the first sign-in, so no password is ever known, mailed or logged.

    -WhatIf shows the full plan without changing anything.

    Graph permissions: User.ReadWrite.All, GroupMember.ReadWrite.All,
    UserAuthenticationMethod.ReadWrite.All

.EXAMPLE
    ./New-EntraUserFromCsv.ps1 -Path ../samples/new-users.csv -Domain contoso.com -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string] $Path,

    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9.-]+\.[a-z]{2,}$')]
    [string] $Domain,

    [string] $UsageLocation = 'PL',

    [ValidateRange(60, 480)]
    [int] $TapLifetimeMinutes = 480
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RequiredColumns = 'FirstName', 'LastName', 'Department', 'JobTitle', 'ManagerUpn', 'StartDate', 'Groups'

function ConvertTo-AsciiName {
    <# "Łukasz Żółć-Gęś" -> "lukasz.zolc-ges" friendly part of a UPN. #>
    param([Parameter(Mandatory)] [string] $Text)
    $map = @{ 'ą' = 'a'; 'ć' = 'c'; 'ę' = 'e'; 'ł' = 'l'; 'ń' = 'n'; 'ó' = 'o'; 'ś' = 's'; 'ź' = 'z'; 'ż' = 'z' }
    $out = foreach ($ch in $Text.ToLowerInvariant().ToCharArray()) {
        $s = [string]$ch
        if ($map.ContainsKey($s)) { $map[$s] } else { $s }
    }
    # strip any remaining accents (ä, é, ...) and characters not allowed in a UPN
    $ascii = (-join $out).Normalize([Text.NormalizationForm]::FormD) -replace '\p{Mn}', ''
    return ($ascii -replace '[^a-z0-9-]', '')
}

function Get-UniqueUpn {
    <# firstname.lastname@domain, then firstname.lastname2@domain, ... #>
    param(
        [Parameter(Mandatory)] [string] $FirstName,
        [Parameter(Mandatory)] [string] $LastName,
        [Parameter(Mandatory)] [string] $Domain,
        [Parameter(Mandatory)] [scriptblock] $Exists
    )
    $base = '{0}.{1}' -f (ConvertTo-AsciiName $FirstName), (ConvertTo-AsciiName $LastName)
    $candidate = "$base@$Domain"
    $n = 2
    while (& $Exists $candidate) {
        $candidate = "$base$n@$Domain"
        $n++
        if ($n -gt 50) { throw "Could not find a free UPN for $base" }
    }
    return $candidate
}

function Test-OnboardingRow {
    <# Returns a list of problems; empty list = row is valid. #>
    param([Parameter(Mandatory)] $Row)
    $problems = [System.Collections.Generic.List[string]]::new()
    foreach ($col in $RequiredColumns) {
        if (-not $Row.PSObject.Properties[$col] -or [string]::IsNullOrWhiteSpace($Row.$col)) {
            $problems.Add("missing $col")
        }
    }
    if ($Row.PSObject.Properties['ManagerUpn'] -and $Row.ManagerUpn -and $Row.ManagerUpn -notmatch '^[^@\s]+@[^@\s]+$') {
        $problems.Add("invalid ManagerUpn '$($Row.ManagerUpn)'")
    }
    $date = [datetime]::MinValue
    if ($Row.PSObject.Properties['StartDate'] -and $Row.StartDate -and
        -not [datetime]::TryParseExact($Row.StartDate, 'yyyy-MM-dd', $null, 'None', [ref]$date)) {
        $problems.Add("StartDate must be yyyy-MM-dd")
    }
    return $problems
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Get-MgContext)) { throw 'Run Connect-MgGraph first.' }

$rows = @(Import-Csv -Path $Path -Encoding utf8)
$missing = $RequiredColumns | Where-Object { $_ -notin $rows[0].PSObject.Properties.Name }
if ($missing) { throw "CSV is missing columns: $($missing -join ', ')" }

$exists = { param($upn) [bool](Get-MgUser -Filter "userPrincipalName eq '$upn'" -ErrorAction SilentlyContinue) }
$summary = foreach ($row in $rows) {
    $problems = Test-OnboardingRow -Row $row
    if ($problems.Count) {
        Write-Warning "$($row.FirstName) $($row.LastName): $($problems -join '; ')"
        [pscustomobject]@{ Name = "$($row.FirstName) $($row.LastName)"; Upn = $null; Status = 'Invalid' }
        continue
    }

    $upn = Get-UniqueUpn -FirstName $row.FirstName -LastName $row.LastName -Domain $Domain -Exists $exists
    $status = 'Planned (WhatIf)'
    if ($PSCmdlet.ShouldProcess($upn, 'Create user, add groups, issue TAP')) {
        # Random throwaway password - never shown; the user signs in with the TAP and registers MFA/passkey.
        $throwaway = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
        $user = New-MgUser -AccountEnabled -UserPrincipalName $upn `
            -DisplayName "$($row.FirstName) $($row.LastName)" -GivenName $row.FirstName -Surname $row.LastName `
            -MailNickname ($upn.Split('@')[0]) -Department $row.Department -JobTitle $row.JobTitle `
            -UsageLocation $UsageLocation -EmployeeHireDate ([datetime]$row.StartDate) `
            -PasswordProfile @{ Password = $throwaway; ForceChangePasswordNextSignIn = $true }
        Remove-Variable throwaway

        $manager = Get-MgUser -UserId $row.ManagerUpn
        Set-MgUserManagerByRef -UserId $user.Id -BodyParameter @{ '@odata.id' = "https://graph.microsoft.com/v1.0/users/$($manager.Id)" }

        foreach ($groupName in ($row.Groups -split ';' | ForEach-Object Trim | Where-Object { $_ })) {
            $group = Get-MgGroup -Filter "displayName eq '$groupName'"
            if (-not $group) { Write-Warning "$upn - group '$groupName' not found"; continue }
            New-MgGroupMember -GroupId $group.Id -DirectoryObjectId $user.Id
        }

        $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId $user.Id -BodyParameter @{
            startDateTime     = ([datetime]$row.StartDate).ToUniversalTime().AddHours(7).ToString('o')
            lifetimeInMinutes = $TapLifetimeMinutes
            isUsableOnce      = $true
        }
        # Shown once in the console for hand-over to the manager; deliberately not written to any file.
        Write-Information "$upn TAP (one-time, valid from start date): $($tap.TemporaryAccessPass)" -InformationAction Continue
        $status = 'Created'
    }
    [pscustomobject]@{ Name = "$($row.FirstName) $($row.LastName)"; Upn = $upn; Status = $status }
}

$summary | Format-Table -AutoSize
