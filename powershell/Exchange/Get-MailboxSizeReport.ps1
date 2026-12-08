<#
.SYNOPSIS
    Mailbox size and quota usage report for Exchange Online.

.DESCRIPTION
    Shows which mailboxes are close to their quota before users hit "mailbox full",
    including archive status. Works for user and shared mailboxes.

    Requires ExchangeOnlineManagement (Connect-ExchangeOnline) and View-Only Recipients rights.

.EXAMPLE
    ./Get-MailboxSizeReport.ps1 -WarnPercent 85 -CsvPath ./mailboxes.csv
#>
[CmdletBinding()]
param(
    [ValidateSet('UserMailbox', 'SharedMailbox', 'All')]
    [string] $Type = 'All',

    [ValidateRange(1, 100)]
    [int] $WarnPercent = 85,

    [string] $CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-ByteCount {
    <# Exchange returns sizes as "12.34 GB (13,249,846,231 bytes)" - take the exact byte count. #>
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Size)
    if ($Size -match '\(([\d,\.\s]+) bytes\)') { return [int64]($Matches[1] -replace '[^\d]', '') }
    if ($Size -eq 'Unlimited') { return [int64]::MaxValue }
    return [int64]0
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Get-ConnectionInformation)) { throw 'Run Connect-ExchangeOnline first.' }

$details = if ($Type -eq 'All') { 'UserMailbox', 'SharedMailbox' } else { $Type }
$mailboxes = Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails $details `
    -Properties ProhibitSendQuota, ArchiveStatus

$report = foreach ($mb in $mailboxes) {
    $stats = Get-EXOMailboxStatistics -Identity $mb.ExternalDirectoryObjectId
    $used = ConvertTo-ByteCount ([string]$stats.TotalItemSize)
    $quota = ConvertTo-ByteCount ([string]$mb.ProhibitSendQuota)
    $pct = if ($quota -gt 0 -and $quota -ne [int64]::MaxValue) { [math]::Round(100 * $used / $quota, 1) } else { 0 }
    [pscustomobject]@{
        Mailbox  = $mb.PrimarySmtpAddress
        Type     = $mb.RecipientTypeDetails
        SizeGB   = [math]::Round($used / 1GB, 2)
        QuotaGB  = if ($quota -eq [int64]::MaxValue) { 'Unlimited' } else { [math]::Round($quota / 1GB, 0) }
        UsedPct  = $pct
        Items    = $stats.ItemCount
        Archive  = $mb.ArchiveStatus
        Warning  = if ($pct -ge $WarnPercent) { 'NEAR QUOTA' } else { '' }
    }
}
$report = @($report | Sort-Object UsedPct -Descending)

$report | Select-Object -First 25 | Format-Table -AutoSize
Write-Information "$(@($report | Where-Object Warning).Count) mailboxes at or above $WarnPercent% of quota." -InformationAction Continue
if ($CsvPath) { $report | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8 }
