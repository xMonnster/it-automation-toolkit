<#
.SYNOPSIS
    Mailbox part of offboarding: keep the data, stop the license cost, route mail to the team.

.DESCRIPTION
    1. Converts the leaver's mailbox to a shared mailbox (no license needed up to 50 GB)
    2. Hides it from the global address list
    3. Sets an automatic reply pointing senders to the successor / team
    4. Grants the manager Full Access (without auto-mapping) for a hand-over period

    Every step supports -WhatIf. Run before removing the user's license, otherwise the
    mailbox is soft-deleted after the 30-day grace period.

.EXAMPLE
    ./Set-LeaverMailbox.ps1 -Identity jan.kowalski@contoso.com -Manager anna.nowak@contoso.com `
        -ReplyTo team@contoso.com -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)] [string] $Identity,
    [Parameter(Mandatory)] [string] $Manager,
    [Parameter(Mandatory)] [string] $ReplyTo
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-AutoReplyMessage {
    param([Parameter(Mandatory)] [string] $DisplayName, [Parameter(Mandatory)] [string] $ReplyTo)
    $safeName = [System.Net.WebUtility]::HtmlEncode($DisplayName)
    $safeTo = [System.Net.WebUtility]::HtmlEncode($ReplyTo)
    return "<p>$safeName no longer works for our company. Please contact <a href=`"mailto:$safeTo`">$safeTo</a>.</p>" +
           "<p>$safeName nie pracuje już w naszej firmie. Prosimy o kontakt: <a href=`"mailto:$safeTo`">$safeTo</a>.</p>"
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Get-ConnectionInformation)) { throw 'Run Connect-ExchangeOnline first.' }

$mb = Get-EXOMailbox -Identity $Identity -Properties HiddenFromAddressListsEnabled
$message = Format-AutoReplyMessage -DisplayName $mb.DisplayName -ReplyTo $ReplyTo

if ($mb.RecipientTypeDetails -ne 'SharedMailbox' -and $PSCmdlet.ShouldProcess($Identity, 'Convert to shared mailbox')) {
    Set-Mailbox -Identity $Identity -Type Shared
}
if (-not $mb.HiddenFromAddressListsEnabled -and $PSCmdlet.ShouldProcess($Identity, 'Hide from address lists')) {
    Set-Mailbox -Identity $Identity -HiddenFromAddressListsEnabled $true
}
if ($PSCmdlet.ShouldProcess($Identity, "Auto-reply pointing to $ReplyTo")) {
    Set-MailboxAutoReplyConfiguration -Identity $Identity -AutoReplyState Enabled `
        -InternalMessage $message -ExternalMessage $message -ExternalAudience All
}
if ($PSCmdlet.ShouldProcess($Identity, "Grant FullAccess to $Manager")) {
    Add-MailboxPermission -Identity $Identity -User $Manager -AccessRights FullAccess -AutoMapping $false | Out-Null
}

Get-EXOMailbox -Identity $Identity -Properties HiddenFromAddressListsEnabled |
    Select-Object PrimarySmtpAddress, RecipientTypeDetails, HiddenFromAddressListsEnabled
