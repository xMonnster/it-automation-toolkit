# it-automation-toolkit

Scripts I use (in generalised form) for day-to-day identity, endpoint and infrastructure operations:
Microsoft 365 / Entra ID lifecycle, Exchange Online, Intune remediations, Linux agents and baselines,
and security audits. Every script is linted and the logic is unit-tested in CI.

No company names, tenants, users or credentials are included - examples use `contoso.com`.

## PowerShell - Microsoft 365, Entra ID, Intune

| Script | What it solves |
|---|---|
| [Entra/New-EntraUserFromCsv.ps1](powershell/Entra/New-EntraUserFromCsv.ps1) | Bulk onboarding from an HR CSV: validation, unique UPN with Polish diacritics transliteration, manager, groups (group-based licensing), and a one-time **Temporary Access Pass** instead of a password. `-WhatIf` shows the plan |
| [Entra/Get-StaleEntraAccounts.ps1](powershell/Entra/Get-StaleEntraAccounts.ps1) | Access review: enabled accounts and guests with no sign-in for N days (interactive + non-interactive), ignoring future hires |
| [Entra/Get-EnterpriseAppAccessReport.ps1](powershell/Entra/Get-EnterpriseAppAccessReport.ps1) | Who has access to which SSO app and with which role; flags direct user assignments that should be groups |
| [Entra/Get-RiskyUsersReport.ps1](powershell/Entra/Get-RiskyUsersReport.ps1) | Identity Protection digest: users at risk with their latest detections, location and IP |
| [Exchange/Get-MailboxSizeReport.ps1](powershell/Exchange/Get-MailboxSizeReport.ps1) | Mailboxes approaching quota before users hit "mailbox full" |
| [Exchange/Set-LeaverMailbox.ps1](powershell/Exchange/Set-LeaverMailbox.ps1) | Offboarding: convert to shared mailbox, hide from GAL, bilingual auto-reply, manager access |
| [Intune/Remediations/](powershell/Intune/Remediations) | Detection/remediation pairs: unauthorised local admins (LAPS-aware, SID-based so it works on localised Windows), BitLocker really protecting the drive |
| [Intune/Install-NetworkPrinter.ps1](powershell/Intune/Install-NetworkPrinter.ps1) | Win32 app for printers: driver staging, ports, idempotent, logs to the IME folder |

## Bash - Linux and macOS

| Script | What it solves |
|---|---|
| [install-nessus-agent.sh](bash/install-nessus-agent.sh) | Vulnerability scanner agent on any major distro: checksum-verified package, linking key from env (never on the command line), idempotent |
| [macos-install-signed-pkg.sh](bash/macos-install-signed-pkg.sh) | MDM install of a `.pkg` only if checksum, Apple signature, Team ID and Gatekeeper all pass |
| [tls-cert-expiry.sh](bash/tls-cert-expiry.sh) | Certificate expiry for many endpoints with exit codes for CI and Prometheus textfile metrics for alerting |
| [linux-baseline-check.sh](bash/linux-baseline-check.sh) | Read-only CIS-style baseline (SSH, accounts, firewall, updates, auditd) with JSON output |

## Python - security audits

| Script | What it solves |
|---|---|
| [email_auth_audit.py](python/email_auth_audit.py) | SPF / DKIM / DMARC audit, including recursive counting of the SPF 10-lookup limit that silently breaks delivery |
| [github_repo_audit.py](python/github_repo_audit.py) | Branch protection / rulesets, secret scanning, push protection, Dependabot and stale repos across an org |

## Conventions

- **Safe by default:** state-changing scripts support `-WhatIf` / `-Confirm`; audits are read-only.
- **No secrets in arguments or logs:** keys come from environment variables or a vault; one-time credentials
  are shown once and never written to disk.
- **Testable:** decision logic lives in small pure functions (Pester / pytest), API calls stay thin.
- **Least privilege:** each script lists the exact Graph / Exchange permissions it needs.

## Running the tests

```bash
pwsh -c "Invoke-Pester powershell/tests"
shellcheck bash/*.sh
cd python && uvx --with pytest pytest tests
```
