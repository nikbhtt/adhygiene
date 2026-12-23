# adhygiene

[![CI](https://github.com/nikbhtt/adhygiene/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/adhygiene/actions/workflows/ci.yml)

**Find the Active Directory accounts an attacker would go after first.** adhygiene reads ordinary `Get-ADUser` and `Get-ADComputer` CSV exports. It needs no agent, no domain connection and no admin rights at review time. It flags stale and privileged accounts, plus the account settings behind the most common AD attack paths: Kerberoasting, AS-REP roasting and unconstrained delegation.

## Export

Run this on any domain-joined machine with the RSAT AD module, as a normal user:

```powershell
Get-ADUser -Filter * -Properties LastLogonDate,PasswordLastSet,whenCreated,MemberOf,ServicePrincipalName,`
  userAccountControl,AdminCount,Description,msDS-SupportedEncryptionTypes |
  Select SamAccountName,Enabled,LastLogonDate,PasswordLastSet,whenCreated,
    @{n='MemberOf';e={$_.MemberOf -join ';'}},@{n='ServicePrincipalName';e={$_.ServicePrincipalName -join ';'}},
    userAccountControl,AdminCount,Description,msDS-SupportedEncryptionTypes |
  Export-Csv users.csv -NoTypeInformation

Get-ADComputer -Filter * -Properties LastLogonDate,OperatingSystem,userAccountControl,PrimaryGroupID |
  Select Name,Enabled,LastLogonDate,OperatingSystem,DistinguishedName,userAccountControl,PrimaryGroupID |
  Export-Csv computers.csv -NoTypeInformation
```

The loader is tolerant of export variations:
- column names are matched case-insensitively;
- Windows PowerShell's `#TYPE` header is skipped;
- dates can be US-format, ISO or raw FILETIME (`lastLogonTimestamp`);
- the file type (user or computer) is auto-detected;
- boolean columns such as `PasswordNeverExpires` and `DoesNotRequirePreAuth` are used when present, otherwise the `userAccountControl` bits.

## Checks

| ID | Severity | Finding |
|---|---|---|
| AD04 | critical / high | **Kerberoastable**: an enabled user with an SPN. Any domain user can request its service ticket and crack it offline. It's critical when the account is privileged or its password is more than a year old. RC4-only accounts are noted. |
| AD05 | critical / high | **AS-REP roastable**: Kerberos pre-authentication is disabled. |
| AD07 | critical / high | **Unconstrained delegation** on a user, or on a computer that isn't a domain controller. |
| AD09 | critical | A password written in the description field, which every domain user can read. |
| AD06 | high | `PASSWD_NOTREQD`: the account may have an empty password. |
| AD11 | high | Reversible password encryption, or DES-only keys. |
| AD10 | high | A privileged account whose password is over a year old. |
| AD12 | high | An unsupported OS: XP, 7, 8, Server 2003/2008/2012, Windows 10. |
| AD01 | high / medium | Enabled but unused for more than `--stale-days` (90); high when privileged. Computers too. |
| AD02 | high / medium | Never logged on, and created more than 30 days ago. |
| AD03 | high / low | The password never expires. High for privileged accounts. |
| AD08 | medium / low | Too many Domain Admins (`--max-domain-admins`, default 5); disabled accounts still in privileged groups; `adminCount=1` left over after leaving a privileged group (AdminSDHolder ACLs still apply). |

Privileged means direct membership of Domain, Enterprise or Schema Admins, Administrators, Account, Backup, Server or Print Operators, DnsAdmins, Group Policy Creator Owners or Key Admins. Nested membership isn't expanded from a flat export: list it with `Get-ADGroupMember -Recursive` if you need it. `krbtgt`, `Guest` and other built-ins are skipped. A domain controller is recognised by primary group 516, `SERVER_TRUST_ACCOUNT`, or the Domain Controllers OU.

## Use

```bash
pip install -e .
adhygiene users.csv computers.csv                       # Markdown report
adhygiene users.csv --now 2026-12-23 --json report.json # fixed reference date for reproducible reports
adhygiene users.csv computers.csv --stale-days 60 --fail-on critical
```

Exit codes:
- `1`: a finding at or above `--fail-on` (default `high`);
- `0`: nothing at that level;
- `2`: bad input.

## Example

[examples/users.csv](examples/users.csv) and [examples/computers.csv](examples/computers.csv) describe a **synthetic** `corp.example` domain. It contains:
- a SQL service account with an SPN, a 7-year-old password and RC4 only;
- a backup service account in Backup Operators with its password in the description;
- an old scanner account without pre-authentication;
- a test account with "password not required" that never logged on;
- a contractor account left enabled;
- a web app identity with unconstrained delegation;
- a helpdesk lead with leftover `adminCount`;
- a Server 2012 R2 app server with delegation, and an unused Windows 10 lab PC.

[examples/report.md](examples/report.md) shows the result. Healthy users, the domain controller (which legitimately has delegation), the current laptop and `krbtgt` stay clean.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The tests cover:
- date formats, including FILETIME;
- UAC bits versus boolean columns;
- DN parsing with escaped commas;
- every check, including the cases that stay quiet;
- the domain-controller exemption;
- the Domain Admins count and skipped built-ins;
- both example exports through the CLI.

MIT licensed. Pure standard library. For defensive review of domains you administer.
