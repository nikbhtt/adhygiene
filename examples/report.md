# Active Directory account hygiene

Files: users.csv, computers.csv. Reference date 2026-12-23.

| Enabled users | Stale users | Privileged users | Kerberoastable | Enabled computers | Stale computers |
|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 3 | 2 | 5 | 1 |

| ID | Severity | Account | Type | Finding | Detail |
|---|---|---|---|---|---|
| AD04 | critical | svc_backup | user | Kerberoastable: user account with an SPN (member of Backup Operators) | 1 SPN(s), e.g. HTTP/backup01.corp.example; password age 898 days. Any domain user can request a ticket and crack the password offline: use a gMSA or a 25+ character random password |
| AD04 | critical | svc_sql | user | Kerberoastable: user account with an SPN | 1 SPN(s), e.g. MSSQLSvc/sql01.corp.example:1433; password age 2843 days; RC4 only. Any domain user can request a ticket and crack the password offline: use a gMSA or a 25+ character random password |
| AD07 | critical | app.web | user | Unconstrained Kerberos delegation | anyone who controls this account can impersonate users who authenticate to it, including admins; use constrained or resource-based delegation |
| AD09 | critical | svc_backup | user | Password written in the description field | the description is readable by every domain user; rotate the password and clear the field |
| AD03 | high | adm.vikram | user | Password never expires (member of Domain Admins) | password age 689 days |
| AD03 | high | svc_backup | user | Password never expires (member of Backup Operators) | password age 898 days |
| AD05 | high | legacy.scanner | user | AS-REP roastable: Kerberos pre-authentication disabled | anyone can request encrypted material for this account without a password; enable pre-auth |
| AD06 | high | test.user | user | Password not required (PASSWD_NOTREQD) | the account may have an empty password; clear the flag and set a password |
| AD07 | high | APP-OLD$ | computer | Unconstrained Kerberos delegation | anyone who controls this account can impersonate users who authenticate to it, including admins; use constrained or resource-based delegation |
| AD10 | high | adm.vikram | user | Privileged password is 689 days old (member of Domain Admins) | rotate it; consider tiered admin accounts |
| AD10 | high | svc_backup | user | Privileged password is 898 days old (member of Backup Operators) | rotate it; consider tiered admin accounts |
| AD12 | high | APP-OLD$ | computer | Unsupported operating system: Windows Server 2012 (support ended Oct 2023) | Windows Server 2012 R2 Standard |
| AD12 | high | LAB-PC07$ | computer | Unsupported operating system: Windows 10 (support ended Oct 2025) | Windows 10 Pro |
| AD01 | medium | LAB-PC07$ | computer | Enabled but unused for 294 days | last logon 2026-03-03; disable it, then delete after a grace period |
| AD01 | medium | old.contractor | user | Enabled but unused for 234 days | last logon 2026-05-02; disable it, then delete after a grace period |
| AD02 | medium | test.user | user | Never logged on, created 143 days ago | an unused account with a set password is an easy target; disable it |
| AD03 | low | legacy.scanner | user | Password never expires | password age 2390 days |
| AD03 | low | svc_sql | user | Password never expires | password age 2843 days |
| AD08 | low | ex.admin | user | Disabled account still in privileged groups (member of Domain Admins) | remove the memberships |
| AD08 | low | helpdesk.lead | user | adminCount=1 but no longer in a privileged group | leftover from an old membership: AdminSDHolder ACLs still apply; reset adminCount and inheritance |
