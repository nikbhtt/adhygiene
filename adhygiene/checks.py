"""Account hygiene and attack-path checks."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime

from .load import Account

SEV = ["info", "low", "medium", "high", "critical"]
PRIVILEGED = {"domain admins", "enterprise admins", "schema admins", "administrators", "account operators",
              "backup operators", "server operators", "print operators", "dnsadmins",
              "group policy creator owners", "enterprise key admins", "key admins"}
BUILTIN_IGNORE = {"krbtgt", "guest", "defaultaccount", "wdagutilityaccount"}
UNSUPPORTED_OS = [(re.compile(p, re.I), label) for p, label in [
    (r"windows xp", "Windows XP"), (r"windows 7", "Windows 7"), (r"windows 8(\.1)?\b", "Windows 8/8.1"),
    (r"server 2003", "Windows Server 2003"), (r"server 2008", "Windows Server 2008"),
    (r"server 2012", "Windows Server 2012 (support ended Oct 2023)"),
    (r"windows 10", "Windows 10 (support ended Oct 2025)")]]
PWD_IN_DESC = re.compile(r"\b(pw|pwd|pass|passwd|password|kennwort|mot de passe)\s*[:=]\s*\S+", re.I)
AES = 0x18  # AES128 | AES256 bits of msDS-SupportedEncryptionTypes


@dataclass
class Finding:
    id: str
    severity: str
    account: str
    kind: str
    title: str
    detail: str

    def to_dict(self):
        return asdict(self)


def privileged(a: Account) -> list[str]:
    return [g for g in a.groups if g.lower() in PRIVILEGED]


def _days(now: datetime, d: datetime | None) -> int | None:
    return None if d is None else (now - d).days


def check_account(a: Account, now: datetime, stale_days: int = 90) -> list[Finding]:
    out: list[Finding] = []
    add = lambda i, s, t, d: out.append(Finding(i, s, a.name, a.kind, t, d))
    if a.name.lower() in BUILTIN_IGNORE or a.name.lower().rstrip("$") in BUILTIN_IGNORE:
        return out
    priv = privileged(a)
    tag = f" (member of {', '.join(priv)})" if priv else ""
    logon_age, pwd_age, created_age = _days(now, a.last_logon), _days(now, a.pwd_last_set), _days(now, a.created)
    if a.description and PWD_IN_DESC.search(a.description):
        add("AD09", "critical", "Password written in the description field",
            "the description is readable by every domain user; rotate the password and clear the field")
    if not a.enabled:
        if priv:
            add("AD08", "low", "Disabled account still in privileged groups" + tag, "remove the memberships")
        return out
    if logon_age is not None and logon_age > stale_days:
        add("AD01", "high" if priv else "medium", f"Enabled but unused for {logon_age} days{tag}",
            f"last logon {a.last_logon:%Y-%m-%d}; disable it, then delete after a grace period")
    elif a.last_logon is None and created_age is not None and created_age > 30:
        add("AD02", "high" if priv else "medium", f"Never logged on, created {created_age} days ago{tag}",
            "an unused account with a set password is an easy target; disable it")
    if a.kind == "user":
        if a.spns:
            weak = a.enc_types is not None and not (a.enc_types & AES)
            sev = "critical" if priv or (pwd_age is not None and pwd_age > 365) else "high"
            add("AD04", sev, "Kerberoastable: user account with an SPN" + tag,
                f"{len(a.spns)} SPN(s), e.g. {a.spns[0]}; password age {pwd_age if pwd_age is not None else '?'} days"
                + ("; RC4 only" if weak else "") +
                ". Any domain user can request a ticket and crack the password offline: use a gMSA or a 25+ "
                "character random password")
        if a.flag("DONT_REQ_PREAUTH"):
            add("AD05", "critical" if priv else "high", "AS-REP roastable: Kerberos pre-authentication disabled" + tag,
                "anyone can request encrypted material for this account without a password; enable pre-auth")
        if a.flag("PASSWD_NOTREQD"):
            add("AD06", "high", "Password not required (PASSWD_NOTREQD)" + tag,
                "the account may have an empty password; clear the flag and set a password")
        if a.flag("ENCRYPTED_TEXT_PWD_ALLOWED"):
            add("AD11", "high", "Reversible password encryption" + tag, "the password is stored recoverably; clear it")
        if a.flag("USE_DES_KEY_ONLY"):
            add("AD11", "high", "DES-only Kerberos keys" + tag, "DES is broken; clear USE_DES_KEY_ONLY")
        if a.flag("DONT_EXPIRE_PASSWORD"):
            add("AD03", "high" if priv else "low", "Password never expires" + tag,
                f"password age {pwd_age if pwd_age is not None else '?'} days")
        if priv and pwd_age is not None and pwd_age > 365:
            add("AD10", "high", f"Privileged password is {pwd_age} days old" + tag, "rotate it; consider tiered admin accounts")
        if a.admin_count and not priv:
            add("AD08", "low", "adminCount=1 but no longer in a privileged group",
                "leftover from an old membership: AdminSDHolder ACLs still apply; reset adminCount and inheritance")
    if a.flag("TRUSTED_FOR_DELEGATION") and not a.is_dc:
        add("AD07", "critical" if a.kind == "user" else "high", "Unconstrained Kerberos delegation" + tag,
            "anyone who controls this account can impersonate users who authenticate to it, including admins; "
            "use constrained or resource-based delegation")
    if a.kind == "computer":
        for rx, label in UNSUPPORTED_OS:
            if rx.search(a.os):
                add("AD12", "high", f"Unsupported operating system: {label}", a.os)
                break
    return out


def check_all(accounts: list[Account], now: datetime, stale_days: int = 90, max_domain_admins: int = 5):
    out = [f for a in accounts for f in check_account(a, now, stale_days)]
    da = [a.name for a in accounts if a.enabled and any(g.lower() == "domain admins" for g in a.groups)]
    if len(da) > max_domain_admins:
        out.append(Finding("AD08", "medium", "Domain Admins", "group", f"{len(da)} enabled Domain Admins",
                           f"keep it to a few break-glass and tier-0 accounts: {', '.join(sorted(da))}"))
    return sorted(out, key=lambda f: (-SEV.index(f.severity), f.id, f.account))


def summary(accounts: list[Account], now: datetime, stale_days: int = 90) -> dict:
    users = [a for a in accounts if a.kind == "user" and a.enabled]
    comps = [a for a in accounts if a.kind == "computer" and a.enabled]
    stale = lambda xs: sum(1 for a in xs if (a.last_logon and (now - a.last_logon).days > stale_days))
    return {"enabled_users": len(users), "stale_users": stale(users), "enabled_computers": len(comps),
            "stale_computers": stale(comps), "privileged_users": sum(1 for a in users if privileged(a)),
            "kerberoastable": sum(1 for a in users if a.spns)}
