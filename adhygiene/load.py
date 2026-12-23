"""Read Get-ADUser / Get-ADComputer CSV exports (Export-Csv) with tolerant field handling."""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

UAC = {"ACCOUNTDISABLE": 0x2, "PASSWD_NOTREQD": 0x20, "ENCRYPTED_TEXT_PWD_ALLOWED": 0x80,
       "DONT_EXPIRE_PASSWORD": 0x10000, "TRUSTED_FOR_DELEGATION": 0x80000, "USE_DES_KEY_ONLY": 0x200000,
       "DONT_REQ_PREAUTH": 0x400000, "SERVER_TRUST_ACCOUNT": 0x2000}
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def parse_date(v) -> datetime | None:
    if v is None:
        return None
    s = str(v).strip()
    if not s or s in ("0", "-1", "9223372036854775807"):
        return None
    if re.fullmatch(r"\d{15,19}", s):  # Windows FILETIME (100 ns since 1601), e.g. lastLogonTimestamp
        return FILETIME_EPOCH + timedelta(microseconds=int(s) // 10)
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d", "%m/%d/%Y"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _bool(v) -> bool | None:
    s = str(v).strip().lower() if v is not None else ""
    return True if s in ("true", "1", "yes") else False if s in ("false", "0", "no") else None


def _get(row: dict, *names):
    low = {k.lower().replace("-", "").replace("_", ""): v for k, v in row.items() if k}
    for n in names:
        v = low.get(n.lower().replace("-", "").replace("_", ""))
        if v not in (None, ""):
            return v
    return None


def _cn(dn: str) -> str:
    m = re.match(r"\s*CN=((?:\\,|[^,])+)", dn, re.I)
    return (m.group(1).replace("\\,", ",") if m else dn).strip()


@dataclass
class Account:
    name: str
    kind: str                      # user | computer
    enabled: bool
    last_logon: datetime | None
    pwd_last_set: datetime | None
    created: datetime | None
    groups: list[str] = field(default_factory=list)
    spns: list[str] = field(default_factory=list)
    uac: int = 0
    admin_count: bool = False
    description: str = ""
    os: str = ""
    dn: str = ""
    enc_types: int | None = None
    primary_group: int | None = None

    def flag(self, name: str) -> bool:
        return bool(self.uac & UAC[name])

    @property
    def is_dc(self) -> bool:
        return self.kind == "computer" and (self.primary_group == 516 or self.flag("SERVER_TRUST_ACCOUNT")
                                            or "ou=domain controllers" in self.dn.lower())


def from_row(row: dict, kind: str) -> Account:
    name = _get(row, "SamAccountName", "Name", "sAMAccountName")
    if not name:
        raise ValueError("row without SamAccountName/Name")
    uac = int(_get(row, "userAccountControl", "UserAccountControl") or 0)
    # explicit boolean columns (Get-ADUser properties) win over, or fill in, UAC bits
    for col, bit in (("PasswordNeverExpires", "DONT_EXPIRE_PASSWORD"), ("PasswordNotRequired", "PASSWD_NOTREQD"),
                     ("DoesNotRequirePreAuth", "DONT_REQ_PREAUTH"), ("TrustedForDelegation", "TRUSTED_FOR_DELEGATION"),
                     ("AllowReversiblePasswordEncryption", "ENCRYPTED_TEXT_PWD_ALLOWED")):
        b = _bool(_get(row, col))
        if b is True:
            uac |= UAC[bit]
        elif b is False:
            uac &= ~UAC[bit]
    enabled = _bool(_get(row, "Enabled"))
    if enabled is None:
        enabled = not (uac & UAC["ACCOUNTDISABLE"])
    groups = [_cn(g) for g in re.split(r";|\|", _get(row, "MemberOf") or "") if g.strip()]
    spns = [s.strip() for s in re.split(r"[;|]", _get(row, "ServicePrincipalName", "ServicePrincipalNames") or "")
            if s.strip()]
    enc = _get(row, "msDS-SupportedEncryptionTypes", "SupportedEncryptionTypes")
    pg = _get(row, "PrimaryGroupID")
    return Account(str(name), kind, enabled,
                   parse_date(_get(row, "LastLogonDate", "LastLogonTimestamp", "lastLogon")),
                   parse_date(_get(row, "PasswordLastSet", "pwdLastSet")),
                   parse_date(_get(row, "whenCreated", "Created")),
                   groups, spns, uac, _bool(_get(row, "AdminCount", "adminCount")) or False,
                   _get(row, "Description") or "", _get(row, "OperatingSystem") or "",
                   _get(row, "DistinguishedName") or "", int(enc) if enc and str(enc).isdigit() else None,
                   int(pg) if pg and str(pg).isdigit() else None)


def load(path: str | Path, kind: str = "auto") -> list[Account]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        text = f.read()
    lines = text.splitlines()
    if lines and lines[0].startswith("#TYPE"):  # Windows PowerShell 5 Export-Csv header
        lines = lines[1:]
    rows = list(csv.DictReader(lines))
    if kind == "auto":
        cols = {c.lower() for c in (rows[0].keys() if rows else [])}
        kind = "computer" if "operatingsystem" in cols else "user"
    return [from_row(r, kind) for r in rows]
