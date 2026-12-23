"""adhygiene: find risky, stale and attackable accounts in Active Directory CSV exports."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .checks import SEV, check_all, summary
from .load import load, parse_date


def to_markdown(files, s, findings, now) -> str:
    L = ["# Active Directory account hygiene", "",
         f"Files: {', '.join(files)}. Reference date {now:%Y-%m-%d}.", "",
         "| Enabled users | Stale users | Privileged users | Kerberoastable | Enabled computers | Stale computers |",
         "|---:|---:|---:|---:|---:|---:|",
         f"| {s['enabled_users']} | {s['stale_users']} | {s['privileged_users']} | {s['kerberoastable']} | "
         f"{s['enabled_computers']} | {s['stale_computers']} |", ""]
    if not findings:
        return "\n".join(L + ["No findings."]) + "\n"
    L += ["| ID | Severity | Account | Type | Finding | Detail |", "|---|---|---|---|---|---|"]
    for f in findings:
        L.append(f"| {f.id} | {f.severity} | {f.account} | {f.kind} | {f.title} | {f.detail.replace('|', '/')} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="adhygiene", description=__doc__)
    ap.add_argument("files", nargs="+", help="Get-ADUser / Get-ADComputer CSV exports (type is auto-detected)")
    ap.add_argument("--now", help="reference date (default: today, UTC); set it for reproducible reports")
    ap.add_argument("--stale-days", type=int, default=90)
    ap.add_argument("--max-domain-admins", type=int, default=5)
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--fail-on", choices=SEV + ["none"], default="high")
    a = ap.parse_args(argv)
    now = parse_date(a.now) if a.now else datetime.now(timezone.utc)
    if now is None:
        print(f"error: cannot parse --now {a.now!r}", file=sys.stderr)
        return 2
    accounts = []
    try:
        for p in a.files:
            accounts += load(p)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    findings = check_all(accounts, now, a.stale_days, a.max_domain_admins)
    s = summary(accounts, now, a.stale_days)
    md = to_markdown(a.files, s, findings, now)
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    if a.json:
        Path(a.json).write_text(json.dumps({"summary": s, "findings": [f.to_dict() for f in findings]}, indent=2)
                                + "\n", encoding="utf-8")
    if not a.md and not a.json:
        print(md)
    if a.fail_on == "none":
        return 0
    return 1 if any(SEV.index(f.severity) >= SEV.index(a.fail_on) for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
