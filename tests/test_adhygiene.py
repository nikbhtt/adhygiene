import json
from datetime import datetime, timezone
from pathlib import Path

from adhygiene.checks import check_account, check_all
from adhygiene.cli import main
from adhygiene.load import from_row, load, parse_date

EX = Path(__file__).parent.parent / "examples"
NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)
DA = "CN=Domain Admins,CN=Users,DC=corp,DC=example"


def user(**kw):
    row = {"SamAccountName": "u1", "Enabled": "True", "LastLogonDate": "2026-12-20", "PasswordLastSet": "2026-10-01",
           "whenCreated": "2024-01-01", "userAccountControl": "512"}
    row.update(kw)
    return from_row(row, "user")


def ids(a):
    return {(f.id, f.severity) for f in check_account(a, NOW)}


def test_date_formats_including_filetime():
    assert parse_date("12/20/2026 9:14:02 AM") == datetime(2026, 12, 20, 9, 14, 2, tzinfo=timezone.utc)
    assert parse_date("2026-12-20T09:00:00Z").day == 20
    assert parse_date("134100000000000000").year == 2025      # lastLogonTimestamp as FILETIME
    assert parse_date("0") is None and parse_date("") is None and parse_date("9223372036854775807") is None


def test_uac_bits_and_boolean_columns():
    a = user(userAccountControl=str(0x10000 | 0x400000))
    assert a.flag("DONT_EXPIRE_PASSWORD") and a.flag("DONT_REQ_PREAUTH")
    b = user(userAccountControl="512", PasswordNeverExpires="True", DoesNotRequirePreAuth="False")
    assert b.flag("DONT_EXPIRE_PASSWORD") and not b.flag("DONT_REQ_PREAUTH")
    assert not user(userAccountControl="514", Enabled="").enabled  # disabled bit used when Enabled is missing
    assert user(MemberOf=f"{DA};CN=Smith\\, J,OU=x").groups == ["Domain Admins", "Smith, J"]


def test_healthy_user_is_clean():
    assert ids(user()) == set()


def test_stale_and_never_used():
    assert ("AD01", "medium") in ids(user(LastLogonDate="2026-06-01"))
    assert ("AD01", "high") in ids(user(LastLogonDate="2026-06-01", MemberOf=DA))
    assert ("AD02", "medium") in ids(user(LastLogonDate="", whenCreated="2026-10-01"))
    assert ids(user(LastLogonDate="", whenCreated="2026-12-10")) == set()   # brand new
    assert ids(user(Enabled="False", LastLogonDate="2025-01-01")) == set()  # disabled stale is fine


def test_kerberoast_asrep_and_flags():
    k = check_account(user(ServicePrincipalName="MSSQLSvc/db:1433", PasswordLastSet="2020-01-01",
                           **{"msDS-SupportedEncryptionTypes": "4"}), NOW)
    roast = [f for f in k if f.id == "AD04"][0]
    assert roast.severity == "critical" and "RC4 only" in roast.detail
    assert ("AD04", "high") in ids(user(ServicePrincipalName="HTTP/app", PasswordLastSet="2026-11-01"))
    assert ("AD05", "high") in ids(user(userAccountControl=str(512 | 0x400000)))
    assert ("AD06", "high") in ids(user(userAccountControl=str(512 | 0x20)))
    assert ("AD11", "high") in ids(user(userAccountControl=str(512 | 0x80)))


def test_privileged_specifics():
    found = ids(user(MemberOf=DA, PasswordLastSet="2024-01-01", userAccountControl=str(512 | 0x10000)))
    assert {("AD03", "high"), ("AD10", "high")} <= found
    assert ("AD08", "low") in ids(user(AdminCount="1"))
    assert ("AD08", "low") in ids(user(Enabled="False", MemberOf=DA))
    assert ("AD09", "critical") in ids(user(Description="svc account pwd: Winter2025!"))
    assert ids(user(Description="Reset password via the portal")) == set()


def test_delegation_and_domain_controllers():
    dc = from_row({"Name": "DC01$", "Enabled": "True", "LastLogonDate": "2026-12-22", "OperatingSystem": "Windows Server 2022",
                   "userAccountControl": str(0x82000), "PrimaryGroupID": "516"}, "computer")
    srv = from_row({"Name": "APP$", "Enabled": "True", "LastLogonDate": "2026-12-22", "OperatingSystem": "Windows Server 2019",
                    "userAccountControl": str(0x81000)}, "computer")
    assert dc.is_dc and check_account(dc, NOW) == []
    assert ("AD07", "high") in ids(srv)
    assert ("AD07", "critical") in ids(user(userAccountControl=str(512 | 0x80000)))


def test_too_many_domain_admins_and_builtins():
    admins = [user(SamAccountName=f"a{i}", MemberOf=DA) for i in range(7)]
    krbtgt = user(SamAccountName="krbtgt", LastLogonDate="", whenCreated="2019-01-01", PasswordLastSet="2019-01-01")
    found = check_all(admins + [krbtgt], NOW)
    assert [f.title for f in found if f.account == "Domain Admins"] == ["7 enabled Domain Admins"]
    assert not any(f.account == "krbtgt" for f in found)


def test_examples_end_to_end(tmp_path):
    users, comps = load(EX / "users.csv"), load(EX / "computers.csv")
    assert {a.kind for a in users} == {"user"} and {a.kind for a in comps} == {"computer"}  # #TYPE header handled
    js = tmp_path / "r.json"
    assert main([str(EX / "users.csv"), str(EX / "computers.csv"), "--now", "2026-12-23", "--json", str(js)]) == 1
    r = json.loads(js.read_text())
    got = {(f["id"], f["account"]) for f in r["findings"]}
    for exp in [("AD04", "svc_sql"), ("AD04", "svc_backup"), ("AD09", "svc_backup"), ("AD05", "legacy.scanner"),
                ("AD06", "test.user"), ("AD07", "app.web"), ("AD07", "APP-OLD$"), ("AD12", "APP-OLD$"),
                ("AD01", "old.contractor"), ("AD08", "helpdesk.lead")]:
        assert exp in got, exp
    assert not any(a in ("asha.rao", "vikram.s", "DC01$", "FIN-LT22$", "krbtgt") for _, a in got)
    assert r["summary"]["kerberoastable"] == 2
    assert main([str(tmp_path / "missing.csv")]) == 2
