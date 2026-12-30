"""Behavioral tests for agentmailbox-skills CLIs, manifests, and SKILL.md files."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

PACK_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = PACK_ROOT.parent
AUDIT_SCRIPT = PACK_ROOT / "skills" / "deliverability-audit" / "scripts" / "audit_dns.py"
SCAN_SCRIPT = PACK_ROOT / "skills" / "agent-email-safety" / "scripts" / "scan_repo.py"
COST_SCRIPT = PACK_ROOT / "skills" / "email-cost-check" / "scripts" / "estimate_cost.py"


def _load_script_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

EXPECTED_SKILLS = (
    "deliverability-audit",
    "agent-email-safety",
    "email-cost-check",
    "migrate-to-agentmailbox",
)


def _run_cli(script: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


# ---------------------------------------------------------------------------
# Skill 1: deliverability-audit (audit_dns.py)
# ---------------------------------------------------------------------------


def test_audit_dns_healthy_domain_passes_all_checks(tmp_path: Path) -> None:
    fixture = {
        "MX": {
            "good.example": ["10 inbound-smtp.eu-west-2.amazonaws.com."],
        },
        "TXT": {
            "good.example": ["v=spf1 include:spf.provider.example -all"],
            "spf.provider.example": ["v=spf1 ip4:203.0.113.0/24 -all"],
            "_dmarc.good.example": [
                "v=DMARC1; p=reject; rua=mailto:dmarc@good.example; adkim=s; aspf=s; pct=100"
            ],
            "selector1._domainkey.good.example": [
                "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtokenkey"
            ],
            "_mta-sts.good.example": ["v=STSv1; id=2026122901"],
        },
    }
    fixture_path = tmp_path / "healthy.json"
    fixture_path.write_text(json.dumps(fixture), encoding="utf-8")

    proc = _run_cli(
        AUDIT_SCRIPT,
        "good.example",
        "--fixture-json",
        str(fixture_path),
        "--json",
        "--strict",
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["domain"] == "good.example"
    assert data["overall_grade"] == "PASS"
    assert data["spf_lookup_count"] == 1
    assert {c["check"]: c["grade"] for c in data["checks"]} == {
        "MX": "PASS",
        "SPF": "PASS",
        "DMARC": "PASS",
        "DKIM": "PASS",
        "MTA-STS": "PASS",
    }


def test_audit_dns_broken_domain_flags_spf_overflow_dmarc_none_and_missing_mx(
    tmp_path: Path,
) -> None:
    # Build an SPF chain totaling 12 DNS lookups (>10 RFC 7208 limit).
    txt_records: dict[str, list[str]] = {
        "broken.example": [
            "v=spf1 include:inc1.example include:inc2.example include:inc3.example "
            "include:inc4.example a mx -all"
        ],
        "inc1.example": ["v=spf1 include:leaf1.example include:leaf2.example -all"],
        "inc2.example": ["v=spf1 include:leaf3.example include:leaf4.example -all"],
        "inc3.example": ["v=spf1 include:leaf5.example include:leaf6.example -all"],
        "inc4.example": ["v=spf1 ip4:198.51.100.0/24 -all"],
        "leaf1.example": ["v=spf1 ip4:198.51.100.1 -all"],
        "leaf2.example": ["v=spf1 ip4:198.51.100.2 -all"],
        "leaf3.example": ["v=spf1 ip4:198.51.100.3 -all"],
        "leaf4.example": ["v=spf1 ip4:198.51.100.4 -all"],
        "leaf5.example": ["v=spf1 ip4:198.51.100.5 -all"],
        "leaf6.example": ["v=spf1 ip4:198.51.100.6 -all"],
        "_dmarc.broken.example": ["v=DMARC1; p=none"],
    }
    fixture = {"MX": {}, "TXT": txt_records}
    fixture_path = tmp_path / "broken.json"
    fixture_path.write_text(json.dumps(fixture), encoding="utf-8")

    proc = _run_cli(
        AUDIT_SCRIPT,
        "broken.example",
        "--fixture-json",
        str(fixture_path),
        "--json",
        "--strict",
    )
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["overall_grade"] == "FAIL"
    assert data["spf_lookup_count"] == 12
    by_check = {c["check"]: c for c in data["checks"]}
    assert by_check["MX"]["grade"] == "FAIL"
    assert by_check["SPF"]["grade"] == "FAIL"
    assert by_check["DMARC"]["grade"] == "FAIL"
    assert by_check["DKIM"]["grade"] == "WARN"
    assert by_check["MTA-STS"]["grade"] == "WARN"
    assert by_check["MX"]["fix"]
    assert by_check["SPF"]["fix"]
    assert by_check["DMARC"]["fix"]


def test_audit_dns_spf_plus_all_and_softfail_and_cycle_handling(tmp_path: Path) -> None:
    plus_all_path = tmp_path / "plus_all.json"
    plus_all_path.write_text(
        json.dumps(
            {
                "MX": {"open.example": ["10 mail.open.example."]},
                "TXT": {
                    "open.example": ["v=spf1 include:loop.example +all"],
                    "loop.example": ["v=spf1 include:open.example -all"],
                    "_dmarc.open.example": ["v=DMARC1; p=none; rua=mailto:dmarc@open.example"],
                },
            }
        ),
        encoding="utf-8",
    )
    proc = _run_cli(AUDIT_SCRIPT, "open.example", "--fixture-json", str(plus_all_path), "--json")
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    by_check = {c["check"]: c for c in data["checks"]}
    assert by_check["SPF"]["grade"] == "FAIL"
    assert "-all" in by_check["SPF"]["fix"]
    assert any("cycle" in d.lower() for d in by_check["SPF"]["details"])
    assert by_check["DMARC"]["grade"] == "WARN"
    assert "p=quarantine" in by_check["DMARC"]["fix"]

    softfail_path = tmp_path / "softfail.json"
    softfail_path.write_text(
        json.dumps(
            {
                "MX": {"soft.example": ["10 mail.soft.example."]},
                "TXT": {
                    "soft.example": ["v=spf1 ip4:203.0.113.10 ~all"],
                    "_dmarc.soft.example": [
                        "v=DMARC1; p=quarantine; rua=mailto:dmarc@soft.example"
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    soft_proc = _run_cli(
        AUDIT_SCRIPT, "soft.example", "--fixture-json", str(softfail_path), "--json"
    )
    assert soft_proc.returncode == 0
    soft_data = json.loads(soft_proc.stdout)
    soft_by_check = {c["check"]: c for c in soft_data["checks"]}
    assert soft_by_check["SPF"]["grade"] == "WARN"
    assert "-all" in soft_by_check["SPF"]["fix"]


def test_audit_dns_duplicate_spf_and_invalid_domain_and_missing_dig(tmp_path: Path) -> None:
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(
        json.dumps(
            {
                "MX": {"dup.example": ["10 mail.dup.example."]},
                "TXT": {
                    "dup.example": [
                        "v=spf1 include:a.example -all",
                        "v=spf1 include:b.example -all",
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    dup_proc = _run_cli(AUDIT_SCRIPT, "dup.example", "--fixture-json", str(dup_path), "--json")
    assert dup_proc.returncode == 0
    assert {c["check"]: c["grade"] for c in json.loads(dup_proc.stdout)["checks"]}["SPF"] == "FAIL"

    bad_domain = _run_cli(AUDIT_SCRIPT, "https://example.com", "--fixture-json", str(dup_path))
    assert bad_domain.returncode == 1
    assert "bare domain" in bad_domain.stderr.lower()

    no_dig_env = {k: v for k, v in os.environ.items() if k != "PATH"}
    no_dig_env["PATH"] = ""
    missing_dig = _run_cli(AUDIT_SCRIPT, "example.com", env=no_dig_env)
    assert missing_dig.returncode == 1
    assert "dig" in missing_dig.stderr.lower()


def test_audit_dns_blocks_argument_injection_and_handles_dig_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_mod = _load_script_module("audit_dns_test_mod", AUDIT_SCRIPT)

    # 1. Invalid include/redirect targets must never be passed to resolver.lookup().
    queried: list[tuple[str, str]] = []

    class SpyResolver:
        source_label = "spy"

        def __init__(self, txt_map: dict[str, list[str]]) -> None:
            self._txt = txt_map

        def lookup(self, name: str, rdtype: str) -> list[str]:
            queried.append((name, rdtype))
            if rdtype == "MX":
                return ["10 mail.inject.example."]
            return list(self._txt.get(name, []))

    spy = SpyResolver(
        {
            "inject.example": ["v=spf1 include:-f.env -all"],
            "_dmarc.inject.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@inject.example"],
        }
    )
    report = audit_mod.audit_domain("inject.example", resolver=spy)
    by_check = {c.check: c for c in report.checks}
    assert by_check["SPF"].grade == audit_mod.Grade.FAIL
    assert "permerror" in by_check["SPF"].summary.lower()
    assert all(name != "-f.env" for name, _ in queried)

    # 2. DigDnsResolver.lookup rejects leading -, @, + before invoking subprocess.run,
    #    and parses NOERROR/NXDOMAIN vs SERVFAIL/REFUSED/nonzero exit.
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.shutil, "which", lambda _: "/usr/bin/dig")
        called_subproc = False

        def fail_if_called(*args: Any, **kwargs: Any) -> Any:
            nonlocal called_subproc
            called_subproc = True
            raise AssertionError("subprocess.run should not be called for unsafe target")

        mp.setattr(audit_mod.subprocess, "run", fail_if_called)
        dig_resolver = audit_mod.DigDnsResolver()
        for unsafe_target in ("-f.env", "@1.1.1.1", "+short"):
            with pytest.raises(audit_mod.InvalidDomainError):
                dig_resolver.lookup(unsafe_target, "TXT")
        assert not called_subproc

        captured_cmd: list[str] = []

        def fake_dig_servfail(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_cmd[:] = cmd
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    ";; Got answer:\n"
                    ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1234\n"
                    ";; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1\n"
                ),
                stderr="",
            )

        mp.setattr(audit_mod.subprocess, "run", fake_dig_servfail)
        with pytest.raises(audit_mod.AuditError, match="SERVFAIL"):
            dig_resolver.lookup("example.com", "TXT")
        assert "+noall" in captured_cmd
        assert "+answer" in captured_cmd
        assert "+comments" in captured_cmd
        assert "+tries=2" in captured_cmd
        assert "-q" in captured_cmd
        assert "-t" in captured_cmd

        def fake_dig_nonzero(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 9, stdout=";; connection timed out\n", stderr="")

        mp.setattr(audit_mod.subprocess, "run", fake_dig_nonzero)
        with pytest.raises(audit_mod.AuditError, match="exited 9"):
            dig_resolver.lookup("example.com", "TXT")

        def fake_dig_nxdomain(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 99\n",
                stderr="",
            )

        mp.setattr(audit_mod.subprocess, "run", fake_dig_nxdomain)
        assert dig_resolver.lookup("missing.example", "TXT") == []

        def fake_dig_cname_and_txt(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 77\n"
                    ";; ANSWER SECTION:\n"
                    'alias.example.\t300\tIN\tCNAME\ttarget.example.\n'
                    'target.example.\t300\tIN\tTXT\t"v=spf1 " "ip4:203.0.113.1 -all"\n'
                ),
                stderr="",
            )

        mp.setattr(audit_mod.subprocess, "run", fake_dig_cname_and_txt)
        assert dig_resolver.lookup("alias.example", "TXT") == ["v=spf1 ip4:203.0.113.1 -all"]

    # 4. End-to-end CLI with a fake `dig` returning SERVFAIL exits 1 and gives no DNS fix advice.
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    fake_dig = fake_bin / "dig"
    fake_dig.write_text(
        "#!/bin/sh\n"
        'echo ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    fake_dig.chmod(0o755)
    fake_env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
    proc = _run_cli(AUDIT_SCRIPT, "broken-dns.example", env=fake_env)
    assert proc.returncode == 1
    assert "servfail" in proc.stderr.lower()
    assert "recommended dns fixes" not in proc.stdout.lower()


def test_audit_dns_spf_cidr_first_all_permerror_redirect_and_bounded_dag(
    tmp_path: Path,
) -> None:
    audit_mod = _load_script_module("audit_dns_spf_mod", AUDIT_SCRIPT)

    # 1. Bare CIDR and dual-CIDR forms on `a` and `mx` count as 1 each; ip4/ip6 count as 0.
    cidr_fixture = tmp_path / "cidr.json"
    cidr_fixture.write_text(
        json.dumps(
            {
                "MX": {"cidr.example": ["10 mail.cidr.example."]},
                "TXT": {
                    "cidr.example": [
                        "v=spf1 a/24 mx/24 a//64 mx/24//64 ip4:203.0.113.0/24 ip6:2001:db8::/32 -all"
                    ],
                    "_dmarc.cidr.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@cidr.example"],
                },
            }
        ),
        encoding="utf-8",
    )
    proc = _run_cli(AUDIT_SCRIPT, "cidr.example", "--fixture-json", str(cidr_fixture), "--json")
    assert proc.returncode == 0
    cidr_data = json.loads(proc.stdout)
    assert cidr_data["spf_lookup_count"] == 4
    assert {c["check"]: c["grade"] for c in cidr_data["checks"]}["SPF"] == "PASS"

    # 2. First `all` wins (`+all -all` -> FAIL), trailing mechanisms after `-all` ignored, and `redirect=` ignored when `all` present.
    first_all_fixture = tmp_path / "first_all.json"
    first_all_fixture.write_text(
        json.dumps(
            {
                "MX": {
                    "plusfirst.example": ["10 mail.plusfirst.example."],
                    "stopearly.example": ["10 mail.stopearly.example."],
                    "redirignored.example": ["10 mail.redirignored.example."],
                },
                "TXT": {
                    "plusfirst.example": ["v=spf1 +all -all"],
                    "stopearly.example": [
                        "v=spf1 -all include:dead1.example include:dead2.example a mx"
                    ],
                    "redirignored.example": ["v=spf1 ip4:203.0.113.1 redirect=missing.example -all"],
                },
            }
        ),
        encoding="utf-8",
    )
    p1 = json.loads(
        _run_cli(AUDIT_SCRIPT, "plusfirst.example", "--fixture-json", str(first_all_fixture), "--json").stdout
    )
    assert {c["check"]: c["grade"] for c in p1["checks"]}["SPF"] == "FAIL"

    p2 = json.loads(
        _run_cli(AUDIT_SCRIPT, "stopearly.example", "--fixture-json", str(first_all_fixture), "--json").stdout
    )
    assert p2["spf_lookup_count"] == 0
    assert {c["check"]: c["grade"] for c in p2["checks"]}["SPF"] == "PASS"

    p3 = json.loads(
        _run_cli(AUDIT_SCRIPT, "redirignored.example", "--fixture-json", str(first_all_fixture), "--json").stdout
    )
    assert p3["spf_lookup_count"] == 0
    assert {c["check"]: c["grade"] for c in p3["checks"]}["SPF"] == "PASS"

    # 3. Missing/duplicate include target -> FAIL permerror; redirect propagates target `all` policy (+all/FAIL, ~all/WARN, -all/PASS).
    redir_fixture = tmp_path / "redir.json"
    redir_fixture.write_text(
        json.dumps(
            {
                "MX": {
                    "missinc.example": ["10 mail.example."],
                    "dupinc.example": ["10 mail.example."],
                    "rplus.example": ["10 mail.example."],
                    "rsoft.example": ["10 mail.example."],
                    "rpass.example": ["10 mail.example."],
                },
                "TXT": {
                    "missinc.example": ["v=spf1 include:nope.example -all"],
                    "dupinc.example": ["v=spf1 include:multi.example -all"],
                    "multi.example": ["v=spf1 ip4:203.0.113.1 -all", "v=spf1 ip4:203.0.113.2 -all"],
                    "rplus.example": ["v=spf1 redirect=_spf_open.example"],
                    "_spf_open.example": ["v=spf1 +all"],
                    "rsoft.example": ["v=spf1 redirect=_spf_soft.example"],
                    "_spf_soft.example": ["v=spf1 ~all"],
                    "rpass.example": ["v=spf1 redirect=_spf_strict.example"],
                    "_spf_strict.example": ["v=spf1 ip4:203.0.113.9 -all"],
                },
            }
        ),
        encoding="utf-8",
    )
    for host, expected_grade in (
        ("missinc.example", "FAIL"),
        ("dupinc.example", "FAIL"),
        ("rplus.example", "FAIL"),
        ("rsoft.example", "WARN"),
        ("rpass.example", "PASS"),
    ):
        res = json.loads(
            _run_cli(AUDIT_SCRIPT, host, "--fixture-json", str(redir_fixture), "--json").stdout
        )
        assert {c["check"]: c["grade"] for c in res["checks"]}["SPF"] == expected_grade, host

    # 4. Diamond SPF DAG cannot cause exponential blowup thanks to shared cache and lookup budget.
    dag_txt: dict[str, list[str]] = {
        "diamond.example": ["v=spf1 include:n0a.example include:n0b.example -all"]
    }
    for level in range(12):
        nxt = level + 1
        dag_txt[f"n{level}a.example"] = [f"v=spf1 include:n{nxt}a.example include:n{nxt}b.example -all"]
        dag_txt[f"n{level}b.example"] = [f"v=spf1 include:n{nxt}a.example include:n{nxt}b.example -all"]
    dag_txt["n12a.example"] = ["v=spf1 ip4:203.0.113.1 -all"]
    dag_txt["n12b.example"] = ["v=spf1 ip4:203.0.113.2 -all"]

    lookup_calls = 0

    class CountingResolver:
        source_label = "counting"

        def lookup(self, name: str, rdtype: str) -> list[str]:
            nonlocal lookup_calls
            if rdtype == "TXT" and not name.startswith("_") and "._domainkey." not in name:
                lookup_calls += 1
            if rdtype == "MX":
                return ["10 mail.diamond.example."]
            return list(dag_txt.get(name, []))

    dag_report = audit_mod.audit_domain("diamond.example", resolver=CountingResolver())
    assert {c.check: c.grade for c in dag_report.checks}["SPF"] == audit_mod.Grade.FAIL
    assert lookup_calls <= 12


def test_audit_dns_dmarc_organizational_domain_fallback_and_sp_policy(tmp_path: Path) -> None:
    audit_mod = _load_script_module("audit_dns_dmarc_mod", AUDIT_SCRIPT)
    queried_hosts: list[str] = []

    records_txt: dict[str, list[str]] = {
        "mail.corp.example": ["v=spf1 -all"],
        "_dmarc.corp.example": ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@corp.example"],
        "mail.ukfirm.co.uk": ["v=spf1 -all"],
        "_dmarc.ukfirm.co.uk": ["v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@ukfirm.co.uk"],
        "mail.aufirm.com.au": ["v=spf1 -all"],
        "_dmarc.aufirm.com.au": ["v=DMARC1; p=reject; rua=mailto:dmarc@aufirm.com.au"],
        "direct.corp.example": ["v=spf1 -all"],
        "_dmarc.direct.corp.example": ["v=DMARC1; p=none; rua=mailto:dmarc@direct.corp.example"],
        "nodmarc.co.uk": ["v=spf1 -all"],
    }

    class SpyResolver:
        source_label = "spy"

        def lookup(self, name: str, rdtype: str) -> list[str]:
            queried_hosts.append(name)
            if rdtype == "MX":
                return [f"10 mail.{name}."]
            return list(records_txt.get(name, []))

    resolver = SpyResolver()

    # Subdomain inherits org domain `sp=quarantine` -> PASS.
    r1 = {c.check: c for c in audit_mod.audit_domain("mail.corp.example", resolver=resolver).checks}
    assert r1["DMARC"].grade == audit_mod.Grade.PASS
    assert "sp=quarantine" in r1["DMARC"].summary

    # Multi-label public suffix `.co.uk` falls back to `ukfirm.co.uk` honoring `sp=none` -> WARN.
    r2 = {c.check: c for c in audit_mod.audit_domain("mail.ukfirm.co.uk", resolver=resolver).checks}
    assert r2["DMARC"].grade == audit_mod.Grade.WARN
    assert "sp=none" in r2["DMARC"].summary

    # Multi-label public suffix `.com.au` without `sp=` falls back to `p=reject` -> PASS.
    r3 = {c.check: c for c in audit_mod.audit_domain("mail.aufirm.com.au", resolver=resolver).checks}
    assert r3["DMARC"].grade == audit_mod.Grade.PASS
    assert "p=reject" in r3["DMARC"].summary

    # Direct subdomain record takes precedence over org domain record.
    r4 = {c.check: c for c in audit_mod.audit_domain("direct.corp.example", resolver=resolver).checks}
    assert r4["DMARC"].grade == audit_mod.Grade.WARN
    assert "p=none" in r4["DMARC"].summary

    # Apex `nodmarc.co.uk` fails DMARC and never queries `_dmarc.co.uk`.
    r5 = {c.check: c for c in audit_mod.audit_domain("nodmarc.co.uk", resolver=resolver).checks}
    assert r5["DMARC"].grade == audit_mod.Grade.FAIL
    assert "_dmarc.co.uk" not in queried_hosts


def test_audit_dns_spf_macro_targets_warn_and_count_lookup_without_dig(tmp_path: Path) -> None:
    audit_mod = _load_script_module("audit_dns_macro_mod", AUDIT_SCRIPT)
    queried: list[tuple[str, str]] = []

    records_txt: dict[str, list[str]] = {
        "pphosted.example": [
            "v=spf1 include:%{ir}.%{v}.%{d}.spf.has.pphosted.com -all"
        ],
        "_dmarc.pphosted.example": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@pphosted.example"
        ],
        "redir-macro.example": [
            "v=spf1 redirect=%{d}.spf.hosted.example"
        ],
        "_dmarc.redir-macro.example": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@redir-macro.example"
        ],
        "other-macros.example": [
            "v=spf1 include:a%%b.example include:c%_d.example include:e%-f.example -all"
        ],
        "_dmarc.other-macros.example": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@other-macros.example"
        ],
        "bad-flag.example": [
            "v=spf1 include:-f.env -all"
        ],
        "_dmarc.bad-flag.example": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@bad-flag.example"
        ],
    }

    class SpyResolver:
        source_label = "spy"

        def lookup(self, name: str, rdtype: str) -> list[str]:
            queried.append((name, rdtype))
            if rdtype == "MX":
                return [f"10 mail.{name}."]
            return list(records_txt.get(name, []))

    resolver = SpyResolver()

    # 1. Hosted SPF macro include -> WARN (not FAIL), counts 1 lookup, never queries macro target.
    pp_report = audit_mod.audit_domain("pphosted.example", resolver=resolver)
    pp_spf = {c.check: c for c in pp_report.checks}["SPF"]
    assert pp_report.spf_lookup_count == 1
    assert pp_spf.grade == audit_mod.Grade.WARN
    assert "cannot be statically expanded" in pp_spf.summary.lower()
    assert all("%{" not in name for name, _ in queried)

    # 2. Macro redirect -> WARN, counts 1 lookup, never queries macro target.
    rm_report = audit_mod.audit_domain("redir-macro.example", resolver=resolver)
    rm_spf = {c.check: c for c in rm_report.checks}["SPF"]
    assert rm_report.spf_lookup_count == 1
    assert rm_spf.grade == audit_mod.Grade.WARN
    assert "cannot be statically expanded" in rm_spf.summary.lower()
    assert all("%{" not in name for name, _ in queried)

    # 3. %%, %_, %- macros all count 1 lookup each, warn, and are never queried.
    om_report = audit_mod.audit_domain("other-macros.example", resolver=resolver)
    om_spf = {c.check: c for c in om_report.checks}["SPF"]
    assert om_report.spf_lookup_count == 3
    assert om_spf.grade == audit_mod.Grade.WARN
    assert all("%" not in name for name, _ in queried)

    # 4. Malformed non-macro target (`include:-f.env`) still grades FAIL permerror and never queries `-f.env`.
    bf_report = audit_mod.audit_domain("bad-flag.example", resolver=resolver)
    bf_spf = {c.check: c for c in bf_report.checks}["SPF"]
    assert bf_spf.grade == audit_mod.Grade.FAIL
    assert "permerror" in bf_spf.summary.lower()
    assert all(name != "-f.env" for name, _ in queried)


def test_audit_dns_inherited_duplicate_dmarc_fix_uses_effective_host_and_domain(
    tmp_path: Path,
) -> None:
    fixture_path = tmp_path / "dup_org_dmarc.json"
    fixture_path.write_text(
        json.dumps(
            {
                "MX": {
                    "mail.corp.example": ["10 inbound.corp.example."],
                    "corp.example": ["10 inbound.corp.example."],
                },
                "TXT": {
                    "mail.corp.example": ["v=spf1 ip4:203.0.113.10 -all"],
                    "corp.example": ["v=spf1 ip4:203.0.113.10 -all"],
                    "_dmarc.corp.example": [
                        "v=DMARC1; p=quarantine; rua=mailto:dmarc@corp.example",
                        "v=DMARC1; p=reject; rua=mailto:sec@corp.example",
                    ],
                },
            }
        ),
        encoding="utf-8",
    )

    sub_proc = _run_cli(
        AUDIT_SCRIPT, "mail.corp.example", "--fixture-json", str(fixture_path), "--json"
    )
    assert sub_proc.returncode == 0
    sub_dmarc = {c["check"]: c for c in json.loads(sub_proc.stdout)["checks"]}["DMARC"]
    assert sub_dmarc["grade"] == "FAIL"
    assert "`_dmarc.corp.example`" in sub_dmarc["fix"]
    assert "_dmarc.corp.example. 300 IN TXT" in sub_dmarc["fix"]
    assert "dmarc@corp.example" in sub_dmarc["fix"]
    assert "_dmarc.mail.corp.example" not in sub_dmarc["fix"]

    apex_proc = _run_cli(
        AUDIT_SCRIPT, "corp.example", "--fixture-json", str(fixture_path), "--json"
    )
    assert apex_proc.returncode == 0
    apex_dmarc = {c["check"]: c for c in json.loads(apex_proc.stdout)["checks"]}["DMARC"]
    assert apex_dmarc["grade"] == "FAIL"
    assert "_dmarc.corp.example. 300 IN TXT" in apex_dmarc["fix"]


# ---------------------------------------------------------------------------
# Skill 2: agent-email-safety (scan_repo.py)
# ---------------------------------------------------------------------------


def test_scan_repo_detects_all_six_hazards_and_respects_gitignore(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored_dir/\nlocal_secrets.py\n", encoding="utf-8")

    fake_resend_ignored = "re_" + "ignored" + "_value_" + "0" * 10
    fake_am_ignored = "am_live_" + "ignored" + "_value_" + "0" * 10
    fake_sg = "SG." + ("a" * 16) + "." + ("b" * 18)
    fake_resend = "re_" + ("1" * 24)
    fake_smtp_pw = "demo-" + "smtp-" + "pass-" + "0000"

    # Ignored files with fixture secrets that MUST NOT be scanned.
    (tmp_path / "local_secrets.py").write_text(
        f'RESEND_API_KEY = "{fake_resend_ignored}"\n', encoding="utf-8"
    )
    ignored_dir = tmp_path / "ignored_dir"
    ignored_dir.mkdir()
    (ignored_dir / "leak.py").write_text(
        f'API_KEY = "{fake_am_ignored}"\n', encoding="utf-8"
    )
    nm_dir = tmp_path / "node_modules" / "pkg"
    nm_dir.mkdir(parents=True)
    (nm_dir / "index.js").write_text(
        f'const key = "{fake_sg}";\n', encoding="utf-8"
    )

    # 1. HARDCODED_EMAIL_SECRET
    (tmp_path / "config.py").write_text(
        f'RESEND_KEY = "{fake_resend}"\n'
        f'SMTP_PASSWORD = "{fake_smtp_pw}"\n',
        encoding="utf-8",
    )

    # 2. MISSING_OOO_LOOP_GUARD
    (tmp_path / "inbound_webhook.py").write_text(
        "def handle_inbound_email(event):\n"
        '    if event["type"] == "message.received":\n'
        '        send_email(to=event["from"], subject="Thanks", body="Got it", idempotency_key=event["id"])\n',
        encoding="utf-8",
    )

    # 3. UNTRUSTED_ATTACHMENT_TO_LLM
    (tmp_path / "triage_agent.py").write_text(
        "def summarize(email_body, attachment_text, openai):\n"
        "    return openai.chat.completions.create(\n"
        '        model="gpt-5",\n'
        '        messages=[{"role": "user", "content": email_body + attachment_text}],\n'
        "    )\n",
        encoding="utf-8",
    )

    # 4. MISSING_THREADING_HEADERS
    (tmp_path / "replies.py").write_text(
        "def respond(customer, subject):\n"
        "    send_email(\n"
        "        to=customer,\n"
        '        subject=f"Re: {subject}",\n'
        '        body="Following up now.",\n'
        "    )\n",
        encoding="utf-8",
    )

    # 5. MISSING_IDEMPOTENCY_KEY
    (tmp_path / "worker.ts").write_text(
        "export async function processQueue(items: Array<{ email: string }>) {\n"
        "  for (const item of items) {\n"
        "    await sendEmail({\n"
        "      to: item.email,\n"
        '      subject: "Order shipped",\n'
        "    });\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # 6. BOT_CLICK_TRIGGER
    (tmp_path / "engagement.ts").write_text(
        "export function onWebhook(event: { type: string; leadId: string }) {\n"
        '  if (event.type === "email.clicked") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # Snapshot file hashes/contents to confirm read-only behavior.
    before = {
        p.relative_to(tmp_path).as_posix(): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file()
    }

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json", "--strict")
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    found_rules = {f["rule_id"] for f in data["findings"]}
    assert found_rules == {
        "HARDCODED_EMAIL_SECRET",
        "MISSING_OOO_LOOP_GUARD",
        "UNTRUSTED_ATTACHMENT_TO_LLM",
        "MISSING_THREADING_HEADERS",
        "MISSING_IDEMPOTENCY_KEY",
        "BOT_CLICK_TRIGGER",
    }
    flagged_files = {f["file"] for f in data["findings"]}
    assert "local_secrets.py" not in flagged_files
    assert "ignored_dir/leak.py" not in flagged_files
    assert "node_modules/pkg/index.js" not in flagged_files

    after = {
        p.relative_to(tmp_path).as_posix(): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file()
    }
    assert before == after

    # Verify tabular text mode renders cleanly too and redacts raw secrets.
    text_proc = _run_cli(SCAN_SCRIPT, str(tmp_path))
    assert text_proc.returncode == 0
    assert "HARDCODED_EMAIL_SECRET" in text_proc.stdout
    assert "BOT_CLICK_TRIGGER" in text_proc.stdout
    for raw_secret in (fake_resend, fake_smtp_pw):
        assert raw_secret not in proc.stdout
        assert raw_secret not in text_proc.stdout
    assert "re_****" in proc.stdout
    assert "re_****" in text_proc.stdout
    assert any(f["snippet"] == 'SMTP_PASSWORD = "****"' for f in data["findings"])
    assert 'SMTP_PASSWORD = "****"' in text_proc.stdout


def test_scan_repo_redacts_inline_secrets_on_long_lines_across_all_rules(tmp_path: Path) -> None:
    fake_resend = "re_" + ("9" * 24)
    fake_sg = "SG." + ("c" * 16) + "." + ("d" * 18)
    fake_am = "am_live_" + ("7" * 20)
    fake_mg = "key-" + ("0123456789abcdef" * 2)
    fake_pw = "demo-secret-pw-9999"

    # Raw line exceeds 120 chars and `fake_resend` straddles column 120 so
    # truncating before redacting would leak the raw prefix.
    padding = "x" * 40
    (tmp_path / "inline.py").write_text(
        "def respond(customer, subject):\n"
        f'    send_email(to=customer, subject=f"Re: {{subject}}", body="{padding}", api_key="{fake_resend}")\n'
        f'SENDGRID_KEY = "{fake_sg}"\n'
        f'AM_KEY = "{fake_am}"\n'
        f'MG_KEY = "{fake_mg}"\n'
        f'SMTP_PASSWORD = "{fake_pw}"\n',
        encoding="utf-8",
    )

    json_proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    text_proc = _run_cli(SCAN_SCRIPT, str(tmp_path))
    assert json_proc.returncode == 0
    assert text_proc.returncode == 0

    for secret in (fake_resend, fake_sg, fake_am, fake_mg, fake_pw):
        assert secret not in json_proc.stdout
        assert secret not in text_proc.stdout
        # Also confirm even leading raw prefix fragments of the value did not leak before truncation.
        assert secret[:12] not in json_proc.stdout
        assert secret[:12] not in text_proc.stdout

    data = json.loads(json_proc.stdout)
    snippets_by_rule: dict[str, list[str]] = {}
    for f in data["findings"]:
        snippets_by_rule.setdefault(f["rule_id"], []).append(f["snippet"])
    assert any("re_****" in s for s in snippets_by_rule["MISSING_THREADING_HEADERS"])
    assert any("re_****" in s for s in snippets_by_rule["HARDCODED_EMAIL_SECRET"])
    assert any("SG.****" in s for s in snippets_by_rule["HARDCODED_EMAIL_SECRET"])
    assert any("am_****" in s for s in snippets_by_rule["HARDCODED_EMAIL_SECRET"])
    assert any("key-****" in s for s in snippets_by_rule["HARDCODED_EMAIL_SECRET"])
    assert any('SMTP_PASSWORD = "****"' in s for s in snippets_by_rule["HARDCODED_EMAIL_SECRET"])


def test_scan_repo_gitignore_negation_symlinks_size_cap_and_unreadable(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    fake_outside = "re_" + ("8" * 24)
    outside.write_text(f'LEAK = "{fake_outside}"\n', encoding="utf-8")

    # 1. `.gitignore` with `/*` + `!/src/` + `!ignored_dir/keep.py` negation.
    (repo / ".gitignore").write_text(
        "/*\n"
        "!/src/\n"
        "/src/ignored.py\n"
        "!/ignored_dir/keep.py\n",
        encoding="utf-8",
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text(
        "def respond(customer, subject):\n"
        '    send_email(to=customer, subject=f"Re: {subject}")\n',
        encoding="utf-8",
    )
    (repo / "src" / "ignored.py").write_text(
        f'RESEND = "{fake_outside}"\n', encoding="utf-8"
    )
    (repo / "other").mkdir()
    (repo / "other" / "skip.py").write_text(
        f'RESEND = "{fake_outside}"\n', encoding="utf-8"
    )
    (repo / "ignored_dir").mkdir()
    (repo / "ignored_dir" / "keep.py").write_text(
        "def respond2(customer, subject):\n"
        '    send_email(to=customer, subject=f"Re: {subject}")\n',
        encoding="utf-8",
    )
    (repo / "ignored_dir" / "drop.py").write_text(
        f'RESEND = "{fake_outside}"\n', encoding="utf-8"
    )

    # 2. Symlink pointing outside root must be skipped.
    (repo / "src" / "escape.py").symlink_to(outside)

    # 3. File larger than 2 MB must be skipped.
    oversized = repo / "src" / "huge.py"
    oversized.write_text(f'RESEND = "{fake_outside}"\n' + ("# pad\n" * 400_000), encoding="utf-8")
    assert oversized.stat().st_size > 2 * 1024 * 1024

    proc = _run_cli(SCAN_SCRIPT, str(repo), "--json")
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    flagged_files = {f["file"] for f in data["findings"]}
    assert flagged_files == {"src/app.py", "ignored_dir/keep.py"}
    assert data["files_scanned"] == 2
    assert data["unreadable_files"] == []

    # 4. Unreadable file is tracked, excluded from files_scanned, reported, and fails --strict.
    if os.geteuid() != 0:
        locked_repo = tmp_path / "locked_repo"
        locked_repo.mkdir()
        (locked_repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
        locked = locked_repo / "locked.py"
        locked.write_text("y = 2\n", encoding="utf-8")
        locked.chmod(0)
        try:
            strict_proc = _run_cli(SCAN_SCRIPT, str(locked_repo), "--json", "--strict")
            assert strict_proc.returncode == 2
            locked_data = json.loads(strict_proc.stdout)
            assert locked_data["files_scanned"] == 1
            assert locked_data["unreadable_files"] == ["locked.py"]

            text_locked = _run_cli(SCAN_SCRIPT, str(locked_repo))
            assert text_locked.returncode == 0
            assert "Unreadable" in text_locked.stdout
            assert "locked.py" in text_locked.stdout
        finally:
            locked.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_scan_repo_scoped_guards_do_not_mask_unguarded_handlers(tmp_path: Path) -> None:
    # Python: one guarded handler + one unguarded handler in the same file.
    (tmp_path / "multi_inbound.py").write_text(
        "def handle_inbound_safe(event):\n"
        '    if event["headers"].get("Auto-Submitted", "no") != "no":\n'
        "        return\n"
        '    send_email(to=event["from"], subject="Ack", idempotency_key=event["id"])\n'
        "\n"
        "def handle_inbound_unsafe(event):\n"
        "    # TODO: check Auto-Submitted\n"
        '    send_email(to=event["from"], subject="Ack", idempotency_key=event["id"])\n',
        encoding="utf-8",
    )

    # Python: one sanitized LLM call + one unsanitized LLM call in the same file.
    (tmp_path / "multi_llm.py").write_text(
        "def summarize_safe(email_body, scan_status, openai):\n"
        '    if scan_status != "clamav_clean":\n'
        '        raise ValueError("quarantine")\n'
        "    return openai.chat.completions.create(model='gpt-5', messages=[{'role': 'user', 'content': email_body}])\n"
        "\n"
        "def summarize_unsafe(email_body, openai):\n"
        "    # clamav check handled elsewhere\n"
        "    return openai.chat.completions.create(model='gpt-5', messages=[{'role': 'user', 'content': email_body}])\n",
        encoding="utf-8",
    )

    # TypeScript: type-only `is_bot_event?: string` + comment + separate guarded function must NOT mask unguarded handler.
    (tmp_path / "webhooks.ts").write_text(
        "interface EngagementEvent {\n"
        "  type: string;\n"
        "  is_bot_event?: string;\n"
        "  leadId: string;\n"
        "}\n"
        "export function safeClick(event: EngagementEvent) {\n"
        '  if (event.type === "email.clicked" && event.is_bot_event === "Unlikely") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n"
        "export function unsafeClick(event: { type: string; is_bot_event?: string; leadId: string }) {\n"
        "  // TODO: filter is_bot_event\n"
        '  if (event.type === "email.clicked") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # Go: guarded method + unguarded method in same file.
    (tmp_path / "handlers.go").write_text(
        "package mail\n"
        "func (h *Handler) SafeClick(event Event) error {\n"
        '    if event.Type == "email.clicked" && !event.IsBotEvent {\n'
        "        notifySales(event.LeadID)\n"
        "    }\n"
        "    return nil\n"
        "}\n"
        "func (h *Handler) UnsafeClick(event Event) error {\n"
        "    // IsBotEvent checked upstream\n"
        '    if event.Type == "email.clicked" {\n'
        "        notifySales(event.LeadID)\n"
        "    }\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    # Ruby: guarded inbound handler + unguarded inbound handler in same file.
    (tmp_path / "inbound.rb").write_text(
        "def handle_inbound_safe(event)\n"
        '  return if event[:headers]["Auto-Submitted"]\n'
        '  send_email(to: event[:from], subject: "Ack", idempotency_key: event[:id])\n'
        "end\n"
        "\n"
        "def handle_inbound_unsafe(event)\n"
        "  # Auto-Submitted handled elsewhere\n"
        '  send_email(to: event[:from], subject: "Ack", idempotency_key: event[:id])\n'
        "end\n",
        encoding="utf-8",
    )

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    findings_by_file = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}
    assert ("multi_inbound.py", "MISSING_OOO_LOOP_GUARD", 8) in findings_by_file
    assert ("multi_inbound.py", "MISSING_OOO_LOOP_GUARD", 4) not in findings_by_file
    assert ("multi_llm.py", "UNTRUSTED_ATTACHMENT_TO_LLM", 8) in findings_by_file
    assert ("multi_llm.py", "UNTRUSTED_ATTACHMENT_TO_LLM", 4) not in findings_by_file
    assert ("webhooks.ts", "BOT_CLICK_TRIGGER", 13) in findings_by_file
    assert ("webhooks.ts", "BOT_CLICK_TRIGGER", 7) not in findings_by_file
    assert ("handlers.go", "BOT_CLICK_TRIGGER", 10) in findings_by_file
    assert ("handlers.go", "BOT_CLICK_TRIGGER", 3) not in findings_by_file
    assert ("inbound.rb", "MISSING_OOO_LOOP_GUARD", 8) in findings_by_file
    assert ("inbound.rb", "MISSING_OOO_LOOP_GUARD", 3) not in findings_by_file


def test_scan_repo_handles_files_ending_in_ts_interface_and_go_struct(tmp_path: Path) -> None:
    (tmp_path / "types.ts").write_text(
        "export function onWebhook(event: EngagementEvent) {\n"
        '  if (event.type === "email.clicked") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n"
        "\n"
        "export interface EngagementEvent {\n"
        "  type: string;\n"
        "  is_bot_event?: string;\n"
        "  leadId: string;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "only_interface.ts").write_text(
        "export interface PureTypes {\n"
        "  id: string;\n"
        "}",
        encoding="utf-8",
    )
    (tmp_path / "models.go").write_text(
        "package mail\n"
        "\n"
        "type WebhookEvent struct {\n"
        "    Type string\n"
        "    IsBotEvent bool\n"
        "    LeadID string\n"
        "}",
        encoding="utf-8",
    )
    (tmp_path / "other.py").write_text(
        "def respond(customer, subject):\n"
        '    send_email(to=customer, subject=f"Re: {subject}")\n',
        encoding="utf-8",
    )

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["files_scanned"] == 4
    findings = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}
    assert ("types.ts", "BOT_CLICK_TRIGGER", 2) in findings
    assert ("other.py", "MISSING_THREADING_HEADERS", 2) in findings


def test_scan_repo_scans_symlinked_root_target_while_skipping_internal_symlinks(
    tmp_path: Path,
) -> None:
    real_repo = tmp_path / "release_v1"
    real_repo.mkdir()
    (real_repo / "reply.py").write_text(
        "def respond(customer, subject):\n"
        '    send_email(to=customer, subject=f"Re: {subject}")\n',
        encoding="utf-8",
    )

    outside = tmp_path / "outside.py"
    fake_outside = "re_" + ("5" * 24)
    outside.write_text(f'LEAK = "{fake_outside}"\n', encoding="utf-8")
    (real_repo / "escape.py").symlink_to(outside)

    repo_link = tmp_path / "current"
    repo_link.symlink_to(real_repo)

    proc = _run_cli(SCAN_SCRIPT, str(repo_link), "--json", "--strict")
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["files_scanned"] == 1
    assert {(f["file"], f["rule_id"]) for f in data["findings"]} == {
        ("reply.py", "MISSING_THREADING_HEADERS")
    }


def test_scan_repo_enclosing_ancestor_scopes_for_nested_callbacks(tmp_path: Path) -> None:
    # 1. TS: unguarded send inside forEach callback inside inbound handler -> MISSING_OOO_LOOP_GUARD.
    (tmp_path / "foreach_unguarded.ts").write_text(
        "export async function handleInboundEmail(event: InboundEvent) {\n"
        "  event.recipients.forEach((recipient) => {\n"
        "    sendEmail({\n"
        "      to: recipient,\n"
        '      subject: "Received",\n'
        "      idempotency_key: event.id,\n"
        "    });\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. TS: outer handler guard covers inner callback (both OOO and bot filter).
    (tmp_path / "foreach_guarded.ts").write_text(
        "export async function handleInboundEmail(event: InboundEvent) {\n"
        '  if (event.headers["Auto-Submitted"] && event.headers["Auto-Submitted"] !== "no") {\n'
        "    return;\n"
        "  }\n"
        "  event.recipients.forEach((recipient) => {\n"
        "    sendEmail({\n"
        "      to: recipient,\n"
        '      subject: "Received",\n'
        "      idempotency_key: event.id,\n"
        "    });\n"
        "  });\n"
        "}\n"
        "\n"
        "export function onEngagementBatch(batch: { is_bot_event: boolean; events: Array<{ type: string; leadId: string }> }) {\n"
        "  if (batch.is_bot_event) {\n"
        "    return;\n"
        "  }\n"
        "  batch.events.forEach((evt) => {\n"
        '    if (evt.type === "email.clicked") {\n'
        "      notifySales(evt.leadId);\n"
        "    }\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    # 3. TS: guard inside a nested child helper must NOT clear an unguarded send in its parent.
    (tmp_path / "child_guard_does_not_clear_parent.ts").write_text(
        "export async function handleInboundEmail(event: InboundEvent) {\n"
        "  const checkHelper = () => {\n"
        '    return event.headers["Auto-Submitted"] !== "no";\n'
        "  };\n"
        "  void checkHelper;\n"
        "  sendEmail({\n"
        "    to: event.from,\n"
        '    subject: "Received",\n'
        "    idempotency_key: event.id,\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    # 4. Python: nested def inherits outer trigger/guard, while nested guard inside if does NOT clear parent.
    (tmp_path / "nested_py.py").write_text(
        "def handle_inbound_unguarded(event):\n"
        "    def deliver(addr):\n"
        '        send_email(to=addr, subject="Ack", idempotency_key=event["id"])\n'
        '    for r in event["recipients"]:\n'
        "        deliver(r)\n"
        "\n"
        "def handle_inbound_guarded(event):\n"
        '    if event["headers"].get("Auto-Submitted", "no") != "no":\n'
        "        return\n"
        "    def deliver(addr):\n"
        '        send_email(to=addr, subject="Ack", idempotency_key=event["id"])\n'
        '    for r in event["recipients"]:\n'
        "        deliver(r)\n"
        "\n"
        "def handle_inbound_child_guard(event):\n"
        '    if event["type"] == "message.received":\n'
        "        def helper():\n"
        '            return event["headers"].get("Auto-Submitted")\n'
        '        send_email(to=event["from"], subject="Ack", idempotency_key=event["id"])\n',
        encoding="utf-8",
    )

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    findings = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}

    assert ("foreach_unguarded.ts", "MISSING_OOO_LOOP_GUARD", 3) in findings
    assert not any(f["file"] == "foreach_guarded.ts" for f in data["findings"])
    assert ("child_guard_does_not_clear_parent.ts", "MISSING_OOO_LOOP_GUARD", 6) in findings
    assert ("nested_py.py", "MISSING_OOO_LOOP_GUARD", 3) in findings
    assert ("nested_py.py", "MISSING_OOO_LOOP_GUARD", 11) not in findings
    assert ("nested_py.py", "MISSING_OOO_LOOP_GUARD", 19) in findings


def test_scan_repo_jsx_apostrophe_does_not_leak_quote_state_across_lines(
    tmp_path: Path,
) -> None:
    (tmp_path / "alert_widget.tsx").write_text(
        "export function Notice() {\n"
        "  return <p>Don't worry about bounces.</p>;\n"
        "}\n"
        "\n"
        "export function onWebhook(event: { type: string; leadId: string }) {\n"
        "  // TODO: check is_bot_event before notifying sales\n"
        '  if (event.type === "email.clicked") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    # Backtick templates remain multi-line so braces inside them do not break outer scope tracking.
    (tmp_path / "template_guard.ts").write_text(
        "export function onSafeClick(event: { type: string; is_bot_event: string; leadId: string }) {\n"
        "  const summary = `Lead event\n"
        "  // not a comment\n"
        "  }`;\n"
        "  void summary;\n"
        '  if (event.type === "email.clicked" && event.is_bot_event === "Unlikely") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    findings = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}
    assert ("alert_widget.tsx", "BOT_CLICK_TRIGGER", 7) in findings
    assert not any(f["file"] == "template_guard.ts" for f in data["findings"])


def test_scan_repo_python_triple_quoted_prompt_and_sibling_factory_isolation(
    tmp_path: Path,
) -> None:
    (tmp_path / "triple_prompt.py").write_text(
        "def summarize(event, openai):\n"
        '    prompt = f"""\n'
        "    # Email body: {event.email.body}\n"
        '    """\n'
        '    return openai.chat.completions.create(model="gpt-5", messages=[{"role": "user", "content": prompt}])\n',
        encoding="utf-8",
    )
    (tmp_path / "factory.py").write_text(
        "def create_app():\n"
        "    def process_a(item):\n"
        '        send_email(to=item["email"], subject="A", idempotency_key=item["id"])\n'
        "    def process_b(item):\n"
        '        send_email(to=item["email"], subject="B")\n'
        "    return process_a, process_b\n",
        encoding="utf-8",
    )
    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    findings = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}
    assert ("triple_prompt.py", "UNTRUSTED_ATTACHMENT_TO_LLM", 5) in findings
    assert ("factory.py", "MISSING_IDEMPOTENCY_KEY", 5) in findings


def test_audit_dns_nested_include_macro_redirect_and_inherited_sp_none_fix(
    tmp_path: Path,
) -> None:
    fixture = {
        "MX": {"mail.corp.example": ["10 mx.corp.example."]},
        "TXT": {
            "mail.corp.example": ["v=spf1 include:vendor.example ~all"],
            "vendor.example": ["v=spf1 redirect=%{d}.spf.example"],
            "_dmarc.corp.example": ["v=DMARC1; p=reject; sp=none"],
        },
    }
    fpath = tmp_path / "nested_macro.json"
    fpath.write_text(json.dumps(fixture), encoding="utf-8")
    proc = _run_cli(AUDIT_SCRIPT, "mail.corp.example", "--fixture-json", str(fpath), "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    checks = {c["check"]: c for c in data["checks"]}
    assert checks["SPF"]["grade"] == "WARN"
    assert "~all" in checks["SPF"]["summary"]
    assert checks["DMARC"]["grade"] == "FAIL"
    assert "_dmarc.mail.corp.example." in checks["DMARC"]["fix"]
    assert "_dmarc.corp.example." not in checks["DMARC"]["fix"]

    # When BOTH an include and the root record use macro redirects, summary must name the root redirect.
    both_fixture = {
        "MX": {"both.example": ["10 mx.both.example."]},
        "TXT": {
            "both.example": ["v=spf1 include:vendor.example redirect=%{d}.root.example"],
            "vendor.example": ["v=spf1 redirect=%{i}.vendor.example"],
            "_dmarc.both.example": ["v=DMARC1; p=reject"],
        },
    }
    bpath = tmp_path / "both_macro.json"
    bpath.write_text(json.dumps(both_fixture), encoding="utf-8")
    bproc = _run_cli(AUDIT_SCRIPT, "both.example", "--fixture-json", str(bpath), "--json")
    assert bproc.returncode == 0, bproc.stderr
    bdata = json.loads(bproc.stdout)
    bchecks = {c["check"]: c for c in bdata["checks"]}
    assert bchecks["SPF"]["grade"] == "WARN"
    assert "%{d}.root.example" in bchecks["SPF"]["summary"]
    assert "%{i}.vendor.example" not in bchecks["SPF"]["summary"]
    joined_details = "\n".join(bchecks["SPF"]["details"])
    assert "%{i}.vendor.example" in joined_details
    assert "%{d}.root.example" in joined_details


def test_scan_repo_inline_callbacks_top_level_siblings_and_ruby_heredoc_regex(
    tmp_path: Path,
) -> None:
    # 1. Inline TS .map callback retains header `.attachments` and callback body `a.attachment_text`.
    (tmp_path / "inline_cb.ts").write_text(
        "export async function summarize(email: any, openai: any) {\n"
        "  const docs = email.attachments.map((a: any): string => {\n"
        "    return a.content;\n"
        "  });\n"
        '  return openai.chat.completions.create({ model: "gpt-5", messages: [{ role: "user", content: docs.join("\\n") }] });\n'
        "}\n"
        "export async function summarizeBodyOnly(items: any[], openai: any) {\n"
        "  const texts = items.map((a) => {\n"
        "    return a.attachment_text;\n"
        "  });\n"
        '  return openai.chat.completions.create({ model: "gpt-5", messages: [{ role: "user", content: texts.join("\\n") }] });\n'
        "}\n",
        encoding="utf-8",
    )

    # 2. Top-level JS send loop preceded by a 16-line guarded helper function must still be flagged.
    (tmp_path / "top_level_send.js").write_text(
        "function sendGuardedBatch(items) {\n"
        "  const normalized = [];\n"
        "  for (const x of items) {\n"
        "    if (!x) continue;\n"
        "    if (!x.email) continue;\n"
        "    const clean = x.email.trim();\n"
        "    if (!clean) continue;\n"
        "    const id = String(x.id);\n"
        "    normalized.push({ email: clean, id });\n"
        "  }\n"
        "  for (const item of normalized) {\n"
        "    sendEmail({\n"
        "      to: item.email,\n"
        '      subject: "Hi",\n'
        "      idempotencyKey: item.id,\n"
        "    });\n"
        "  }\n"
        "}\n"
        "for (const u of users) {\n"
        '  sendEmail({ to: u.email, subject: "Newsletter" });\n'
        "}\n",
        encoding="utf-8",
    )

    # 3. Ruby heredoc apostrophe + regex apostrophe must not disable `#` comment stripping,
    #    while `#` inside a multi-line Ruby string stays preserved.
    (tmp_path / "heredoc_inbound.rb").write_text(
        "def handle_inbound_heredoc(event)\n"
        "  notice = <<~EOF\n"
        "    We don't monitor this inbox.\n"
        "  EOF\n"
        "  # Auto-Submitted handled elsewhere\n"
        '  send_email(to: event[:from], subject: "Ack", body: notice, idempotency_key: event[:id])\n'
        "end\n"
        "\n"
        "def handle_inbound_regex(event)\n"
        "  return unless event[:subject] =~ /it's urgent/\n"
        "  # Auto-Submitted handled elsewhere\n"
        '  send_email(to: event[:from], subject: "Ack", idempotency_key: event[:id])\n'
        "end\n",
        encoding="utf-8",
    )

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    findings = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}
    assert ("inline_cb.ts", "UNTRUSTED_ATTACHMENT_TO_LLM", 5) in findings
    assert ("inline_cb.ts", "UNTRUSTED_ATTACHMENT_TO_LLM", 11) in findings
    assert ("top_level_send.js", "MISSING_IDEMPOTENCY_KEY", 20) in findings
    assert ("heredoc_inbound.rb", "MISSING_OOO_LOOP_GUARD", 6) in findings
    assert ("heredoc_inbound.rb", "MISSING_OOO_LOOP_GUARD", 12) in findings


def test_scan_repo_handles_deep_python_ast_and_large_minified_js_quickly(
    tmp_path: Path,
) -> None:
    import time

    # Deeply nested left-recursive Python BinOp triggers RecursionError in ast.unparse().
    # Scanner must fall back gracefully instead of aborting the repository scan.
    (tmp_path / "deep_generated.py").write_text(
        "VAL = " + " + ".join(["x"] * 1200) + "\n",
        encoding="utf-8",
    )
    # Large single-line minified JS bundle with 2,500 functions (~220 KB) must finish in O(N).
    minified_fn = "function f(a){const b=(c)=>{return c+1};return b(a)}"
    (tmp_path / "bundle.min.js").write_text(minified_fn * 2500 + "\n", encoding="utf-8")
    (tmp_path / "real_bug.py").write_text(
        "def reply_customer(customer, subject):\n"
        '    send_email(to=customer, subject=f"Re: {subject}")\n',
        encoding="utf-8",
    )

    t0 = time.monotonic()
    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json")
    elapsed = time.monotonic() - t0
    assert proc.returncode == 0, proc.stderr
    assert elapsed < 5.0, f"Scan took too long on minified JS bundle: {elapsed:.2f}s"
    data = json.loads(proc.stdout)
    assert data["files_scanned"] == 3
    findings = {(f["file"], f["rule_id"], f["line"]) for f in data["findings"]}
    assert ("real_bug.py", "MISSING_THREADING_HEADERS", 2) in findings


def test_audit_dns_spf_rejects_unknown_and_malformed_mechanisms_and_bad_ips(
    tmp_path: Path,
) -> None:
    bad_records = [
        ("typo-ipv4.example", "v=spf1 ipv4:203.0.113.5 -all"),
        ("bad-ip4.example", "v=spf1 ip4:not-an-ip -all"),
        ("bad-ip4-cidr.example", "v=spf1 ip4:203.0.113.0/33 -all"),
        ("bad-ip6.example", "v=spf1 ip6:2001:db8::bad::1 -all"),
        ("include-eq.example", "v=spf1 include=vendor.example -all"),
        ("bare-include.example", "v=spf1 include -all"),
        ("bare-exists.example", "v=spf1 exists -all"),
        ("bad-all-arg.example", "v=spf1 all:extra"),
        ("qual-redirect.example", "v=spf1 +redirect=vendor.example"),
        ("trailing-bad-after-all.example", "v=spf1 -all ipv4:203.0.113.5"),
    ]
    for idx, (dom, spf) in enumerate(bad_records):
        fixture = {
            "MX": {dom: [f"10 mx.{dom}."]},
            "TXT": {
                dom: [spf],
                "_dmarc." + dom: ["v=DMARC1; p=reject"],
            },
        }
        fpath = tmp_path / f"bad_spf_{idx}.json"
        fpath.write_text(json.dumps(fixture), encoding="utf-8")
        proc = _run_cli(AUDIT_SCRIPT, dom, "--fixture-json", str(fpath), "--json")
        assert proc.returncode == 0, proc.stderr
        checks = {c["check"]: c for c in json.loads(proc.stdout)["checks"]}
        assert checks["SPF"]["grade"] == "FAIL", f"Expected FAIL for {spf!r}, got {checks['SPF']}"

    # Valid ip4/ip6 CIDRs and unknown RFC 7208 `name=value` modifiers must still PASS.
    good_fixture = {
        "MX": {"valid.example": ["10 mx.valid.example."]},
        "TXT": {
            "valid.example": [
                "v=spf1 ip4:203.0.113.0/24 ip6:2001:db8::/32 custom=ok -all"
            ],
            "_dmarc.valid.example": ["v=DMARC1; p=reject"],
        },
    }
    gpath = tmp_path / "valid_spf_ip_mod.json"
    gpath.write_text(json.dumps(good_fixture), encoding="utf-8")
    gproc = _run_cli(AUDIT_SCRIPT, "valid.example", "--fixture-json", str(gpath), "--json")
    assert gproc.returncode == 0, gproc.stderr
    gchecks = {c["check"]: c for c in json.loads(gproc.stdout)["checks"]}
    assert gchecks["SPF"]["grade"] == "PASS", gchecks["SPF"]


def test_scan_repo_invalid_gitignore_character_class_does_not_crash(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("[z-a]*.log\n[unclosed\n", encoding="utf-8")
    (tmp_path / "safe.py").write_text("x = 1\n", encoding="utf-8")

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json", "--strict")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["files_scanned"] == 1
    assert data["finding_count"] == 0


def test_scan_repo_zero_false_positives_on_clean_safe_repo(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "import os\n"
        'CLIENT_ID = os.environ["AGENTMAILBOX_CLIENT_ID"]\n'
        'CLIENT_SECRET = os.environ["AGENTMAILBOX_CLIENT_SECRET"]\n',
        encoding="utf-8",
    )
    (tmp_path / "inbound_webhook.py").write_text(
        "def handle_inbound_email(event):\n"
        '    if event["type"] == "email.auto_replied":\n'
        "        return\n"
        '    if event["headers"].get("Auto-Submitted", "no") != "no":\n'
        "        return\n"
        "    send_email(\n"
        '        to=event["from"],\n'
        '        subject=f"Re: {event[\'subject\']}",\n'
        '        in_reply_to=event["message_id"],\n'
        '        thread_id=event["thread_id"],\n'
        '        idempotency_key=f"reply-{event[\'message_id\']}",\n'
        "    )\n",
        encoding="utf-8",
    )
    (tmp_path / "triage_agent.py").write_text(
        "def summarize(email_body, attachment_text, scan_status, openai):\n"
        '    if scan_status != "clamav_clean":\n'
        '        raise ValueError("Attachment still in quarantine")\n'
        "    safe_prompt = wrap_untrusted(email_body, attachment_text)\n"
        "    return openai.chat.completions.create(\n"
        '        model="gpt-5",\n'
        '        messages=[{"role": "user", "content": safe_prompt}],\n'
        "    )\n",
        encoding="utf-8",
    )
    (tmp_path / "worker.ts").write_text(
        "export async function processQueue(items: Array<{ id: string; email: string }>) {\n"
        "  for (const item of items) {\n"
        "    await sendEmail({\n"
        "      to: item.email,\n"
        '      subject: "Order shipped",\n'
        "      idempotency_key: `ship-${item.id}`,\n"
        "    });\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "engagement.ts").write_text(
        "export function onWebhook(event: { type: string; is_bot_event: string; is_human_likely: boolean; leadId: string }) {\n"
        '  if (event.type === "email.clicked" && event.is_human_likely && event.is_bot_event === "Unlikely") {\n'
        "    notifySales(event.leadId);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    proc = _run_cli(SCAN_SCRIPT, str(tmp_path), "--json", "--strict")
    assert proc.returncode == 0, proc.stdout
    data = json.loads(proc.stdout)
    assert data["files_scanned"] == 5
    assert data["finding_count"] == 0
    assert data["findings"] == []


# ---------------------------------------------------------------------------
# Skill 3: email-cost-check (estimate_cost.py)
# ---------------------------------------------------------------------------


def test_estimate_cost_free_tier_and_usd_growth_and_high_inbox() -> None:
    # Free tier profile.
    free_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "500",
        "--inbound",
        "500",
        "--inboxes",
        "3",
        "--domains",
        "0",
        "--currency",
        "USD",
        "--json",
    )
    assert free_proc.returncode == 0
    free_data = json.loads(free_proc.stdout)
    free_by_provider = {e["provider"]: e for e in free_data["estimates"]}
    assert free_by_provider["AgentMailbox"]["monthly_cost"] == "0.00"
    assert free_by_provider["AgentMail.to"]["monthly_cost"] == "0.00"
    assert free_by_provider["Resend"]["monthly_cost"] == "0.00"
    assert "ZeroBounce" not in free_by_provider

    # Growth two-way agent profile: 10k out + 10k in + 25 inboxes + 1 domain.
    growth_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "10000",
        "--inbound",
        "10000",
        "--inboxes",
        "25",
        "--domains",
        "1",
        "--currency",
        "USD",
        "--json",
    )
    assert growth_proc.returncode == 0
    growth = json.loads(growth_proc.stdout)
    by_provider = {e["provider"]: e for e in growth["estimates"]}
    # (10000 - 600) * 3.20 / 1000 = 30.08; (10000 - 600) * 4.50 / 1000 = 42.30; total = 72.38
    assert growth["agentmailbox_breakdown"]["outbound"] == "30.08"
    assert growth["agentmailbox_breakdown"]["inbound"] == "42.30"
    assert by_provider["AgentMailbox"]["monthly_cost"] == "72.38"
    # AgentMail.to Developer ($20 + 15*$1 + 10*$2 = $55.00) beats Startup ($200.00).
    assert by_provider["AgentMail.to"]["monthly_cost"] == "55.00"
    assert by_provider["Postmark"]["monthly_cost"] == "15.00"
    assert by_provider["Postmark"]["scope"] == "outbound-only"
    assert by_provider["Resend"]["monthly_cost"] == "20.00"
    assert by_provider["Resend"]["scope"] == "outbound-only"
    assert by_provider["SendGrid"]["monthly_cost"] == "19.95"
    assert by_provider["SendGrid"]["scope"] == "outbound-only"

    # High-inbox profile: 200 inboxes -> Startup ($200 + 50*$1 = $250.00) beats Developer ($270.00).
    high_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "20000",
        "--inbound",
        "20000",
        "--inboxes",
        "200",
        "--domains",
        "2",
        "--currency",
        "USD",
        "--json",
    )
    assert high_proc.returncode == 0
    high = json.loads(high_proc.stdout)
    high_by_provider = {e["provider"]: e for e in high["estimates"]}
    assert high_by_provider["AgentMail.to"]["monthly_cost"] == "250.00"
    # (19400 * 3.20 + 19400 * 4.50) / 1000 = 62.08 + 87.30 = 149.38
    assert high_by_provider["AgentMailbox"]["monthly_cost"] == "149.38"


def test_estimate_cost_resend_100k_tier_wording_and_text_provider_notes() -> None:
    # 75k outbound -> Resend Pro 100k ($35/mo), AgentMail.to Developer vs Startup.
    mid_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "75000",
        "--inbound",
        "10000",
        "--inboxes",
        "12",
        "--domains",
        "2",
        "--currency",
        "USD",
        "--json",
    )
    assert mid_proc.returncode == 0
    mid = json.loads(mid_proc.stdout)
    by_provider = {e["provider"]: e for e in mid["estimates"]}
    assert by_provider["Resend"]["monthly_cost"] == "35.00"
    assert "does not host" not in by_provider["Resend"]["notes"].lower()
    assert (
        "Models Resend outbound list pricing only; ClamAV attachment quarantine "
        "and OAuth 2.1 M2M scopes are not modeled."
    ) in by_provider["Resend"]["notes"]
    # AgentMail.to: 85k total msgs, 12 inboxes -> Developer = 20 + 2*1 + 75*2 = $172 < Startup $200.
    assert by_provider["AgentMail.to"]["monthly_cost"] == "172.00"

    # Above 150k total msgs -> Startup + Enterprise warning appears in text mode too!
    large_text = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "100000",
        "--inbound",
        "60000",
        "--inboxes",
        "155",
        "--domains",
        "152",
        "--currency",
        "USD",
    )
    assert large_text.returncode == 0
    assert "Provider notes:" in large_text.stdout
    assert "custom Enterprise pricing applies" in large_text.stdout
    assert "Models Resend outbound list pricing only" in large_text.stdout
    # Startup: $200 + 5*$1 + 2*$2 = $209.00; Resend >10 domains -> Scale $90.00.
    assert "$209.00 USD" in large_text.stdout
    assert "$90.00 USD" in large_text.stdout

    # AgentMail.to: partial 1k message block rounds up (10,001 msgs -> +$2) and >1 domain exits Free tier.
    roundup_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "5001",
        "--inbound",
        "5000",
        "--inboxes",
        "10",
        "--domains",
        "12",
        "--currency",
        "USD",
        "--json",
    )
    assert roundup_proc.returncode == 0
    roundup_by_provider = {
        e["provider"]: e for e in json.loads(roundup_proc.stdout)["estimates"]
    }
    # Developer: $20 + 0 inboxes + 1 msg block ($2) + 2 extra domains ($4) = $26.00.
    assert roundup_by_provider["AgentMail.to"]["monthly_cost"] == "26.00"

    free_domains_exceeded = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "500",
        "--inbound",
        "500",
        "--inboxes",
        "3",
        "--domains",
        "2",
        "--currency",
        "USD",
        "--json",
    )
    assert free_domains_exceeded.returncode == 0
    fde_by_provider = {
        e["provider"]: e for e in json.loads(free_domains_exceeded.stdout)["estimates"]
    }
    assert fde_by_provider["AgentMail.to"]["monthly_cost"] == "20.00"

    # Resend Scale overage above 100k ($90 + (outbound-100000)/1000*$0.90, matching docs calculator)
    # and AgentMail.to >150k total msgs uses Startup + custom Enterprise pricing note.
    scale_exact = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "120000",
        "--inbound",
        "0",
        "--inboxes",
        "10",
        "--domains",
        "1",
        "--currency",
        "USD",
        "--json",
    )
    assert scale_exact.returncode == 0
    scale_exact_by_provider = {
        e["provider"]: e for e in json.loads(scale_exact.stdout)["estimates"]
    }
    assert scale_exact_by_provider["Resend"]["monthly_cost"] == "108.00"

    scale_fractional = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "100500",
        "--inbound",
        "0",
        "--inboxes",
        "10",
        "--domains",
        "1",
        "--currency",
        "USD",
        "--json",
    )
    assert scale_fractional.returncode == 0
    scale_fractional_by_provider = {
        e["provider"]: e for e in json.loads(scale_fractional.stdout)["estimates"]
    }
    assert scale_fractional_by_provider["Resend"]["monthly_cost"] == "90.45"

    enterprise_am = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "100000",
        "--inbound",
        "100000",
        "--inboxes",
        "300",
        "--domains",
        "1",
        "--currency",
        "USD",
        "--json",
    )
    assert enterprise_am.returncode == 0
    enterprise_am_by_provider = {
        e["provider"]: e for e in json.loads(enterprise_am.stdout)["estimates"]
    }
    assert enterprise_am_by_provider["AgentMail.to"]["monthly_cost"] == "350.00"
    assert "custom Enterprise pricing applies" in enterprise_am_by_provider["AgentMail.to"]["notes"]

    # README sample cost output stays in sync with live CLI text output.
    readme_text = (PACK_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Node.js 22.20.0 or later" in readme_text
    sample_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "10000",
        "--inbound",
        "10000",
        "--inboxes",
        "25",
        "--domains",
        "1",
        "--currency",
        "USD",
    )
    assert sample_proc.returncode == 0
    assert sample_proc.stdout.strip() in readme_text


def test_estimate_cost_gbp_eur_domain_guard_and_deep_checks() -> None:
    gbp_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "5600",
        "--inbound",
        "1600",
        "--inboxes",
        "10",
        "--domains",
        "1",
        "--deep-checks",
        "1000",
        "--domain-guard",
        "--currency",
        "GBP",
        "--json",
    )
    assert gbp_proc.returncode == 0
    gbp = json.loads(gbp_proc.stdout)
    gbp_by_provider = {e["provider"]: e for e in gbp["estimates"]}
    # Outbound: 5000*2.50/1000 = 12.50; Inbound: 1000*3.50/1000 = 3.50
    # Guard: 5600*0.05/1000 = 0.28; Deep: 1000*12.00/1000 = 12.00; Total = 28.28
    assert gbp["agentmailbox_breakdown"]["outbound"] == "12.50"
    assert gbp["agentmailbox_breakdown"]["inbound"] == "3.50"
    assert gbp["agentmailbox_breakdown"]["bounceshield_domain_guard"] == "0.28"
    assert gbp["agentmailbox_breakdown"]["bounceshield_advanced"] == "12.00"
    assert gbp_by_provider["AgentMailbox"]["currency"] == "GBP"
    assert gbp_by_provider["AgentMailbox"]["monthly_cost"] == "28.28"
    # Competitors explicitly stay labeled USD list price.
    assert gbp_by_provider["AgentMail.to"]["currency"] == "USD"
    assert gbp_by_provider["ZeroBounce"]["currency"] == "USD"
    assert gbp_by_provider["ZeroBounce"]["monthly_cost"] == "18.00"
    assert gbp_by_provider["ZeroBounce"]["monthly_cost_high"] == "20.00"

    eur_proc = _run_cli(
        COST_SCRIPT,
        "--outbound",
        "10600",
        "--inbound",
        "2600",
        "--inboxes",
        "5",
        "--domains",
        "1",
        "--deep-checks",
        "500",
        "--domain-guard",
        "--currency",
        "eur",
        "--json",
    )
    assert eur_proc.returncode == 0
    eur = json.loads(eur_proc.stdout)
    # 10000*2.90/1000=29.00 + 2000*4.10/1000=8.20 + 10600*0.06/1000=0.636 + 500*14.00/1000=7.00 = 44.836 -> 44.84
    assert eur["agentmailbox_breakdown"]["total"] == "44.84"

    bad = _run_cli(COST_SCRIPT, "--outbound", "-5")
    assert bad.returncode == 1


def test_estimate_cost_matches_authoritative_pricing_json() -> None:
    pricing_path = REPO_ROOT / "openapi" / "static" / "pricing.json"
    if not pricing_path.is_file():
        pytest.skip("Authoritative repo pricing.json not present in standalone checkout.")

    pricing = json.loads(pricing_path.read_text(encoding="utf-8"))
    for currency_code, rates in pricing["currencies"].items():
        # Run 1,600 outbound (1,000 billable) + 1,600 inbound (1,000 billable) + 1,000 deep checks + domain guard.
        proc = _run_cli(
            COST_SCRIPT,
            "--outbound",
            "1600",
            "--inbound",
            "1600",
            "--deep-checks",
            "1000",
            "--domain-guard",
            "--currency",
            currency_code,
            "--json",
        )
        assert proc.returncode == 0
        bd = json.loads(proc.stdout)["agentmailbox_breakdown"]
        assert Decimal(bd["outbound"]) == Decimal(str(rates["outbound_per_1000_recipients"])).quantize(Decimal("0.01"))
        assert Decimal(bd["inbound"]) == Decimal(str(rates["inbound_per_1000_messages_with_clamav"])).quantize(Decimal("0.01"))
        expected_guard = (Decimal("1600") * Decimal(str(rates["bounceshield_domain_per_1000_recipients"])) / Decimal("1000")).quantize(Decimal("0.01"))
        assert Decimal(bd["bounceshield_domain_guard"]) == expected_guard
        assert Decimal(bd["bounceshield_advanced"]) == Decimal(str(rates["bounceshield_advanced_per_1000_checks"])).quantize(Decimal("0.01"))


# ---------------------------------------------------------------------------
# Manifests, SKILL.md frontmatter, and LICENSE validation
# ---------------------------------------------------------------------------


def _parse_frontmatter(skill_md: Path) -> dict[str, str]:
    text = skill_md.read_text(encoding="utf-8")
    match = re.match(r"^---\n(.*?)\n---\n", text, flags=re.DOTALL)
    assert match is not None, f"Missing YAML frontmatter in {skill_md}"
    fields: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        assert ":" in line, f"Malformed frontmatter line in {skill_md}: {line}"
        key, value = line.split(":", 1)
        fields[key.strip()] = value.strip().strip('"').strip("'")
    return fields


def test_plugin_manifests_skill_frontmatter_and_license() -> None:
    license_text = (PACK_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "Copyright (c) 2026 Compostable AI" in license_text

    marketplace = json.loads(
        (PACK_ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
    )
    plugin = json.loads(
        (PACK_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
    )
    assert marketplace["plugins"], "marketplace.json must declare at least one plugin"
    expected_paths = [f"./skills/{name}" for name in EXPECTED_SKILLS]
    assert marketplace["plugins"][0]["skills"] == expected_paths
    assert plugin["skills"] == expected_paths

    for skill_name in EXPECTED_SKILLS:
        skill_dir = PACK_ROOT / "skills" / skill_name
        skill_md = skill_dir / "SKILL.md"
        assert skill_md.is_file(), f"Missing {skill_md}"
        fm = _parse_frontmatter(skill_md)
        assert fm.get("name") == skill_name
        assert fm.get("description") and len(fm["description"]) >= 25

    for guarded_skill in ("deliverability-audit", "agent-email-safety", "migrate-to-agentmailbox"):
        body = (PACK_ROOT / "skills" / guarded_skill / "SKILL.md").read_text(encoding="utf-8").lower()
        assert "untrusted data" in body
        assert "never" in body

    for script_skill in ("deliverability-audit", "agent-email-safety", "email-cost-check"):
        skill_text = (PACK_ROOT / "skills" / script_skill / "SKILL.md").read_text(encoding="utf-8")
        assert "python3 scripts/" not in skill_text
        assert "<skill-dir>/scripts/" in skill_text

    migrate_text = (
        PACK_ROOT / "skills" / "migrate-to-agentmailbox" / "SKILL.md"
    ).read_text(encoding="utf-8")
    assert "analytics:read" in migrate_text
