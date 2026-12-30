#!/usr/bin/env python3
"""Audit email DNS deliverability records for a domain.

Pure Python 3.12 stdlib CLI. Inspects MX, SPF (including recursive RFC 7208
DNS lookup count), DMARC (with organizational-domain fallback), common DKIM
selectors, and MTA-STS TXT records via `dig +noall +answer +comments` or an
offline JSON fixture for deterministic testing.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

SPF_LOOKUP_LIMIT = 10
MAX_SPF_LOOKUPS = SPF_LOOKUP_LIMIT
SPF_LOOKUP_WARN_THRESHOLD = 8
MAX_SPF_RECURSION_DEPTH = 15
MAX_SPF_EVAL_STEPS = 32

DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
    "ses",
    "resend",
    "pm",
    "fm1",
    "agentmailbox",
)

MULTI_LABEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "ltd.uk",
        "plc.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "co.nz",
        "org.nz",
        "net.nz",
        "co.in",
        "net.in",
        "org.in",
        "com.br",
        "net.br",
        "org.br",
        "com.sg",
        "com.hk",
        "com.mx",
        "com.cn",
        "co.za",
        "co.kr",
        "co.il",
        "com.tw",
        "com.tr",
        "com.ar",
        "com.my",
    }
)

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DNS_TARGET_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
SPF_TOKEN_RE = re.compile(
    r"^(?P<qual>[+\-~?])?(?P<mech>[a-z][a-z0-9_.-]*)(?:(?P<sep>[:=/])(?P<arg>\S*))?$",
    re.IGNORECASE,
)
SPF_CIDR_ARG_RE = re.compile(r"^(?:\d+|/\d+|\d+//\d+)$")
SPF_KNOWN_MECHANISMS: frozenset[str] = frozenset(
    {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
)
SPF_MACRO_TOKENS: tuple[str, ...] = ("%{", "%%", "%_", "%-")
DIG_HEADER_STATUS_RE = re.compile(r"^;;\s*->>HEADER<<-.*\bstatus:\s*([A-Z0-9_]+)\b")
RDTYPE_RE = re.compile(r"^[A-Z0-9]+$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


class Grade(StrEnum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


GRADE_RANK: dict[Grade, int] = {
    Grade.FAIL: 0,
    Grade.WARN: 1,
    Grade.PASS: 2,
}


class AuditError(Exception):
    """Base error raised at the CLI boundary."""


class InvalidDomainError(AuditError):
    """Raised when the provided domain argument is malformed."""


class DigMissingError(AuditError):
    """Raised when live DNS lookups are requested but `dig` is not installed."""


class FixtureLoadError(AuditError):
    """Raised when a JSON fixture file cannot be read or parsed."""


@dataclass(frozen=True)
class CheckResult:
    check: str
    grade: Grade
    summary: str
    details: tuple[str, ...] = ()
    fix: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "grade": str(self.grade),
            "summary": self.summary,
            "details": list(self.details),
            "fix": self.fix,
        }


@dataclass(frozen=True)
class AuditReport:
    domain: str
    source: str
    overall_grade: Grade
    spf_lookup_count: int
    checks: tuple[CheckResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "source": self.source,
            "overall_grade": str(self.overall_grade),
            "spf_lookup_count": self.spf_lookup_count,
            "checks": [check.to_dict() for check in self.checks],
        }


class DnsResolver(Protocol):
    source_label: str

    def lookup(self, name: str, rdtype: str) -> list[str]:
        """Return normalized DNS records for `(name, rdtype)`."""


def normalize_domain(raw: str, *, allow_underscore: bool = False) -> str:
    """Validate and normalize a domain name at the CLI or DNS boundary."""
    stripped = raw.strip()
    if not stripped:
        raise InvalidDomainError("Domain cannot be empty.")
    if stripped[0] in ("-", "@", "+"):
        raise InvalidDomainError(
            f"Invalid domain name `{raw}`: cannot start with `{stripped[0]}`."
        )
    candidate = stripped.rstrip(".").lower()
    if not candidate:
        raise InvalidDomainError("Domain cannot be empty.")
    if "://" in candidate or "/" in candidate:
        raise InvalidDomainError(
            f"Pass a bare domain name, not a URL: `{raw}`."
        )
    if "@" in candidate:
        raise InvalidDomainError(
            f"Pass a domain name, not an email address: `{raw}`."
        )
    if any(ch.isspace() for ch in candidate):
        raise InvalidDomainError(f"Invalid domain name `{raw}`: whitespace is not allowed.")
    if len(candidate) > 253 or "." not in candidate:
        raise InvalidDomainError(
            f"Invalid domain name `{raw}`. Expected a fully qualified domain such as `example.com`."
        )
    label_re = DNS_TARGET_LABEL_RE if allow_underscore else DOMAIN_LABEL_RE
    labels = candidate.split(".")
    for label in labels:
        if not label_re.match(label):
            raise InvalidDomainError(
                f"Invalid domain label `{label}` in `{raw}`."
            )
    return candidate


def _unquote_txt_record(line: str) -> str:
    """Reassemble quoted segments in a DNS TXT rdata string."""
    stripped = line.strip()
    if not stripped:
        return ""
    if '"' not in stripped:
        return stripped
    segments: list[str] = []
    in_quotes = False
    escaped = False
    buf: list[str] = []
    for ch in stripped:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            continue
        if ch == '"':
            if in_quotes:
                segments.append("".join(buf))
                buf = []
                in_quotes = False
            else:
                in_quotes = True
            continue
        if in_quotes:
            buf.append(ch)
    if segments:
        return "".join(segments)
    return stripped.strip('"')


def _parse_dig_output(stdout: str, fqdn: str, rd: str) -> list[str]:
    """Parse `dig +noall +answer +comments` output and fail on DNS error statuses."""
    status: str | None = None
    in_answer = False
    records: list[str] = []

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(";;"):
            header_match = DIG_HEADER_STATUS_RE.match(line)
            if header_match:
                status = header_match.group(1).upper()
            in_answer = line.upper().startswith(";; ANSWER SECTION:")
            continue
        if line.startswith(";"):
            continue
        if not in_answer:
            continue
        parts = line.split(None, 4)
        if len(parts) < 5:
            continue
        _, _, _, rtype, rdata = parts
        if rtype.upper() != rd:
            continue
        if rd == "TXT":
            unquoted = _unquote_txt_record(rdata)
            if unquoted:
                records.append(unquoted)
        else:
            cleaned = rdata.strip()
            if cleaned:
                records.append(cleaned)

    if status is None:
        raise AuditError(
            f"DNS lookup for {fqdn} ({rd}) did not return a valid response header."
        )
    if status not in {"NOERROR", "NXDOMAIN"}:
        raise AuditError(
            f"DNS lookup for {fqdn} ({rd}) failed with status {status}."
        )
    return records


class DigDnsResolver:
    """Live DNS resolver backed by `dig +noall +answer +comments`."""

    source_label = "dig"

    def __init__(self, timeout_seconds: int = 5) -> None:
        self._dig_path = shutil.which("dig")
        if self._dig_path is None:
            raise DigMissingError(
                "`dig` was not found on PATH. Install dnsutils/bind-tools "
                "(macOS: `brew install bind`, Debian/Ubuntu: `sudo apt-get install dnsutils`, "
                "Fedora/RHEL: `sudo dnf install bind-utils`) or pass `--fixture-json <path>`."
            )
        self._timeout = timeout_seconds

    def lookup(self, name: str, rdtype: str) -> list[str]:
        raw_name = name.strip()
        if not raw_name or raw_name[0] in ("-", "@", "+"):
            raise InvalidDomainError(
                f"Refusing unsafe DNS query target `{name}`."
            )
        fqdn = normalize_domain(raw_name, allow_underscore=True)
        rd = rdtype.strip().upper()
        if not RDTYPE_RE.match(rd):
            raise AuditError(f"Invalid DNS record type `{rdtype}`.")

        try:
            proc = subprocess.run(
                [
                    self._dig_path,
                    "+noall",
                    "+answer",
                    "+comments",
                    "+tries=2",
                    f"+time={self._timeout}",
                    "-q",
                    fqdn,
                    "-t",
                    rd,
                ],
                capture_output=True,
                text=True,
                timeout=self._timeout * 2 + 5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise AuditError(f"DNS lookup failed for {fqdn} ({rd}): {exc}") from exc

        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
            raise AuditError(
                f"DNS lookup failed for {fqdn} ({rd}) (dig exited {proc.returncode}): {detail}"
            )

        return _parse_dig_output(proc.stdout, fqdn, rd)


class FixtureDnsResolver:
    """Offline DNS resolver backed by a JSON fixture file."""

    def __init__(self, records_by_type: dict[str, dict[str, list[str]]], source_label: str) -> None:
        self._data: dict[str, dict[str, list[str]]] = {}
        for rdtype, host_map in records_by_type.items():
            normalized_type = rdtype.strip().upper()
            normalized_hosts: dict[str, list[str]] = {}
            for host, values in host_map.items():
                norm_host = host.strip().rstrip(".").lower()
                if normalized_type == "TXT":
                    normalized_hosts[norm_host] = [_unquote_txt_record(v) for v in values]
                else:
                    normalized_hosts[norm_host] = [v.strip() for v in values]
            self._data[normalized_type] = normalized_hosts
        self.source_label = source_label

    @classmethod
    def from_path(cls, path: Path) -> FixtureDnsResolver:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise FixtureLoadError(f"Could not load fixture `{path}`: {exc}") from exc

        if not isinstance(raw, dict):
            raise FixtureLoadError("Fixture JSON root must be an object mapping record types to host maps.")

        records_block = raw.get("records", raw)
        if not isinstance(records_block, dict):
            raise FixtureLoadError("Fixture `records` field must be an object.")

        parsed: dict[str, dict[str, list[str]]] = {}
        for rdtype, host_map in records_block.items():
            if not isinstance(rdtype, str) or not isinstance(host_map, dict):
                raise FixtureLoadError(
                    f"Fixture entry `{rdtype}` must map hostnames to lists of strings."
                )
            parsed_hosts: dict[str, list[str]] = {}
            for host, values in host_map.items():
                if not isinstance(host, str) or not isinstance(values, list) or not all(
                    isinstance(v, str) for v in values
                ):
                    raise FixtureLoadError(
                        f"Fixture `{rdtype}.{host}` must be a list of strings."
                    )
                parsed_hosts[host] = values
            parsed[rdtype] = parsed_hosts
        return cls(parsed, source_label=f"fixture:{path.name}")

    def lookup(self, name: str, rdtype: str) -> list[str]:
        fqdn = name.strip().rstrip(".").lower()
        rd = rdtype.strip().upper()
        return list(self._data.get(rd, {}).get(fqdn, ()))


def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _check_mx(domain: str, resolver: DnsResolver) -> CheckResult:
    records = resolver.lookup(domain, "MX")
    if not records:
        return CheckResult(
            check="MX",
            grade=Grade.FAIL,
            summary="No MX records found.",
            details=(
                f"Inbound mail to `{domain}` has no mail exchanger route.",
            ),
            fix=f"{domain}. 300 IN MX 10 inbound-smtp.<region>.amazonaws.com.",
        )

    parsed_hosts: list[tuple[int, str]] = []
    for raw in records:
        parts = raw.split()
        if len(parts) >= 2 and parts[0].isdigit():
            parsed_hosts.append((int(parts[0]), parts[1].strip()))
        else:
            parsed_hosts.append((0, raw.strip()))

    parsed_hosts.sort(key=lambda item: (item[0], item[1]))
    formatted = tuple(f"{pref} {host}" for pref, host in parsed_hosts)

    if len(parsed_hosts) == 1 and parsed_hosts[0][1] == ".":
        return CheckResult(
            check="MX",
            grade=Grade.WARN,
            summary="Null MX record published (RFC 7505).",
            details=(
                "Record `0 .` tells senders that this domain refuses inbound mail.",
                "Keep this only for outbound-only domains; agent inboxes cannot receive replies.",
            ),
            fix=f"Replace `0 .` with your inbound mail exchanger MX record if `{domain}` needs replies.",
        )

    ip_hosts = [host for _, host in parsed_hosts if IPV4_RE.match(host.rstrip("."))]
    if ip_hosts:
        return CheckResult(
            check="MX",
            grade=Grade.FAIL,
            summary="MX record points to an IP address instead of a hostname.",
            details=(
                f"Invalid MX targets: {', '.join(ip_hosts)}.",
                "RFC 5321 requires MX records to point to hostnames with A or AAAA records.",
            ),
            fix=f"{domain}. 300 IN MX 10 mail.{domain}.",
        )

    return CheckResult(
        check="MX",
        grade=Grade.PASS,
        summary=f"Found {_plural(len(parsed_hosts), 'MX record', 'MX records')}.",
        details=formatted,
    )


@dataclass
class _SpfEvalState:
    lookups: int = 0
    steps: int = 0
    truncated: bool = False
    has_macro: bool = False
    has_macro_redirect: bool = False
    macro_redirect_warning: str | None = None
    trace: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    spf_cache: dict[str, list[str]] = field(default_factory=dict)


def _has_spf_macro(target: str) -> bool:
    """Return True when an SPF target uses RFC 7208 macro syntax (without unsafe leading chars)."""
    return bool(target) and target[0] not in ("-", "@", "+") and any(
        marker in target for marker in SPF_MACRO_TOKENS
    )


def _find_spf_records(
    domain: str,
    resolver: DnsResolver,
    cache: dict[str, list[str]] | None = None,
) -> list[str]:
    if cache is not None and domain in cache:
        return cache[domain]
    txt_records = resolver.lookup(domain, "TXT")
    records = [
        rec.strip()
        for rec in txt_records
        if rec.strip().lower() == "v=spf1" or rec.strip().lower().startswith("v=spf1 ")
    ]
    if cache is not None:
        cache[domain] = records
    return records


def _validate_spf_ip(mech: str, arg: str) -> bool:
    """Validate RFC 7208 `ip4:` or `ip6:` address or CIDR prefix argument."""
    if not arg or arg != arg.strip():
        return False
    if "/" in arg:
        parts = arg.split("/")
        if len(parts) != 2 or not parts[1].isdigit():
            return False
    try:
        if mech == "ip4":
            ipaddress.IPv4Network(arg, strict=False)
        else:
            ipaddress.IPv6Network(arg, strict=False)
        return True
    except ValueError:
        return False


def _validate_spf_cidr_suffix(cidr: str) -> bool:
    """Validate RFC 7208 dual-cidr-length after `/` (e.g. `24`, `/64`, `24//64`)."""
    if not SPF_CIDR_ARG_RE.match(cidr):
        return False
    if cidr.startswith("/"):
        return int(cidr[1:]) <= 128
    if "//" in cidr:
        v4, v6 = cidr.split("//", 1)
        return int(v4) <= 32 and int(v6) <= 128
    return int(cidr) <= 32


def _validate_spf_domain_arg(arg: str, *, allow_cidr: bool = False) -> bool:
    """Validate an SPF domain-spec argument (with optional CIDR suffix for a/mx)."""
    if not arg:
        return False
    host = arg
    if allow_cidr and "/" in arg:
        host, cidr = arg.split("/", 1)
        if not host or not _validate_spf_cidr_suffix(cidr):
            return False
    if _has_spf_macro(host):
        return True
    try:
        normalize_domain(host, allow_underscore=True)
        return True
    except InvalidDomainError:
        return False


def _evaluate_spf_record(
    domain: str,
    record: str,
    resolver: DnsResolver,
    visited: set[str],
    state: _SpfEvalState,
    depth: int = 0,
    is_redirect_chain: bool = True,
) -> tuple[str | None, str | None]:
    """Evaluate RFC 7208 SPF lookups and effective terminal policy with bounded work."""
    state.steps += 1
    if state.steps > MAX_SPF_EVAL_STEPS:
        if not state.truncated:
            state.truncated = True
            state.errors.append(
                f"Stopped SPF evaluation after exceeding {MAX_SPF_EVAL_STEPS} recursive steps on `{domain}`."
            )
        return None, None

    if depth > MAX_SPF_RECURSION_DEPTH:
        state.errors.append(
            f"Stopped SPF recursion at depth {MAX_SPF_RECURSION_DEPTH} on `{domain}` (RFC 7208 permerror)."
        )
        return None, None

    tokens = record.split()[1:]
    first_all: str | None = None
    redirects: list[str] = []

    for token in tokens:
        match = SPF_TOKEN_RE.match(token)
        if not match:
            state.errors.append(
                f"Malformed SPF term `{token}` on `{domain}` (RFC 7208 permerror)."
            )
            continue
        qual = match.group("qual")
        mech = match.group("mech").lower()
        sep = match.group("sep")
        arg = match.group("arg") or ""

        # RFC 7208 modifiers (`name=value`) cannot carry qualifiers or shadow mechanism names.
        if sep == "=":
            if qual is not None:
                state.errors.append(
                    f"SPF modifier `{token}` on `{domain}` must not have a qualifier (RFC 7208 permerror)."
                )
                continue
            if mech in SPF_KNOWN_MECHANISMS:
                state.errors.append(
                    f"SPF mechanism `{mech}` in `{token}` on `{domain}` uses `=` instead of `:` (RFC 7208 permerror)."
                )
                continue
            if mech == "redirect":
                if not arg:
                    state.errors.append(
                        f"Empty SPF `redirect=` target on `{domain}` (RFC 7208 permerror)."
                    )
                else:
                    redirects.append(arg)
                continue
            if mech == "exp":
                if not _validate_spf_domain_arg(arg, allow_cidr=False):
                    state.errors.append(
                        f"Invalid SPF `exp=` target `{arg}` on `{domain}` (RFC 7208 permerror)."
                    )
                continue
            # RFC 7208 section 6: unknown modifiers (`name=value`) MUST be ignored.
            continue

        if mech == "all":
            if sep is not None or arg:
                state.errors.append(
                    f"Malformed SPF `all` mechanism `{token}` on `{domain}` (RFC 7208 permerror)."
                )
                continue
            if first_all is None:
                first_all = f"{qual or '+'}all"
            continue

        if mech in {"ip4", "ip6"}:
            if sep != ":" or not _validate_spf_ip(mech, arg):
                state.errors.append(
                    f"Invalid SPF `{mech}` value `{token}` on `{domain}` (RFC 7208 permerror)."
                )
            continue

        if mech in {"a", "mx"}:
            valid_amx = (
                sep is None
                or (sep == "/" and _validate_spf_cidr_suffix(arg))
                or (sep == ":" and _validate_spf_domain_arg(arg, allow_cidr=True))
            )
            if not valid_amx:
                state.errors.append(
                    f"Malformed SPF `{mech}` mechanism `{token}` on `{domain}` (RFC 7208 permerror)."
                )
                continue
            if first_all is None:
                state.lookups += 1
                state.trace.append(f"{domain}: {token} (+1)")
            continue

        if mech == "exists":
            if sep != ":" or not _validate_spf_domain_arg(arg, allow_cidr=False):
                state.errors.append(
                    f"Malformed SPF `exists` mechanism `{token}` on `{domain}` (RFC 7208 permerror)."
                )
                continue
            if first_all is None:
                state.lookups += 1
                state.trace.append(f"{domain}: {token} (+1)")
            continue

        if mech == "ptr":
            if sep is not None and not (sep == ":" and _validate_spf_domain_arg(arg, allow_cidr=False)):
                state.errors.append(
                    f"Malformed SPF `ptr` mechanism `{token}` on `{domain}` (RFC 7208 permerror)."
                )
                continue
            if first_all is None:
                state.lookups += 1
                state.trace.append(f"{domain}: {token} (+1)")
                state.warnings.append(
                    f"SPF on `{domain}` uses deprecated `ptr` mechanism (RFC 7208 section 5.5)."
                )
            continue

        if mech == "include":
            if sep != ":" or not arg:
                state.errors.append(
                    f"Malformed SPF `include` mechanism `{token}` on `{domain}` (RFC 7208 permerror)."
                )
                continue
            if _has_spf_macro(arg):
                if first_all is None:
                    state.lookups += 1
                    state.has_macro = True
                    state.trace.append(f"{domain}: {token} (+1, macro not expanded)")
                    state.warnings.append(
                        f"SPF include target `{arg}` on `{domain}` uses RFC 7208 macro syntax "
                        "and cannot be statically expanded (counted 1 DNS lookup)."
                    )
                continue

            try:
                target = normalize_domain(arg, allow_underscore=True)
            except InvalidDomainError:
                state.errors.append(
                    f"Invalid SPF include target `{arg}` on `{domain}` (RFC 7208 permerror)."
                )
                continue

            if first_all is not None:
                continue

            state.lookups += 1
            state.trace.append(f"{domain}: {token} (+1)")

            if state.lookups > MAX_SPF_LOOKUPS or state.steps >= MAX_SPF_EVAL_STEPS:
                if not state.truncated:
                    state.truncated = True
                    state.trace.append(
                        f"Stopped expanding nested includes after reaching {state.lookups} lookups."
                    )
                continue

            if target in visited:
                state.errors.append(
                    f"SPF include cycle detected referencing `{target}` (RFC 7208 permerror)."
                )
                continue

            nested_records = _find_spf_records(target, resolver, state.spf_cache)
            if not nested_records:
                state.errors.append(
                    f"SPF include target `{target}` has no `v=spf1` TXT record (RFC 7208 permerror)."
                )
                continue
            if len(nested_records) > 1:
                state.errors.append(
                    f"SPF include target `{target}` publishes multiple `v=spf1` records (RFC 7208 permerror)."
                )
                continue

            _evaluate_spf_record(
                target,
                nested_records[0],
                resolver,
                visited | {target},
                state,
                depth + 1,
                is_redirect_chain=False,
            )
            continue

        state.errors.append(
            f"Unknown SPF mechanism `{token}` on `{domain}` (RFC 7208 permerror)."
        )

    if len(redirects) > 1:
        state.errors.append(
            f"SPF record on `{domain}` contains multiple `redirect=` modifiers (RFC 7208 permerror)."
        )
        return None, None

    if first_all is not None:
        return first_all, domain

    if len(redirects) == 1:
        raw_target = redirects[0]
        if _has_spf_macro(raw_target):
            state.lookups += 1
            state.has_macro = True
            warn_msg = (
                f"SPF redirect target `{raw_target}` on `{domain}` uses RFC 7208 macro syntax "
                "and cannot be statically expanded (counted 1 DNS lookup)."
            )
            if is_redirect_chain:
                state.has_macro_redirect = True
                if state.macro_redirect_warning is None:
                    state.macro_redirect_warning = warn_msg
            state.trace.append(f"{domain}: redirect={raw_target} (+1, macro not expanded)")
            state.warnings.append(warn_msg)
            return None, None

        try:
            target = normalize_domain(raw_target, allow_underscore=True)
        except InvalidDomainError:
            state.errors.append(
                f"Invalid SPF redirect target `{raw_target}` on `{domain}` (RFC 7208 permerror)."
            )
            return None, None

        state.lookups += 1
        state.trace.append(f"{domain}: redirect={target} (+1)")

        if state.lookups > MAX_SPF_LOOKUPS or state.steps >= MAX_SPF_EVAL_STEPS:
            if not state.truncated:
                state.truncated = True
                state.trace.append(
                    f"Stopped following redirect to `{target}` after reaching {state.lookups} lookups."
                )
            return None, None

        if target in visited:
            state.errors.append(
                f"SPF redirect cycle detected referencing `{target}` (RFC 7208 permerror)."
            )
            return None, None

        nested_records = _find_spf_records(target, resolver, state.spf_cache)
        if not nested_records:
            state.errors.append(
                f"SPF redirect target `{target}` has no `v=spf1` TXT record (RFC 7208 permerror)."
            )
            return None, None
        if len(nested_records) > 1:
            state.errors.append(
                f"SPF redirect target `{target}` publishes multiple `v=spf1` records (RFC 7208 permerror)."
            )
            return None, None

        return _evaluate_spf_record(
            target,
            nested_records[0],
            resolver,
            visited | {target},
            state,
            depth + 1,
            is_redirect_chain=is_redirect_chain,
        )

    return None, None


def _check_spf(domain: str, resolver: DnsResolver) -> tuple[CheckResult, int]:
    state = _SpfEvalState()
    spf_records = _find_spf_records(domain, resolver, state.spf_cache)
    if not spf_records:
        return (
            CheckResult(
                check="SPF",
                grade=Grade.FAIL,
                summary="No SPF TXT record found.",
                details=(
                    f"Receivers cannot verify which mail servers may send for `{domain}`.",
                ),
                fix=f'{domain}. 300 IN TXT "v=spf1 include:amazonses.com -all"',
            ),
            0,
        )

    if len(spf_records) > 1:
        return (
            CheckResult(
                check="SPF",
                grade=Grade.FAIL,
                summary=f"Found {len(spf_records)} SPF TXT records (RFC 7208 permerror).",
                details=(
                    "A domain must publish at most one `v=spf1` TXT record.",
                    *spf_records,
                ),
                fix=(
                    f'Merge all authorized senders into one TXT record on `{domain}`: '
                    '"v=spf1 include:<provider1> include:<provider2> -all"'
                ),
            ),
            0,
        )

    record = spf_records[0]
    terminal, terminal_domain = _evaluate_spf_record(
        domain, record, resolver, visited={domain}, state=state
    )
    lookup_count = state.lookups
    via_redirect = terminal_domain is not None and terminal_domain != domain

    details: list[str] = [
        f"Record: {record}",
        f"Recursive DNS lookups: {lookup_count}/{SPF_LOOKUP_LIMIT}",
    ]
    if via_redirect and terminal:
        details.append(f"Effective policy via redirect (`{terminal_domain}`): `{terminal}`")
    if state.trace:
        details.append("Lookup chain: " + "; ".join(state.trace[:12]))
    details.extend(state.errors)
    details.extend(state.warnings)

    if terminal in {"+all", "all"}:
        if via_redirect:
            fix = (
                f"Update `{terminal_domain}` from `+all` to `-all` or replace `redirect={terminal_domain}` "
                f'on `{domain}` with an explicit SPF record ending in `-all`.'
            )
            summary = f"SPF redirect target `{terminal_domain}` allows any sender on the internet (`+all`)."
        else:
            fixed = re.sub(r"(?i)(?:^|\s)\+?all\b", " -all", record, count=1).strip()
            fix = f'{domain}. 300 IN TXT "{fixed}"'
            summary = "SPF allows any sender on the internet (`+all`)."
        return (
            CheckResult(
                check="SPF",
                grade=Grade.FAIL,
                summary=summary,
                details=tuple(details),
                fix=fix,
            ),
            lookup_count,
        )

    if state.errors:
        return (
            CheckResult(
                check="SPF",
                grade=Grade.FAIL,
                summary=state.errors[0],
                details=tuple(details),
                fix=(
                    f"Fix or remove the broken `include:` or `redirect=` target referenced by `{domain}` "
                    "so every referenced domain publishes exactly one valid `v=spf1` record."
                ),
            ),
            lookup_count,
        )

    if lookup_count > SPF_LOOKUP_LIMIT:
        return (
            CheckResult(
                check="SPF",
                grade=Grade.FAIL,
                summary=(
                    f"SPF exceeds the RFC 7208 limit with {lookup_count} DNS lookups "
                    f"(max {SPF_LOOKUP_LIMIT})."
                ),
                details=tuple(details),
                fix=(
                    f"Remove unused `include:` entries or move agent mail onto a dedicated "
                    f"subdomain (for example `mail.{domain}`) with a minimal SPF record: "
                    '"v=spf1 include:<provider> -all"'
                ),
            ),
            lookup_count,
        )

    if state.has_macro_redirect:
        summary = state.macro_redirect_warning or state.warnings[0]
        if lookup_count >= SPF_LOOKUP_WARN_THRESHOLD:
            summary = (
                f"{summary} "
                f"({lookup_count}/{SPF_LOOKUP_LIMIT} lookups, near the RFC 7208 ceiling)."
            )
        return (
            CheckResult(
                check="SPF",
                grade=Grade.WARN,
                summary=summary,
                details=tuple(details),
                fix=(
                    "Verify macro-based SPF targets dynamically with a live RFC 7208 evaluator "
                    "to confirm the resolved redirect policy and total DNS lookup count (<= 10)."
                ),
            ),
            lookup_count,
        )

    if terminal == "?all" or terminal is None:
        if via_redirect:
            fix = (
                f"Update `{terminal_domain}` to end with `-all` or publish an explicit `-all` policy on `{domain}`."
            )
        else:
            fixed = re.sub(r"(?i)\s+\?all\b", "", record, count=1).strip() + " -all"
            fix = f'{domain}. 300 IN TXT "{fixed}"'
        return (
            CheckResult(
                check="SPF",
                grade=Grade.WARN,
                summary="SPF has a neutral or missing `all` qualifier.",
                details=tuple(details),
                fix=fix,
            ),
            lookup_count,
        )

    if terminal == "~all":
        if via_redirect:
            warn_summary = f"SPF redirect target `{terminal_domain}` uses softfail (`~all`)."
            fix = (
                f"Switch `{terminal_domain}` from `~all` to `-all` or publish an explicit `-all` record on `{domain}`."
            )
        else:
            fixed = re.sub(r"(?i)~all\b", "-all", record, count=1)
            fix = f'{domain}. 300 IN TXT "{fixed}"'
            warn_summary = "SPF uses softfail (`~all`)."
            if lookup_count >= SPF_LOOKUP_WARN_THRESHOLD:
                warn_summary = (
                    f"SPF uses softfail (`~all`) and sits at {lookup_count}/{SPF_LOOKUP_LIMIT} lookups."
                )
        return (
            CheckResult(
                check="SPF",
                grade=Grade.WARN,
                summary=warn_summary,
                details=(
                    *details,
                    "Switch `~all` to `-all` once all legitimate sending services are confirmed.",
                ),
                fix=fix,
            ),
            lookup_count,
        )

    if lookup_count >= SPF_LOOKUP_WARN_THRESHOLD:
        return (
            CheckResult(
                check="SPF",
                grade=Grade.WARN,
                summary=(
                    f"SPF passes with {lookup_count}/{SPF_LOOKUP_LIMIT} lookups, "
                    "near the RFC 7208 ceiling."
                ),
                details=tuple(details),
                fix="Trim unused `include:` mechanisms before adding another mail sender.",
            ),
            lookup_count,
        )

    if state.warnings:
        fix = (
            "Verify macro-based SPF targets dynamically with a live RFC 7208 evaluator "
            "to confirm total DNS lookups remain within the 10-lookup limit."
            if state.has_macro
            else "Replace deprecated SPF mechanisms (such as `ptr`) with explicit `ip4:`, `ip6:`, or `include:` mechanisms."
        )
        return (
            CheckResult(
                check="SPF",
                grade=Grade.WARN,
                summary=state.warnings[0],
                details=tuple(details),
                fix=fix,
            ),
            lookup_count,
        )

    pass_summary = f"SPF enforces `-all` with {lookup_count}/{SPF_LOOKUP_LIMIT} DNS lookups."
    if via_redirect:
        pass_summary = (
            f"SPF enforces `-all` via redirect to `{terminal_domain}` "
            f"with {lookup_count}/{SPF_LOOKUP_LIMIT} DNS lookups."
        )
    return (
        CheckResult(
            check="SPF",
            grade=Grade.PASS,
            summary=pass_summary,
            details=tuple(details),
        ),
        lookup_count,
    )


def _parse_tag_value_record(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def _organizational_domain(domain: str) -> str | None:
    """Return the organizational domain for a subdomain, or None if already at apex."""
    labels = domain.split(".")
    if len(labels) <= 2:
        return None
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_PUBLIC_SUFFIXES:
        if len(labels) <= 3:
            return None
        return ".".join(labels[-3:])
    return last_two


def _find_dmarc_records(host: str, resolver: DnsResolver) -> list[str]:
    txt_records = resolver.lookup(host, "TXT")
    return [
        rec.strip()
        for rec in txt_records
        if rec.strip().upper().startswith("V=DMARC1")
    ]


def _check_dmarc(domain: str, resolver: DnsResolver) -> CheckResult:
    dmarc_host = f"_dmarc.{domain}"
    dmarc_records = _find_dmarc_records(dmarc_host, resolver)
    inherited = False
    effective_host = dmarc_host
    effective_domain = domain
    checked_hosts = [dmarc_host]

    if not dmarc_records:
        org_domain = _organizational_domain(domain)
        if org_domain:
            org_host = f"_dmarc.{org_domain}"
            checked_hosts.append(org_host)
            org_records = _find_dmarc_records(org_host, resolver)
            if org_records:
                dmarc_records = org_records
                inherited = True
                effective_host = org_host
                effective_domain = org_domain

    recommended_fix = (
        f'{effective_host}. 300 IN TXT '
        f'"v=DMARC1; p=quarantine; rua=mailto:dmarc@{effective_domain}; adkim=s; aspf=s; pct=100"'
    )
    # When a single organizational-domain record is inherited, suggest a dedicated subdomain record
    # rather than overwriting the organizational record (which could weaken an existing p=reject policy).
    policy_fix = (
        f'{dmarc_host}. 300 IN TXT '
        f'"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}; adkim=s; aspf=s; pct=100"'
        if inherited
        else recommended_fix
    )

    if not dmarc_records:
        checked_label = " and ".join(f"`{h}`" for h in checked_hosts)
        return CheckResult(
            check="DMARC",
            grade=Grade.FAIL,
            summary="No DMARC record found.",
            details=(
                f"Checked {checked_label} TXT.",
                "Major inbox providers require DMARC for authenticated delivery.",
            ),
            fix=recommended_fix,
        )

    if len(dmarc_records) > 1:
        return CheckResult(
            check="DMARC",
            grade=Grade.FAIL,
            summary=f"Found {len(dmarc_records)} DMARC TXT records (RFC 7489 violation).",
            details=(f"Checked `{effective_host}` TXT.", *dmarc_records),
            fix=f"Keep exactly one TXT record at `{effective_host}`: {recommended_fix}",
        )

    record = dmarc_records[0]
    tags = _parse_tag_value_record(record)
    p_policy = tags.get("p", "").lower()
    sp_policy = tags.get("sp", "").lower()
    rua = tags.get("rua", "")
    adkim = tags.get("adkim", "r").lower()
    aspf = tags.get("aspf", "r").lower()
    pct_raw = tags.get("pct", "100")

    valid_policies = {"none", "quarantine", "reject"}
    if inherited and sp_policy:
        effective_policy = sp_policy
        policy_tag = "sp"
    else:
        effective_policy = p_policy
        policy_tag = "p"

    details = [f"Record: {record}"]
    if inherited:
        details.append(
            f"Inherited from organizational domain `{effective_host}` "
            f"(effective {policy_tag}={effective_policy or 'missing'})."
        )
    policy_summary = f"p={p_policy or 'missing'}"
    if sp_policy:
        policy_summary += f", sp={sp_policy}"
    details.append(f"Policy: {policy_summary}, adkim={adkim}, aspf={aspf}, pct={pct_raw}")
    details.append(f"Aggregate reports (rua): {rua or 'not configured'}")

    if p_policy not in valid_policies or effective_policy not in valid_policies:
        return CheckResult(
            check="DMARC",
            grade=Grade.FAIL,
            summary=f"DMARC record is missing a valid `{policy_tag}=` policy tag.",
            details=tuple(details),
            fix=policy_fix,
        )

    if effective_policy == "none" and not rua:
        return CheckResult(
            check="DMARC",
            grade=Grade.FAIL,
            summary=f"DMARC policy is `{policy_tag}=none` with no `rua=` reporting address.",
            details=(
                *details,
                "This record neither blocks spoofing nor sends aggregate reports.",
            ),
            fix=policy_fix,
        )

    if effective_policy == "none":
        upgraded = re.sub(
            rf"(?i)\b{policy_tag}\s*=\s*none\b",
            f"{policy_tag}=quarantine",
            record,
            count=1,
        )
        return CheckResult(
            check="DMARC",
            grade=Grade.WARN,
            summary=f"DMARC policy is monitor-only (`{policy_tag}=none`).",
            details=(
                *details,
                "Spoofed mail passes through until you enforce `quarantine` or `reject`.",
            ),
            fix=f'{effective_host}. 300 IN TXT "{upgraded}"',
        )

    try:
        pct_val = int(pct_raw)
    except ValueError:
        pct_val = -1

    if not rua:
        with_rua = record.rstrip(";") + f"; rua=mailto:dmarc@{effective_domain}"
        return CheckResult(
            check="DMARC",
            grade=Grade.WARN,
            summary=f"DMARC enforces `{policy_tag}={effective_policy}` but omits `rua=` aggregate reporting.",
            details=tuple(details),
            fix=f'{effective_host}. 300 IN TXT "{with_rua}"',
        )

    if pct_val < 100:
        return CheckResult(
            check="DMARC",
            grade=Grade.WARN,
            summary=f"DMARC enforces `{policy_tag}={effective_policy}` on only `pct={pct_raw}%` of messages.",
            details=tuple(details),
            fix=f"Raise `pct=100` in `{effective_host}` once reports show clean alignment.",
        )

    if inherited:
        summary = (
            f"DMARC enforces `{policy_tag}={effective_policy}` "
            f"(inherited from `{effective_host}`) with aggregate reporting (`rua`)."
        )
    else:
        summary = f"DMARC enforces `p={effective_policy}` with aggregate reporting (`rua`)."
    return CheckResult(
        check="DMARC",
        grade=Grade.PASS,
        summary=summary,
        details=tuple(details),
    )


def _check_dkim(
    domain: str,
    resolver: DnsResolver,
    selectors: tuple[str, ...],
) -> CheckResult:
    found: list[str] = []
    revoked: list[str] = []

    for selector in selectors:
        host = f"{selector}._domainkey.{domain}"
        txt_records = resolver.lookup(host, "TXT")
        for rec in txt_records:
            tags = _parse_tag_value_record(rec)
            is_dkim = (
                tags.get("v", "").upper() == "DKIM1"
                or "p" in tags
                or "k" in tags
            )
            if not is_dkim:
                continue
            pubkey = tags.get("p", "")
            if pubkey == "":
                revoked.append(selector)
            else:
                found.append(f"{selector} ({len(pubkey)} chars)")
            break

    if found:
        details = [f"Active selectors: {', '.join(found)}"]
        if revoked:
            details.append(f"Revoked selectors (empty `p=`): {', '.join(revoked)}")
        return CheckResult(
            check="DKIM",
            grade=Grade.PASS,
            summary=f"Found {_plural(len(found), 'active DKIM selector', 'active DKIM selectors')}.",
            details=tuple(details),
        )

    if revoked:
        return CheckResult(
            check="DKIM",
            grade=Grade.FAIL,
            summary="Only revoked DKIM keys (empty `p=`) were found.",
            details=(f"Revoked selectors: {', '.join(revoked)}",),
            fix=f"Publish a fresh 2048-bit RSA or Ed25519 DKIM key at `<selector>._domainkey.{domain}`.",
        )

    return CheckResult(
        check="DKIM",
        grade=Grade.WARN,
        summary=f"No DKIM records found across {len(selectors)} common selector names.",
        details=(
            f"Checked selectors: {', '.join(selectors)}.",
            "DKIM selectors are provider-specific. Pass `--selectors s1,s2` to verify a custom selector.",
        ),
        fix=(
            f"Enable DKIM in your email provider and publish its TXT or CNAME record at "
            f"`<selector>._domainkey.{domain}`."
        ),
    )


def _check_mta_sts(domain: str, resolver: DnsResolver) -> CheckResult:
    sts_host = f"_mta-sts.{domain}"
    txt_records = resolver.lookup(sts_host, "TXT")
    sts_records = [
        rec.strip()
        for rec in txt_records
        if rec.strip().lower().startswith("v=stsv1")
    ]

    if not sts_records:
        return CheckResult(
            check="MTA-STS",
            grade=Grade.WARN,
            summary="No MTA-STS TXT record found.",
            details=(
                f"Checked `{sts_host}` TXT.",
                "Without MTA-STS, inbound SMTP connections can fall back to unencrypted delivery.",
            ),
            fix=(
                f'{sts_host}. 300 IN TXT "v=STSv1; id=2026122901" '
                f"and serve https://mta-sts.{domain}/.well-known/mta-sts.txt"
            ),
        )

    tags = _parse_tag_value_record(sts_records[0])
    if "id" not in tags or not tags["id"]:
        return CheckResult(
            check="MTA-STS",
            grade=Grade.WARN,
            summary="MTA-STS TXT record is missing an `id=` tag.",
            details=(f"Record: {sts_records[0]}",),
            fix=f'{sts_host}. 300 IN TXT "v=STSv1; id=2026122901"',
        )

    return CheckResult(
        check="MTA-STS",
        grade=Grade.PASS,
        summary=f"MTA-STS TXT record published (id={tags['id']}).",
        details=(f"Record: {sts_records[0]}",),
    )


def audit_domain(
    raw_domain: str,
    resolver: DnsResolver,
    selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS,
) -> AuditReport:
    """Run all deliverability DNS checks for a domain."""
    domain = normalize_domain(raw_domain)
    mx_check = _check_mx(domain, resolver)
    spf_check, spf_lookups = _check_spf(domain, resolver)
    dmarc_check = _check_dmarc(domain, resolver)
    dkim_check = _check_dkim(domain, resolver, selectors)
    mta_sts_check = _check_mta_sts(domain, resolver)

    checks = (mx_check, spf_check, dmarc_check, dkim_check, mta_sts_check)
    worst = min(checks, key=lambda c: GRADE_RANK[c.grade]).grade
    return AuditReport(
        domain=domain,
        source=resolver.source_label,
        overall_grade=worst,
        spf_lookup_count=spf_lookups,
        checks=checks,
    )


def format_report_text(report: AuditReport) -> str:
    """Render a deterministic, human-readable audit report."""
    lines: list[str] = [
        f"Deliverability audit: {report.domain} (source: {report.source})",
        f"Overall status: {report.overall_grade}",
        "",
        f"{'CHECK':<10} {'GRADE':<6} SUMMARY",
        f"{'-' * 10} {'-' * 6} {'-' * 54}",
    ]
    ranked = sorted(report.checks, key=lambda c: GRADE_RANK[c.grade])
    for check in ranked:
        lines.append(f"{check.check:<10} {check.grade:<6} {check.summary}")

    actionable = [c for c in ranked if c.grade != Grade.PASS]
    if actionable:
        lines.append("")
        lines.append("Recommended DNS fixes (ranked by severity):")
        for idx, check in enumerate(actionable, start=1):
            lines.append(f"{idx}. [{check.grade}] {check.check}: {check.summary}")
            for detail in check.details:
                lines.append(f"   Detail: {detail}")
            if check.fix:
                lines.append(f"   Fix:    {check.fix}")
    else:
        lines.append("")
        lines.append("All checked DNS records passed.")

    return "\n".join(lines)


def _parse_selectors(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return DEFAULT_DKIM_SELECTORS
    custom: list[str] = []
    for part in raw.split(","):
        sel = part.strip().lower()
        if not sel:
            continue
        if sel[0] in ("-", "@", "+") or not all(
            DNS_TARGET_LABEL_RE.match(label) for label in sel.split(".")
        ):
            raise InvalidDomainError(f"Invalid DKIM selector `{part.strip()}`.")
        custom.append(sel)
    return tuple(custom) or DEFAULT_DKIM_SELECTORS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit MX, SPF, DMARC, DKIM, and MTA-STS DNS records for a domain."
    )
    parser.add_argument("domain", help="Bare domain name to audit, such as example.com.")
    parser.add_argument(
        "--fixture-json",
        type=Path,
        default=None,
        help="Path to an offline JSON DNS fixture file instead of querying live DNS.",
    )
    parser.add_argument(
        "--selectors",
        default=None,
        help="Comma-separated DKIM selectors to probe instead of the built-in common list.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any check grades FAIL.",
    )
    args = parser.parse_args(argv)

    try:
        resolver: DnsResolver
        if args.fixture_json is not None:
            resolver = FixtureDnsResolver.from_path(args.fixture_json)
        else:
            resolver = DigDnsResolver()
        report = audit_domain(
            args.domain,
            resolver=resolver,
            selectors=_parse_selectors(args.selectors),
        )
    except AuditError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report_text(report))

    if args.strict and report.overall_grade == Grade.FAIL:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
