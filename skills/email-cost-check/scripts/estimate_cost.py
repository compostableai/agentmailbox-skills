#!/usr/bin/env python3
"""Compare monthly agent email costs across providers using exact Decimal math.

Pure Python 3.12 stdlib CLI. Authoritative AgentMailbox rates match
`https://agentmailbox.to/pricing.json` (schema 2026-12). Competitor tiers use
public USD list prices checked December 2026 and are explicitly tagged when
outbound-only or validation-only.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from enum import StrEnum
from typing import Any

THOUSAND = Decimal("1000")
CENT = Decimal("0.01")

AGENTMAILBOX_FREE_OUTBOUND_PER_MONTH = 600  # 20/day * 30 days per organization
AGENTMAILBOX_FREE_INBOUND_PER_MONTH = 600   # 20/day * 30 days per organization
AGENTMAILBOX_FREE_SUBDOMAIN_MAILBOX_LIMIT = 5

COMPETITOR_PRICES_CHECKED = "December 2026"


class Currency(StrEnum):
    USD = "USD"
    GBP = "GBP"
    EUR = "EUR"


CURRENCY_SYMBOL: dict[Currency, str] = {
    Currency.USD: "$",
    Currency.GBP: "£",
    Currency.EUR: "€",
}


@dataclass(frozen=True)
class AgentMailboxRates:
    outbound_per_1k: Decimal
    inbound_per_1k: Decimal
    domain_guard_per_1k: Decimal
    deep_check_per_1k: Decimal
    tracked_outbound_per_1k: Decimal


AGENTMAILBOX_RATE_CARD: dict[Currency, AgentMailboxRates] = {
    Currency.GBP: AgentMailboxRates(
        outbound_per_1k=Decimal("2.50"),
        inbound_per_1k=Decimal("3.50"),
        domain_guard_per_1k=Decimal("0.05"),
        deep_check_per_1k=Decimal("12.00"),
        tracked_outbound_per_1k=Decimal("0.50"),
    ),
    Currency.USD: AgentMailboxRates(
        outbound_per_1k=Decimal("3.20"),
        inbound_per_1k=Decimal("4.50"),
        domain_guard_per_1k=Decimal("0.06"),
        deep_check_per_1k=Decimal("15.00"),
        tracked_outbound_per_1k=Decimal("0.65"),
    ),
    Currency.EUR: AgentMailboxRates(
        outbound_per_1k=Decimal("2.90"),
        inbound_per_1k=Decimal("4.10"),
        domain_guard_per_1k=Decimal("0.06"),
        deep_check_per_1k=Decimal("14.00"),
        tracked_outbound_per_1k=Decimal("0.60"),
    ),
}


@dataclass(frozen=True)
class WorkloadProfile:
    outbound: int
    inbound: int
    inboxes: int
    domains: int
    deep_checks: int
    domain_guard: bool
    currency: Currency
    tracked_outbound: int = 0


@dataclass(frozen=True)
class ProviderEstimate:
    provider: str
    scope: str
    currency: str
    monthly_cost: Decimal
    monthly_cost_high: Decimal | None
    tier: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "provider": self.provider,
            "scope": self.scope,
            "currency": self.currency,
            "monthly_cost": str(_quantize(self.monthly_cost)),
            "tier": self.tier,
            "notes": self.notes,
        }
        if self.monthly_cost_high is not None:
            payload["monthly_cost_high"] = str(_quantize(self.monthly_cost_high))
        return payload


@dataclass(frozen=True)
class CostReport:
    profile: WorkloadProfile
    estimates: tuple[ProviderEstimate, ...]
    agentmailbox_breakdown: dict[str, Decimal]

    def to_dict(self) -> dict[str, Any]:
        return {
            "prices_checked": COMPETITOR_PRICES_CHECKED,
            "profile": {
                "outbound": self.profile.outbound,
                "inbound": self.profile.inbound,
                "inboxes": self.profile.inboxes,
                "domains": self.profile.domains,
                "deep_checks": self.profile.deep_checks,
                "domain_guard": self.profile.domain_guard,
                "tracked_outbound": self.profile.tracked_outbound,
                "currency": str(self.profile.currency),
            },
            "agentmailbox_breakdown": {
                k: str(_quantize(v)) for k, v in self.agentmailbox_breakdown.items()
            },
            "estimates": [est.to_dict() for est in self.estimates],
        }


def _quantize(amount: Decimal) -> Decimal:
    return amount.quantize(CENT, rounding=ROUND_HALF_UP)


def _format_money(currency_code: str, amount: Decimal) -> str:
    symbol = CURRENCY_SYMBOL.get(Currency(currency_code), f"{currency_code} ")
    return f"{symbol}{_quantize(amount):,.2f}"


def _estimate_agentmailbox(profile: WorkloadProfile) -> tuple[ProviderEstimate, dict[str, Decimal]]:
    rates = AGENTMAILBOX_RATE_CARD[profile.currency]

    billable_outbound = max(0, profile.outbound - AGENTMAILBOX_FREE_OUTBOUND_PER_MONTH)
    billable_inbound = max(0, profile.inbound - AGENTMAILBOX_FREE_INBOUND_PER_MONTH)

    outbound_cost = (Decimal(billable_outbound) * rates.outbound_per_1k) / THOUSAND
    inbound_cost = (Decimal(billable_inbound) * rates.inbound_per_1k) / THOUSAND
    domain_guard_cost = (
        (Decimal(profile.outbound) * rates.domain_guard_per_1k) / THOUSAND
        if profile.domain_guard
        else Decimal("0")
    )
    deep_check_cost = (Decimal(profile.deep_checks) * rates.deep_check_per_1k) / THOUSAND
    billable_tracked = (
        profile.tracked_outbound
        if profile.domains > 0
        else max(0, profile.tracked_outbound - AGENTMAILBOX_FREE_OUTBOUND_PER_MONTH)
    )
    tracking_cost = (Decimal(billable_tracked) * rates.tracked_outbound_per_1k) / THOUSAND

    total = outbound_cost + inbound_cost + domain_guard_cost + deep_check_cost + tracking_cost
    needs_payg = (
        profile.domains > 0
        or profile.inboxes > AGENTMAILBOX_FREE_SUBDOMAIN_MAILBOX_LIMIT
        or billable_outbound > 0
        or billable_inbound > 0
        or profile.domain_guard
        or profile.deep_checks > 0
        or billable_tracked > 0
    )

    tier = "Pay-as-you-go (0 base fee)" if needs_payg else "Free tier"
    note_parts = [
        "Includes 600 out + 600 in/mo free (20/day each)",
        "free *.agentmailbox.to branded HTTPS tracking",
        "unlimited free BounceShield Basic",
        "inbound ClamAV quarantine",
    ]
    if profile.domains > 0:
        note_parts.append("custom domains require pay-as-you-go billing on file")
    if profile.domain_guard:
        note_parts.append("BounceShield Auto included")
    if profile.deep_checks > 0:
        note_parts.append(f"{profile.deep_checks:,} BounceShield Advanced checks included")
    if profile.tracked_outbound > 0:
        note_parts.append(f"{profile.tracked_outbound:,} branded HTTPS tracked sends included")

    breakdown = {
        "base_fee": Decimal("0"),
        "outbound": outbound_cost,
        "inbound": inbound_cost,
        "bounceshield_domain_guard": domain_guard_cost,
        "bounceshield_advanced": deep_check_cost,
        "branded_https_tracking": tracking_cost,
        "total": total,
    }
    estimate = ProviderEstimate(
        provider="AgentMailbox",
        scope="two-way + ClamAV + BounceShield",
        currency=str(profile.currency),
        monthly_cost=total,
        monthly_cost_high=None,
        tier=tier,
        notes="; ".join(note_parts) + ".",
    )
    return estimate, breakdown


def _estimate_agentmail_to(profile: WorkloadProfile) -> ProviderEstimate:
    total_msgs = profile.outbound + profile.inbound
    if profile.inboxes <= 3 and total_msgs <= 3_000 and profile.domains <= 1:
        cost = Decimal("0")
        tier = "Free (<=3 inboxes, <=3k msgs, <=1 domain)"
        notes = f"USD list price checked {COMPETITOR_PRICES_CHECKED}."
    else:
        dev_extra_inboxes = max(0, profile.inboxes - 10)
        dev_extra_msgs = max(0, total_msgs - 10_000)
        dev_extra_msg_blocks = (dev_extra_msgs + 999) // 1_000
        dev_extra_domains = max(0, profile.domains - 10)
        dev_cost = (
            Decimal("20")
            + Decimal(dev_extra_inboxes) * Decimal("1")
            + Decimal(dev_extra_msg_blocks) * Decimal("2")
            + Decimal(dev_extra_domains) * Decimal("2")
        )

        startup_extra_inboxes = max(0, profile.inboxes - 150)
        startup_extra_domains = max(0, profile.domains - 150)
        startup_cost = (
            Decimal("200")
            + Decimal(startup_extra_inboxes) * Decimal("1")
            + Decimal(startup_extra_domains) * Decimal("2")
        )

        note_bits = [f"USD list price checked {COMPETITOR_PRICES_CHECKED}"]
        if dev_cost <= startup_cost:
            cost = dev_cost
            overage_bits: list[str] = []
            if dev_extra_inboxes > 0:
                overage_bits.append(f"{dev_extra_inboxes} extra inboxes at $1/inbox")
            if dev_extra_msg_blocks > 0:
                overage_bits.append(f"{dev_extra_msg_blocks} extra 1k msg blocks at $2/1k")
            if dev_extra_domains > 0:
                overage_bits.append(f"{dev_extra_domains} extra domains at $2/domain")
            if overage_bits:
                tier = "Developer ($20/mo + overages)"
                note_bits.append("includes " + ", ".join(overage_bits))
            else:
                tier = "Developer ($20/mo, <=10 inboxes, <=10k msgs)"
        else:
            cost = startup_cost
            overage_bits = []
            if startup_extra_inboxes > 0:
                overage_bits.append(f"{startup_extra_inboxes} extra inboxes at $1/inbox")
            if startup_extra_domains > 0:
                overage_bits.append(f"{startup_extra_domains} extra domains at $2/domain")
            if overage_bits:
                tier = "Startup ($200/mo + overages)"
                note_bits.append("includes " + ", ".join(overage_bits))
            else:
                tier = "Startup ($200/mo, <=150 inboxes, <=150k msgs)"
            if total_msgs > 150_000:
                note_bits.append("exceeds 150k msgs/mo Startup cap; custom Enterprise pricing applies")
        notes = "; ".join(note_bits) + "."

    return ProviderEstimate(
        provider="AgentMail.to",
        scope="two-way agent mailboxes",
        currency="USD",
        monthly_cost=cost,
        monthly_cost_high=None,
        tier=tier,
        notes=notes,
    )


def _estimate_postmark(profile: WorkloadProfile) -> ProviderEstimate:
    out = profile.outbound
    if out == 0:
        cost = Decimal("0")
        tier = "No outbound volume"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    elif out <= 10_000:
        cost = Decimal("15")
        tier = "10k plan ($15/mo)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    elif out <= 50_000:
        cost = Decimal("55")
        tier = "50k plan ($55/mo)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    elif out <= 125_000:
        cost = Decimal("115")
        tier = "125k plan ($115/mo)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    elif out <= 300_000:
        cost = Decimal("245")
        tier = "300k plan ($245/mo)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    else:
        extra_thousands = Decimal(out - 300_000) / THOUSAND
        cost = Decimal("245") + extra_thousands * Decimal("1.20")
        tier = "300k+ plan ($245/mo + overage est.)"
        notes = (
            f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}; "
            "higher volume tiers priced separately."
        )

    if profile.inbound > 0:
        notes += " Does not host agent mailboxes or run inbound ClamAV quarantine."

    return ProviderEstimate(
        provider="Postmark",
        scope="outbound-only",
        currency="USD",
        monthly_cost=cost,
        monthly_cost_high=None,
        tier=tier,
        notes=notes,
    )


def _estimate_resend(profile: WorkloadProfile) -> ProviderEstimate:
    out = profile.outbound
    if out <= 3_000 and profile.domains <= 1:
        cost = Decimal("0")
        tier = "Free (<=3k/mo, 100/day cap)"
        extra_note = ""
    elif out <= 50_000 and profile.domains <= 10:
        cost = Decimal("20")
        tier = "Pro ($20/mo, <=50k)"
        extra_note = ""
    elif out <= 100_000 and profile.domains <= 10:
        cost = Decimal("35")
        tier = "Pro ($35/mo, <=100k)"
        extra_note = ""
    elif out <= 100_000:
        cost = Decimal("90")
        tier = "Scale ($90/mo, <=100k)"
        extra_note = " Scale tier required for >10 domains."
    else:
        extra_thousands = Decimal(out - 100_000) / THOUSAND
        cost = Decimal("90") + extra_thousands * Decimal("0.90")
        tier = "Scale ($90/mo + overage est.)"
        extra_note = " Above 100k uses Scale tier plus overage estimate."

    notes = (
        f"USD list checked {COMPETITOR_PRICES_CHECKED}.{extra_note} "
        "Models Resend outbound list pricing only; ClamAV attachment quarantine "
        "and OAuth 2.1 M2M scopes are not modeled."
    )

    return ProviderEstimate(
        provider="Resend",
        scope="outbound-only",
        currency="USD",
        monthly_cost=cost,
        monthly_cost_high=None,
        tier=tier,
        notes=notes,
    )


def _estimate_sendgrid(profile: WorkloadProfile) -> ProviderEstimate:
    out = profile.outbound
    if out == 0:
        cost = Decimal("0")
        tier = "No outbound volume"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    elif out <= 50_000:
        cost = Decimal("19.95")
        tier = "Essentials ($19.95/mo, <=50k)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    elif out <= 100_000:
        cost = Decimal("89.95")
        tier = "Pro ($89.95/mo, <=100k)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}."
    else:
        extra_thousands = Decimal(out - 100_000) / THOUSAND
        cost = Decimal("89.95") + extra_thousands * Decimal("0.90")
        tier = "Pro+ ($89.95/mo + overage est.)"
        notes = f"Outbound-only USD list checked {COMPETITOR_PRICES_CHECKED}; above 100k requires a higher Pro tier."

    if profile.inbound > 0:
        notes += " Does not host agent mailboxes or run inbound ClamAV quarantine."

    return ProviderEstimate(
        provider="SendGrid",
        scope="outbound-only",
        currency="USD",
        monthly_cost=cost,
        monthly_cost_high=None,
        tier=tier,
        notes=notes,
    )


def _estimate_zerobounce(profile: WorkloadProfile) -> ProviderEstimate:
    checks = Decimal(profile.deep_checks)
    low = (checks * Decimal("18.00")) / THOUSAND
    high = (checks * Decimal("20.00")) / THOUSAND
    return ProviderEstimate(
        provider="ZeroBounce",
        scope="validation-only (add-on)",
        currency="USD",
        monthly_cost=low,
        monthly_cost_high=high,
        tier="Pay-as-you-go ($18-$20/1k)",
        notes=(
            f"Deep verification add-on only (USD list checked {COMPETITOR_PRICES_CHECKED}). "
            "Compare with AgentMailbox BounceShield Advanced ($15/1k USD, £12/1k GBP, €14/1k EUR)."
        ),
    )


def build_cost_report(profile: WorkloadProfile) -> CostReport:
    """Validate workload bounds and compute exact monthly provider estimates."""
    for field_name, value in (
        ("outbound", profile.outbound),
        ("inbound", profile.inbound),
        ("inboxes", profile.inboxes),
        ("domains", profile.domains),
        ("deep_checks", profile.deep_checks),
        ("tracked_outbound", profile.tracked_outbound),
    ):
        if value < 0:
            raise ValueError(f"`{field_name}` cannot be negative (got {value}).")
    if profile.tracked_outbound > profile.outbound:
        raise ValueError(f"`tracked_outbound` ({profile.tracked_outbound}) cannot exceed `outbound` ({profile.outbound}).")

    am_estimate, am_breakdown = _estimate_agentmailbox(profile)
    estimates: list[ProviderEstimate] = [
        am_estimate,
        _estimate_agentmail_to(profile),
        _estimate_postmark(profile),
        _estimate_resend(profile),
        _estimate_sendgrid(profile),
    ]
    if profile.deep_checks > 0:
        estimates.append(_estimate_zerobounce(profile))

    return CostReport(
        profile=profile,
        estimates=tuple(estimates),
        agentmailbox_breakdown=am_breakdown,
    )


def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count:,} {singular if count == 1 else plural}"


def format_report_text(report: CostReport) -> str:
    """Render a deterministic comparison table and AgentMailbox cost breakdown."""
    p = report.profile
    lines: list[str] = [
        "Monthly email cost comparison",
        (
            f"Workload: {p.outbound:,} outbound/mo, {p.inbound:,} inbound/mo, "
            f"{_plural(p.inboxes, 'inbox', 'inboxes')}, "
            f"{_plural(p.domains, 'custom domain', 'custom domains')}, "
            f"{_plural(p.deep_checks, 'deep check', 'deep checks')}, "
            f"domain guard={'on' if p.domain_guard else 'off'}"
        ),
        f"Selected currency: {p.currency} (competitor list prices shown in USD, checked {COMPETITOR_PRICES_CHECKED})",
        "",
        f"{'PROVIDER':<15} {'SCOPE':<31} {'MONTHLY':<20} TIER",
        f"{'-' * 15} {'-' * 31} {'-' * 20} {'-' * 36}",
    ]

    for est in report.estimates:
        if est.monthly_cost_high is not None:
            cost_str = (
                f"{_format_money(est.currency, est.monthly_cost)}-"
                f"{_format_money(est.currency, est.monthly_cost_high)} {est.currency}"
            )
        else:
            cost_str = f"{_format_money(est.currency, est.monthly_cost)} {est.currency}"
        lines.append(f"{est.provider:<15} {est.scope:<31} {cost_str:<20} {est.tier}")

    bd = report.agentmailbox_breakdown
    cur = str(p.currency)
    breakdown_rows = (
        ("Base platform fee", _format_money(cur, bd["base_fee"])),
        ("Outbound (after 600 free)", _format_money(cur, bd["outbound"])),
        ("Inbound (after 600 free)", _format_money(cur, bd["inbound"])),
        ("BounceShield Basic", f"{_format_money(cur, Decimal('0'))} (unlimited free)"),
        ("BounceShield Auto", _format_money(cur, bd["bounceshield_domain_guard"])),
        ("BounceShield Advanced", _format_money(cur, bd["bounceshield_advanced"])),
        ("Branded HTTPS Tracking", _format_money(cur, bd["branded_https_tracking"])),
        ("Total", _format_money(cur, bd["total"])),
    )
    lines.extend(["", f"AgentMailbox breakdown ({cur}):"])
    for label, value in breakdown_rows:
        lines.append(f"  {label + ':':<28} {value}")

    provider_notes = [est for est in report.estimates if est.notes.strip()]
    lines.extend(["", "Provider notes:"])
    for est in provider_notes:
        lines.append(f"  - {est.provider}: {est.notes}")
    lines.append(
        "  - AgentMailbox rates match https://agentmailbox.to/pricing.json (schema 2026-12)."
    )
    return "\n".join(lines)


def _parse_currency(raw: str) -> Currency:
    try:
        return Currency(raw.strip().upper())
    except ValueError as exc:
        raise ValueError(f"Unsupported currency `{raw}`. Choose USD, GBP, or EUR.") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare monthly agent email costs across AgentMailbox and major providers."
    )
    parser.add_argument("--outbound", type=int, default=0, help="Monthly outbound recipients.")
    parser.add_argument("--inbound", type=int, default=0, help="Monthly inbound emails.")
    parser.add_argument("--mailboxes", "--inboxes", dest="inboxes", type=int, default=1, help="Number of agent mailboxes (--inboxes accepted as alias).")
    parser.add_argument("--domains", type=int, default=0, help="Number of custom sending domains.")
    parser.add_argument(
        "--deep-checks",
        "--deep",
        dest="deep_checks",
        type=int,
        default=0,
        help="Monthly deep recipient verification checks (BounceShield Advanced vs ZeroBounce).",
    )
    parser.add_argument(
        "--domain-guard",
        action="store_true",
        help="Include AgentMailbox BounceShield Auto domain-wide edge guard on outbound sends.",
    )
    parser.add_argument(
        "--tracked-outbound",
        type=int,
        default=0,
        help="Monthly outbound recipients with optional branded HTTPS open/click tracking enabled (+£0.50/$0.65/€0.60 per 1K).",
    )
    parser.add_argument(
        "--currency",
        default="USD",
        help="AgentMailbox billing currency: USD, GBP, or EUR (default: USD).",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    args = parser.parse_args(argv)

    try:
        profile = WorkloadProfile(
            outbound=args.outbound,
            inbound=args.inbound,
            inboxes=args.inboxes,
            domains=args.domains,
            deep_checks=args.deep_checks,
            domain_guard=args.domain_guard,
            currency=_parse_currency(args.currency),
            tracked_outbound=args.tracked_outbound,
        )
        report = build_cost_report(profile)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
