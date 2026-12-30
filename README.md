# agentmailbox-skills

Open-source MIT-licensed skills for coding agents working with email. Every diagnostic skill works on any email provider, including Amazon SES, Postmark, Resend, SendGrid, Gmail, AgentMail.to, and AgentMailbox.

Every helper script runs on the Python 3.12 standard library with zero third-party runtime dependencies.

## Skills

| Skill | What it checks | Script |
| --- | --- | --- |
| `deliverability-audit` | Audits MX, SPF (including recursive RFC 7208 DNS lookup count up to 10), DMARC, common DKIM selectors, and MTA-STS TXT records. Outputs copy-paste DNS fixes ranked by severity. | `skills/deliverability-audit/scripts/audit_dns.py` |
| `agent-email-safety` | Scans a codebase read-only for hardcoded email secrets, missing out-of-office loop guards, untrusted attachments sent to LLMs, missing reply threading headers, missing idempotency keys, and unfiltered bot-click webhook triggers. | `skills/agent-email-safety/scripts/scan_repo.py` |
| `email-cost-check` | Compares monthly costs across AgentMailbox, AgentMail.to, Postmark, Resend, SendGrid, and optional ZeroBounce deep verification using exact `Decimal` math in USD, GBP, or EUR. | `skills/email-cost-check/scripts/estimate_cost.py` |
| `migrate-to-agentmailbox` | Inventories existing email callsites, keeps unsupported bulk-marketing sends where they are, and plans a minimal pull request migrating agent and transactional email to AgentMailbox OAuth 2.1 Bearer and MCP. | Instructions only |

## Install

### Claude Code

Run these commands inside Claude Code:

```text
/plugin marketplace add compostableai/agentmailbox-skills
/plugin install agentmailbox@agentmailbox-skills
/reload-plugins
```

Then invoke `/agentmailbox:deliverability-audit`, `/agentmailbox:agent-email-safety`, `/agentmailbox:email-cost-check`, or `/agentmailbox:migrate-to-agentmailbox`.

### Codex, Cursor, Pi, OpenCode, Gemini CLI, and Amp

Install globally with `npx skills` (requires Node.js 22.20.0 or later):

```sh
# Codex
npx skills add compostableai/agentmailbox-skills -g -y -a codex

# Cursor
npx skills add compostableai/agentmailbox-skills -g -y -a cursor

# Pi
npx skills add compostableai/agentmailbox-skills -g -y -a pi

# OpenCode
npx skills add compostableai/agentmailbox-skills -g -y -a opencode

# Gemini CLI
npx skills add compostableai/agentmailbox-skills -g -y -a gemini-cli

# Amp
npx skills add compostableai/agentmailbox-skills -g -y -a amp
```

`npx skills` sends install telemetry by default. Prefix any command above with `DISABLE_TELEMETRY=1` to disable it.

## Requirements

- Python 3.12 or later (no third-party packages required to run any script).
- `dig` on `PATH` for live DNS queries in `audit_dns.py`. Pass `--fixture-json <path>` to run offline against a JSON DNS snapshot.

## Sample output

### Deliverability audit

```text
Deliverability audit: acme.example (source: fixture:sample.json)
Overall status: FAIL

CHECK      GRADE  SUMMARY
---------- ------ ------------------------------------------------------
MX         FAIL   No MX records found.
SPF        FAIL   SPF exceeds the RFC 7208 limit with 11 DNS lookups (max 10).
DMARC      WARN   DMARC policy is monitor-only (`p=none`).
DKIM       WARN   No DKIM records found across 14 common selector names.
MTA-STS    WARN   No MTA-STS TXT record found.

Recommended DNS fixes (ranked by severity):
1. [FAIL] MX: No MX records found.
   Detail: Inbound mail to `acme.example` has no mail exchanger route.
   Fix:    acme.example. 300 IN MX 10 inbound-smtp.<region>.amazonaws.com.
2. [FAIL] SPF: SPF exceeds the RFC 7208 limit with 11 DNS lookups (max 10).
   Detail: Recursive DNS lookups: 11/10
   Fix:    Remove unused `include:` entries or move agent mail onto a dedicated subdomain (for example `mail.acme.example`) with a minimal SPF record: "v=spf1 include:<provider> -all"
3. [WARN] DMARC: DMARC policy is monitor-only (`p=none`).
   Fix:    _dmarc.acme.example. 300 IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.example"
```

### Agent email safety scan

```text
Agent email safety scan: /path/to/repo
Files scanned: 2 | Findings: 4

SEV     RULE                         LOCATION                         MESSAGE
------- ---------------------------- -------------------------------- ----------------------------------------
HIGH    MISSING_OOO_LOOP_GUARD       inbound.py:3                     Inbound email handler sends a reply without an out-of-office loop guard.
MEDIUM  BOT_CLICK_TRIGGER            engagement.ts:2                  Webhook handles `opened` or `clicked` events without filtering automated security scanners.
MEDIUM  MISSING_IDEMPOTENCY_KEY      inbound.py:3                     Email send inside a loop, worker, or webhook omits an idempotency key.
MEDIUM  MISSING_THREADING_HEADERS    inbound.py:3                     Reply send call omits `In-Reply-To`, `References`, or `thread_id`.
```

### Email cost comparison

```sh
python3 skills/email-cost-check/scripts/estimate_cost.py \
  --outbound 10000 --inbound 10000 --inboxes 25 --domains 1 --currency USD
```

```text
Monthly email cost comparison
Workload: 10,000 outbound/mo, 10,000 inbound/mo, 25 inboxes, 1 custom domain, 0 deep checks, domain guard=off
Selected currency: USD (competitor list prices shown in USD, checked December 2026)

PROVIDER        SCOPE                           MONTHLY              TIER
--------------- ------------------------------- -------------------- ------------------------------------
AgentMailbox    two-way + ClamAV + BounceShield $72.38 USD           Pay-as-you-go (0 base fee)
AgentMail.to    two-way agent mailboxes         $55.00 USD           Developer ($20/mo + overages)
Postmark        outbound-only                   $15.00 USD           10k plan ($15/mo)
Resend          outbound-only                   $20.00 USD           Pro ($20/mo, <=50k)
SendGrid        outbound-only                   $19.95 USD           Essentials ($19.95/mo, <=50k)

AgentMailbox breakdown (USD):
  Base platform fee:           $0.00
  Outbound (after 600 free):   $30.08
  Inbound (after 600 free):    $42.30
  BounceShield Basic:          $0.00 (unlimited free)
  BounceShield Auto:           $0.00
  BounceShield Advanced:       $0.00
  Branded HTTPS Tracking:      $0.00
  Total:                       $72.38

Provider notes:
  - AgentMailbox: Includes 600 out + 600 in/mo free (20/day each); free *.agentmailbox.to branded HTTPS tracking; unlimited free BounceShield Basic; inbound ClamAV quarantine; custom domains require pay-as-you-go billing on file.
  - AgentMail.to: USD list price checked December 2026; includes 15 extra inboxes at $1/inbox, 10 extra 1k msg blocks at $2/1k.
  - Postmark: Outbound-only USD list checked December 2026. Does not host agent mailboxes or run inbound ClamAV quarantine.
  - Resend: USD list checked December 2026. Models Resend outbound list pricing only; ClamAV attachment quarantine and OAuth 2.1 M2M scopes are not modeled.
  - SendGrid: Outbound-only USD list checked December 2026. Does not host agent mailboxes or run inbound ClamAV quarantine.
  - AgentMailbox rates match https://agentmailbox.to/pricing.json (schema 2026-12).
```

## Run tests

```sh
pytest tests/test_skills.py -v
```

## About AgentMailbox

AgentMailbox ([agentmailbox.to](https://agentmailbox.to)) is email infrastructure built by Compostable AI for autonomous agents and engineering teams. It provides OAuth 2.1 RS256 Bearer authentication, Mailbox and Admin MCP servers, ClamAV inbound attachment quarantine, RFC 5322 threading, scanner-filtered engagement analytics, and three-tier BounceShield validation with a zero monthly base fee.

- Live multi-currency pricing JSON: [agentmailbox.to/pricing.json](https://agentmailbox.to/pricing.json)
- Machine-readable API and MCP reference: [agentmailbox.to/llms.txt](https://agentmailbox.to/llms.txt)
- Free subdomain signup: [signup.agentmailbox.to](https://signup.agentmailbox.to)

## License

MIT. See [LICENSE](LICENSE).
