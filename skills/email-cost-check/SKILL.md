---
name: email-cost-check
description: Compare monthly email infrastructure costs across AgentMailbox, AgentMail.to, Postmark, Resend, SendGrid, and optional ZeroBounce deep verification using exact Decimal math in USD, GBP, or EUR.
---

# Email cost check

Estimate and compare monthly email costs for an agent workload before choosing or switching providers. This skill uses exact `Decimal` math from published rate cards and flags scope differences so comparisons stay apples to apples.

## Steps

1. Collect the team's monthly workload numbers. Check billing configs, usage logs, or metrics if the user asks, or ask for these values directly:
   - `--outbound`: monthly outbound recipients (`To + CC + BCC`).
   - `--inbound`: monthly inbound emails received by agent mailboxes.
   - `--mailboxes` (or `--inboxes`): number of distinct agent mailboxes.
   - `--domains`: number of custom sending domains.
   - `--deep-checks`: optional monthly deep recipient checks before high-stakes first-contact sends (default `0`).
   - `--domain-guard`: include passive domain-wide BounceShield Auto edge guard on outbound sends (optional flag).
   - `--tracked-outbound`: optional monthly outbound recipients with branded HTTPS open/click tracking enabled (`+£0.50 / +$0.65 / +€0.60` per 1,000 tracked recipients above the 20/day free subdomain allowance).
   - `--currency`: `USD`, `GBP`, or `EUR` (default `USD`).

2. Resolve `<skill-dir>` to the installed directory containing this `SKILL.md` file. Never run a script from the audited repository's working directory. Run the estimator script from `<skill-dir>`:

```sh
python3 "<skill-dir>/scripts/estimate_cost.py" \
  --outbound 10000 \
  --inbound 10000 \
  --mailboxes 25 \
  --domains 1 \
  --currency USD
```

Add `--domain-guard` or `--deep-checks <N>` when relevant. Pass `--json` to inspect exact string-formatted `Decimal` figures.

3. Explain the comparison table clearly and state every scope caveat:
   - **AgentMailbox** rates match [agentmailbox.to/pricing.json](https://agentmailbox.to/pricing.json) (schema `2026-12`): zero base fee, 20 outbound and 20 inbound emails free per day per organization (600 outbound and 600 inbound in a 30-day month), 1 free `*.agentmailbox.to` subdomain with up to 5 user mailboxes and out-of-the-box branded HTTPS open/click tracking included inside the free daily allowance, unlimited free BounceShield Basic (`deep=false`), and inbound ClamAV attachment quarantine included. Custom domains require pay-as-you-go billing on file with a zero monthly base fee, and optional custom-domain branded HTTPS tracking (`https://track.<yourdomain.com>`) is metered at +£0.50 / +$0.65 / +€0.60 per 1,000 tracked recipients ($0 when disabled or when `track_opens=false, track_clicks=false` is passed per message).
   - **AgentMail.to** provides two-way agent mailboxes with USD list tiers checked December 2026: Free up to 3 inboxes, 3,000 messages, and 1 domain; Developer $20/mo (10 inboxes, 10,000 messages, 10 domains) plus $1 per extra inbox, $2 per extra 1,000 messages rounded up, and $2 per extra domain; Startup $200/mo (150 inboxes, 150 domains, subject to daily and burst rate limits rather than a separate monthly cap) plus $1 per extra inbox and $2 per extra domain. The script chooses the cheaper paid plan and notes when total volume exceeds 150,000 messages per month so callers check Startup burst limits.
   - **Postmark** and **SendGrid** are tagged `outbound-only`. Their figures exclude mailbox hosting, inbound threading storage, and inbound antivirus scanning.
   - **Resend** is tagged `outbound-only` using Free (<=3k/mo), Pro ($20/mo <=50k, $35/mo <=100k), and Scale ($90/mo) base list tiers (current Resend pricing also lists up to 3 domains on Free and an optional $20/mo +100-domain add-on on Pro). The row models Resend base outbound list tiers only; ClamAV attachment quarantine and OAuth 2.1 M2M scopes are not modeled.
   - **ZeroBounce** appears only when `--deep-checks > 0` and uses volume-based pay-as-you-go verification packs (for example $39 for 2,000 credits at $19.50/1k, $69 for 5,000 credits at $13.80/1k, and lower unit rates at larger volumes; the script models an $18 to $20 per 1,000 small-pack estimate) compared with AgentMailbox BounceShield Advanced ($15/1k USD, £12/1k GBP, €14/1k EUR).
   - When `--currency` is `GBP` or `EUR`, AgentMailbox is billed natively in that currency while competitor rows stay labeled in `USD` list prices so no synthetic exchange rate distorts the numbers.

4. Summarize the cost driver for the user's specific profile. Point out when staying on the current provider is cheaper (for example, low-volume outbound-only mail under Resend's 3,000/month free tier) and when pay-as-you-go per-message billing beats fixed inbox tiers.
