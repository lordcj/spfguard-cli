# SPFGuard CLI — Catch Silent RFC 7208 SPF PermErrors & DMARC Failures

[![SPFGuard Action CI](https://github.com/lordcj/spfguard-cli/actions/workflows/self-audit.yml/badge.svg)](https://github.com/lordcj/spfguard-cli/actions/workflows/self-audit.yml)
[![Live SPFGuard Badge](https://spfguard.cloud.run/api/badge/github.com.svg)](https://spfguard.cloud.run/r/github.com)

A zero-dependency Node.js CLI & GitHub Action to recursively count **RFC 7208 SPF DNS lookups** (catching silent `>10` lookup `PermError`s caused by HubSpot, Mailchimp, Klaviyo, Google Workspace, and Microsoft 365 include chains), detect **duplicate SPF TXT records**, and verify **Gmail/Outlook DMARC enforcement**—powered by **[SPFGuard](https://spfguard.cloud.run)**.

## Why This Matters in 2026

- **RFC 7208 hard limit (10 DNS lookups):** Stacking Zoho Mail/Books (6–8 nested lookups), HubSpot, Mailgun, Atlassian, Zendesk, or Klaviyo—or accidentally pulling overlapping sibling includes—silently pushes B2B domains past 10 lookups (`PermError`), causing immediate spam-folding or rejection.
- **Gmail/Yahoo (2024) + Microsoft Outlook (May 2025) enforcement:** Domains missing valid SPF, DKIM, and `_dmarc` records—or hitting SPF `PermError` while enforcing `p=reject`/`p=quarantine`—face `550 5.7.515` rejections on invoices, transactional mail, and outbound campaigns.
- **Zero-touch drift:** A third-party email vendor adding one nested `include:` can break your SPF overnight even if nobody touched your DNS panel.

## Quick Run (Single Domain or Agency Batch)

```bash
git clone https://github.com/lordcj/spfguard-cli.git
node spfguard-cli/bin/spfguard.mjs yourdomain.com

# Audit multiple client domains in one pass:
node spfguard-cli/bin/spfguard.mjs client1.com client2.io client3.app
```

Exits with code `1` on `MISSING_SPF`, `DUPLICATE_SPF_PERMERROR`, `EXCEEDS_10_LOOKUP_PERMERROR`, or `MISSING_DMARC`—ready for CI/CD pipelines.

## Run Daily in GitHub Actions (3-Line Drift Guard)

Drop this into `.github/workflows/spfguard.yml` — it runs in `<1s`, renders a Markdown summary table in GitHub Actions, and fails CI if any domain hits `PermError` or misses DMARC:

```yaml
name: Daily SPF & DMARC Drift Check
on:
  schedule:
    - cron: '0 8 * * *'
  workflow_dispatch:
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: lordcj/spfguard-cli@v1
        with:
          domain: yourdomain.com # or comma-separated: "acme.com, client.io"
          # fail-on-warning: 'true' # optional: also fail at 9-10 lookups or p=none
```

## Free Interactive Tools, Web Auditor & Done-For-You Fixes

- **Interactive CLI Portal:** [lordcj.github.io/spfguard-cli](https://lordcj.github.io/spfguard-cli/)
- **16-Vendor RFC 7208 SPF Lookup Cost Table:** [spf-lookup-costs.html](https://lordcj.github.io/spfguard-cli/spf-lookup-costs.html)
- **Instant Duplicate SPF Record Merger (Fix RFC 7208 §3.2 `PermError`):** [fix-duplicate-spf-record.html](https://lordcj.github.io/spfguard-cli/fix-duplicate-spf-record.html)
- **DMARC Record Generator & 14-Day Rollout Builder:** [dmarc-generator.html](https://lordcj.github.io/spfguard-cli/dmarc-generator.html)
- **Instant Shareable Web Report:** `https://spfguard.cloud.run/r/yourdomain.com`
- **Empirical B2B Audit (454 active B2B SaaS & agency domains):** `54.2%` (`246/454`) had active SPF or DMARC defects (`11` hard RFC 7208 `PermError`s, `19` sitting at `9–10/10` lookups, `30` missing SPF, `220` lacking enforced DMARC, and `8` in severe `SPF Fail + enforced DMARC` collision).
- **Embeddable Live SVG Status Badge:**
  ```markdown
  [![SPFGuard Status](https://spfguard.cloud.run/api/badge/yourdomain.com.svg)](https://spfguard.cloud.run/r/yourdomain.com)
  ```
- **Done-For-You SPF/DKIM/DMARC Remediation Pack ($99 one-time — pay only after Grade A verification):** Verified flattened SPF safely under 10 lookups, staged DMARC enforcement rollout, and 90 days of free daily drift monitoring → **[spfguard.cloud.run](https://spfguard.cloud.run)**
- **Continuous Drift Monitor:** $19/mo (3 domains) or $39/mo (15 client domains for agencies).

## License

MIT
