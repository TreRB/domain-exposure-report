# valtik-domain-exposure-report

Generate a client-ready **PDF Exposure Report** for a single domain.

Wraps the [Have I Been Pwned](https://haveibeenpwned.com/API/v3) domain-search
API plus optional stealer-log / combo-list plugins into a branded, paginated,
client-deliverable PDF. Designed for MSPs and security consultancies who resell
dark-web monitoring and need a report their customer can actually read.

> **Honest scope:** This tool does **not** find new breaches. It aggregates
> existing disclosed data from HIBP plus optional stealer-log / combo-list
> providers you bring yourself, and turns it into a consultant-grade PDF.

## Why this exists

- HIBP's `/domainsearch` endpoint returns raw JSON — not a client-ready report.
- 1Password's breach report is gated behind their app.
- SpyCloud, Kaseya Dark Web ID, and Flare are paid + MSP-gated.
- There is no open-source CLI that takes `--domain` + `--api-key` and produces
  a brandable PDF with an executive summary, detailed findings, and remediation
  recommendations.

## Features

- Executive summary with big-number callouts and cost-of-inaction signal.
- Per-breach detailed findings with masked sample accounts, data classes, and
  risk reasoning.
- Paste-site section (when fixture / paste data is supplied).
- Optional stealer-log plugin (bring your own provider URL).
- Optional combo-list plugin (bring your own provider URL).
- Prioritized recommendations (Critical / High / Medium / Low).
- Appendix with methodology, data sources, limitations, glossary.
- Cover page with logo + "Prepared for" line + confidentiality footer.
- Works against a JSON fixture for demos without a paid HIBP key.
- `--format pdf` (default) or `--format html`.
- `--json` dump for archival and downstream tooling.

## Install

WeasyPrint requires native libs (`libpango`, `libgdk-pixbuf`, `libffi`). On
Debian/Ubuntu/Kali:

```bash
sudo apt install libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b \
                 libffi-dev libjpeg-dev shared-mime-info
```

Then install the package:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

```bash
exposure-report --domain example.com \
    --hibp-key "$HIBP_KEY" \
    --output ./reports/example-2026-04-20.pdf \
    --brand-name "Valtik Studios" \
    --brand-logo ./logo.png \
    --client-name "Acme Dental"
```

### Demo without an HIBP key

```bash
exposure-report --domain valtikstudios.com \
    --fixture tests/fixtures/mock-hibp-response.json \
    --client-name "Acme Dental" \
    --output ./valtikstudios-demo.pdf
```

### All flags

```
--domain <d>              Target domain (required)
--hibp-key <k>            HIBP v3 API key (env: HIBP_KEY)
--output <path>           Output path (default: ./exposure-report-<domain>-<date>.pdf)
--brand-name <s>          Branding (default: "Valtik Studios")
--brand-logo <path>       Optional logo (PNG/JPG)
--client-name <s>         Client name for the "Prepared for" line
--json <path>             Also dump raw data as JSON
--days-back <n>           Only include breaches newer than N days (0 = all)
--fresh-window <n>        Executive-summary "fresh" window (default: 90)
--stealer-api <url>       Optional stealer-log provider URL
--stealer-key <key>       Stealer-log bearer key (env: STEALER_KEY)
--combo-api <url>         Optional combo-list provider URL
--combo-key <key>         Combo-list bearer key (env: COMBO_KEY)
--fixture <path>          Load data from JSON fixture instead of HIBP
--format {pdf,html}       Output format (default: pdf)
--dry-run                 Fetch but do not render
--verbose                 Verbose progress on stderr
--version                 Show version and exit
--help                    Show help and exit
```

## Plugin contracts

### Stealer-log provider

Called as `GET <api_url>?domain=<domain>` with optional `Authorization: Bearer <key>`.
Expected response:

```json
{
    "credentials": 12,
    "session_cookies": 3,
    "unique_endpoints": 5,
    "records": [
        {
            "endpoint": "https://login.example.com",
            "username": "alice@example.com",
            "infection_date": "2026-03-01",
            "malware_family": "RedLine",
            "has_session": true
        }
    ]
}
```

### Combo-list provider

Called the same way. Expected response:

```json
{
    "lists": 4,
    "freshest": "2026-03-29",
    "records": [
        {"list": "Collection#1-2026", "seen": "2026-03-29", "accounts": 42}
    ]
}
```

## Risk scoring

Per breach:

| Condition | Risk |
|---|---|
| Passwords, SSN, CC, DOB, or session tokens exposed | **High** |
| HIBP sensitivity flag set | bumped toward High |
| Breach < 180 days old | **High** (credentials likely still valid) |
| Breach < 720 days, or PII classes only | **Medium** |
| Email-only, old, or spam-list only | **Low** |

The executive summary rolls per-breach risk into an overall **cost of inaction**
(Low / Medium / High) based on count of fresh breaches, session tokens, and
high-risk breaches.

## MSP pricing guidance

If you resell this as part of a monitoring retainer, suggested packaging:

| Package | Price / mo | What you ship |
|---|---|---|
| A — Exposure Report | **$149** | Monthly PDF exposure report, HIBP-based |
| B — Exposure + Stealer | **$299** | A + stealer-log telemetry |
| C — Managed Remediation | **$599** | B + quarterly call, remediation tickets |

The deliverable in Package A is the PDF this tool generates. That is the
product. Charge accordingly.

## Honest limitations

- HIBP exposes only breaches disclosed to Troy Hunt. Undisclosed breaches
  are invisible.
- HIBP domain search requires domain ownership verification and a paid
  subscription (`Pwned 1` at $3.95/mo or higher).
- Paste-site queries are per-email and rate-limited; the CLI does not walk
  every alias to avoid hammering the API — supply paste data via fixture if
  you need it in the report.
- Stealer-log and combo-list coverage depends on the provider you bring.

## Development

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT. See [LICENSE](./LICENSE).
