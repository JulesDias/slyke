# Slyke

Slyke is an asynchronous web vulnerability scanner for authorized security testing. It focuses on attack-surface discovery first, then runs a set of heuristic modules against discovered pages and forms.

## What is included

- Async crawler with scope control, URL normalization, crawl limits, and form discovery
- Detection modules for reflected XSS, SQL injection, SSRF, and potential IDOR
- HTML and JSON reporting with attack-surface inventory and severity summaries
- Safer defaults for scanning, including non-destructive SQLi payloads
- Built-in `unittest` coverage for config parsing, crawler behavior, reporting, and key module helpers

## Installation

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 slyke.py http://localhost:3000
python3 slyke.py https://target.local --modules xss sqli --depth 3 --format both
python3 slyke.py https://target.local --cookies "session=abc123" --headers '{"Authorization":"Bearer token"}'
```

## Useful options

- `--max-urls`: hard limit for crawl breadth
- `--subdomains`: extend scope to subdomains of the target host
- `--insecure`: disable TLS certificate verification for lab targets
- `--depth`: set crawl depth
- `--threads`: control concurrent requests
- `--delay`: add a pause between requests

## Reports

Slyke can generate:

- `report.html`: human-friendly review with summaries and endpoint inventory
- `report.json`: structured output for automation or pipeline ingestion

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## Notes

- This scanner uses heuristics. Findings such as IDOR, SSRF, and time-based SQLi require manual validation.
- Scan only systems you own or are explicitly authorized to test.
