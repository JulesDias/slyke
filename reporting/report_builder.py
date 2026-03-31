import json
from datetime import datetime
from html import escape
from pathlib import Path


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#475569",
}


class ReportBuilder:
    """Builds HTML and/or JSON reports from findings and crawl metadata."""

    def __init__(self, config, findings: list, endpoints: list | None = None, crawl_stats: dict | None = None):
        self.config = config
        self.findings = sorted(findings, key=lambda finding: SEVERITY_ORDER.get(finding.severity.value, 99))
        self.endpoints = endpoints or []
        self.crawl_stats = crawl_stats or {}
        self.timestamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    def build(self) -> list[str]:
        generated_paths = []
        if self.config.format in {"html", "both"}:
            generated_paths.append(self._write_html())
        if self.config.format in {"json", "both"}:
            generated_paths.append(self._write_json())
        return generated_paths

    def _write_json(self) -> str:
        path = f"{self.config.output}.json"
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        data = {
            "tool": "Slyke",
            "target": self.config.target,
            "timestamp": self.timestamp,
            "scan_config": {
                "modules": self.config.modules,
                "depth": self.config.depth,
                "threads": self.config.threads,
                "delay": self.config.delay,
                "timeout": self.config.timeout,
                "max_urls": self.config.max_urls,
                "allow_subdomains": self.config.allow_subdomains,
                "verify_ssl": self.config.verify_ssl,
            },
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": self._severity_counts(),
                "finding_types": self._finding_type_counts(),
                "attack_surface": self._attack_surface_summary(),
            },
            "findings": [self._finding_to_dict(finding) for finding in self.findings],
            "endpoints": [self._endpoint_to_dict(endpoint) for endpoint in self.endpoints],
        }
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def _write_html(self) -> str:
        path = f"{self.config.output}.html"
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(self._render_html(), encoding="utf-8")
        return path

    def _render_html(self) -> str:
        severity_cards = self._render_severity_cards()
        findings_html = "\n".join(self._render_finding(finding) for finding in self.findings)
        endpoint_rows = "\n".join(self._render_endpoint_row(endpoint) for endpoint in self.endpoints[:25])
        finding_hint = self._manual_review_hint()
        attack_surface = self._attack_surface_summary()

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Slyke Report - {escape(self.config.target)}</title>
<style>
  :root {{
    --bg: #f4efe6;
    --panel: rgba(255, 252, 247, 0.92);
    --text: #172033;
    --muted: #5f6b7a;
    --line: rgba(23, 32, 51, 0.12);
    --accent: #0f766e;
    --shadow: 0 24px 80px rgba(23, 32, 51, 0.14);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
    color: var(--text);
    background:
      radial-gradient(circle at top left, rgba(15, 118, 110, 0.18), transparent 30%),
      radial-gradient(circle at top right, rgba(191, 90, 36, 0.18), transparent 28%),
      linear-gradient(180deg, #f8f4ec 0%, var(--bg) 100%);
  }}
  .page {{ max-width: 1200px; margin: 0 auto; padding: 32px 20px 56px; }}
  .hero {{
    background: linear-gradient(135deg, rgba(255,255,255,0.9), rgba(243, 247, 246, 0.86));
    border: 1px solid var(--line);
    border-radius: 24px;
    padding: 28px;
    box-shadow: var(--shadow);
  }}
  .eyebrow {{
    display: inline-flex;
    padding: 6px 12px;
    border-radius: 999px;
    background: rgba(15, 118, 110, 0.12);
    color: var(--accent);
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }}
  h1 {{ margin: 14px 0 10px; font-size: clamp(2rem, 4vw, 3.4rem); line-height: 1.02; }}
  p {{ line-height: 1.6; }}
  .muted {{ color: var(--muted); }}
  .grid {{
    display: grid;
    gap: 18px;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    margin-top: 24px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 18px;
    padding: 18px;
    backdrop-filter: blur(10px);
  }}
  .section {{
    margin-top: 24px;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 24px;
    padding: 24px;
    box-shadow: var(--shadow);
  }}
  .section h2 {{
    margin: 0 0 14px;
    font-size: 1.2rem;
  }}
  .metric {{
    font-size: 2rem;
    font-weight: 700;
    margin: 10px 0 4px;
  }}
  .chips {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 16px;
  }}
  .chip {{
    padding: 8px 12px;
    border-radius: 999px;
    border: 1px solid var(--line);
    background: rgba(255,255,255,0.75);
    font-size: 14px;
  }}
  .finding {{
    border: 1px solid var(--line);
    border-radius: 18px;
    overflow: hidden;
    margin-top: 16px;
    background: rgba(255,255,255,0.82);
  }}
  .finding-header {{
    padding: 16px 18px;
    display: flex;
    justify-content: space-between;
    gap: 12px;
    align-items: center;
  }}
  .finding-body {{
    padding: 18px;
    border-top: 1px solid var(--line);
  }}
  .badge {{
    display: inline-flex;
    align-items: center;
    border-radius: 999px;
    padding: 7px 11px;
    font-size: 12px;
    font-weight: 700;
    color: white;
    letter-spacing: 0.04em;
  }}
  .kv {{
    display: grid;
    gap: 12px;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  }}
  .kv strong {{
    display: block;
    margin-bottom: 4px;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
  }}
  pre {{
    margin: 0;
    padding: 14px;
    background: #0f172a;
    color: #e5eefc;
    border-radius: 14px;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
    font-size: 13px;
    line-height: 1.5;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
  }}
  th, td {{
    text-align: left;
    padding: 12px 10px;
    border-bottom: 1px solid var(--line);
    vertical-align: top;
  }}
  th {{
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.08em;
    font-size: 12px;
  }}
  code {{
    font-family: "IBM Plex Mono", "SFMono-Regular", monospace;
    font-size: 13px;
  }}
  .empty {{
    margin-top: 12px;
    padding: 16px;
    border-radius: 16px;
    background: rgba(15, 118, 110, 0.08);
    color: var(--accent);
  }}
  @media (max-width: 720px) {{
    .finding-header {{ flex-direction: column; align-items: flex-start; }}
    .page {{ padding: 20px 14px 40px; }}
    .section, .hero {{ padding: 20px; }}
  }}
</style>
</head>
<body>
<div class="page">
  <section class="hero">
    <span class="eyebrow">Slyke Security Report</span>
    <h1>{escape(self.config.target)}</h1>
    <p class="muted">
      Scan executed on {escape(self.timestamp)} with modules {escape(", ".join(self.config.modules))}.
      Coverage is limited to the discovered attack surface and heuristic checks should be manually validated.
    </p>
    <div class="grid">
      <div class="card">
        <div class="muted">Total findings</div>
        <div class="metric">{len(self.findings)}</div>
      </div>
      <div class="card">
        <div class="muted">Endpoints discovered</div>
        <div class="metric">{attack_surface["endpoints"]}</div>
      </div>
      <div class="card">
        <div class="muted">Forms discovered</div>
        <div class="metric">{attack_surface["forms"]}</div>
      </div>
      <div class="card">
        <div class="muted">Pages crawled</div>
        <div class="metric">{attack_surface["pages"]}</div>
      </div>
    </div>
    <div class="chips">
      <span class="chip">Depth: {self.config.depth}</span>
      <span class="chip">Concurrency: {self.config.threads}</span>
      <span class="chip">Timeout: {self.config.timeout}s</span>
      <span class="chip">Delay: {self.config.delay}s</span>
      <span class="chip">TLS verify: {"on" if self.config.verify_ssl else "off"}</span>
      <span class="chip">Max URLs: {self.config.max_urls}</span>
    </div>
  </section>

  <section class="section">
    <h2>Severity Snapshot</h2>
    <div class="grid">{severity_cards}</div>
  </section>

  <section class="section">
    <h2>Attack Surface</h2>
    <div class="chips">
      <span class="chip">Interesting headers: {escape(", ".join(self.crawl_stats.get("interesting_headers_seen", [])) or "none")}</span>
      <span class="chip">GET endpoints: {attack_surface["get_endpoints"]}</span>
      <span class="chip">POST endpoints: {attack_surface["post_endpoints"]}</span>
      <span class="chip">Parameterized endpoints: {attack_surface["parameterized"]}</span>
    </div>
    <div style="margin-top: 18px; overflow-x: auto;">
      <table>
        <thead>
          <tr>
            <th>Method</th>
            <th>URL</th>
            <th>Status</th>
            <th>Parameters</th>
            <th>Title</th>
          </tr>
        </thead>
        <tbody>
          {endpoint_rows or '<tr><td colspan="5" class="muted">No endpoints discovered.</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>

  <section class="section">
    <h2>Findings</h2>
    {finding_hint}
    {findings_html or '<div class="empty">No vulnerabilities were detected by the enabled heuristics.</div>'}
  </section>
</div>
</body>
</html>"""

    def _render_severity_cards(self) -> str:
        counts = self._severity_counts()
        cards = []
        for severity in ("critical", "high", "medium", "low", "info"):
            color = SEVERITY_COLORS[severity]
            cards.append(
                f"""
                <div class="card">
                  <div class="muted">{severity.upper()}</div>
                  <div class="metric" style="color:{color}">{counts.get(severity, 0)}</div>
                </div>
                """
            )
        return "".join(cards)

    def _render_finding(self, finding) -> str:
        color = SEVERITY_COLORS.get(finding.severity.value, "#475569")
        return f"""
<article class="finding">
  <div class="finding-header" style="background:{color}12; border-left: 6px solid {color};">
    <div>
      <strong>{escape(finding.vuln_type)}</strong>
      <div class="muted">{escape(finding.url)}</div>
    </div>
    <span class="badge" style="background:{color}">{escape(finding.severity.value.upper())}</span>
  </div>
  <div class="finding-body">
    <div class="kv">
      <div>
        <strong>Parameter</strong>
        <code>{escape(finding.parameter)}</code>
      </div>
      <div>
        <strong>CVSS</strong>
        <span>{finding.cvss_score}</span>
      </div>
      <div>
        <strong>Payload</strong>
        <code>{escape(finding.payload)}</code>
      </div>
      <div>
        <strong>Evidence</strong>
        <span>{escape(finding.evidence)}</span>
      </div>
    </div>
    <div style="margin-top: 16px;">
      <strong style="display:block; margin-bottom: 8px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-size: 12px;">Request</strong>
      <pre>{escape(finding.request)}</pre>
    </div>
    <div style="margin-top: 16px;">
      <strong style="display:block; margin-bottom: 8px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-size: 12px;">Response snippet</strong>
      <pre>{escape(finding.response_snippet)}</pre>
    </div>
    <div style="margin-top: 16px;">
      <strong style="display:block; margin-bottom: 6px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-size: 12px;">Remediation</strong>
      <p>{escape(finding.remediation)}</p>
    </div>
  </div>
</article>"""

    def _render_endpoint_row(self, endpoint) -> str:
        params = sorted(set(endpoint.params) | set(endpoint.data))
        return (
            "<tr>"
            f"<td><code>{escape(endpoint.method)}</code></td>"
            f"<td>{escape(endpoint.url)}</td>"
            f"<td>{endpoint.status_code or '-'}</td>"
            f"<td>{escape(', '.join(params) or '-')}</td>"
            f"<td>{escape(endpoint.page_title or '-')}</td>"
            "</tr>"
        )

    def _finding_to_dict(self, finding) -> dict:
        return {
            "type": finding.vuln_type,
            "severity": finding.severity.value,
            "url": finding.url,
            "parameter": finding.parameter,
            "payload": finding.payload,
            "evidence": finding.evidence,
            "request": finding.request,
            "response_snippet": finding.response_snippet,
            "remediation": finding.remediation,
            "cvss_score": finding.cvss_score,
        }

    def _endpoint_to_dict(self, endpoint) -> dict:
        return {
            "url": endpoint.url,
            "method": endpoint.method,
            "status_code": endpoint.status_code,
            "content_type": endpoint.content_type,
            "page_title": endpoint.page_title,
            "source_url": endpoint.source_url,
            "params": endpoint.params,
            "data": endpoint.data,
            "headers": endpoint.headers,
            "forms": endpoint.forms,
        }

    def _severity_counts(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITY_COLORS}
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return counts

    def _finding_type_counts(self) -> dict[str, int]:
        counts = {}
        for finding in self.findings:
            counts[finding.vuln_type] = counts.get(finding.vuln_type, 0) + 1
        return counts

    def _attack_surface_summary(self) -> dict[str, int]:
        get_endpoints = sum(1 for endpoint in self.endpoints if endpoint.method == "GET")
        post_endpoints = sum(1 for endpoint in self.endpoints if endpoint.method == "POST")
        parameterized = sum(1 for endpoint in self.endpoints if endpoint.params or endpoint.data)
        return {
            "pages": int(self.crawl_stats.get("pages_crawled", 0)),
            "forms": int(self.crawl_stats.get("forms_discovered", 0)),
            "endpoints": len(self.endpoints),
            "get_endpoints": get_endpoints,
            "post_endpoints": post_endpoints,
            "parameterized": parameterized,
        }

    def _manual_review_hint(self) -> str:
        heuristic_types = ("IDOR", "SSRF", "Time-based")
        if any(any(tag in finding.vuln_type for tag in heuristic_types) for finding in self.findings):
            return (
                '<div class="empty">Some findings are heuristic by nature. '
                "Validate them manually before treating them as confirmed vulnerabilities.</div>"
            )
        return ""
