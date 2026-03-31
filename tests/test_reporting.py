import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.config import Config
from core.crawler import Endpoint
from modules.base import Finding, Severity
from reporting.report_builder import ReportBuilder


def build_config(output_path: str) -> Config:
    return Config(
        SimpleNamespace(
            target="https://example.com",
            depth=1,
            threads=2,
            delay=0.0,
            timeout=5,
            output=output_path,
            format="both",
            verbose=False,
            modules=["all"],
            cookies=None,
            headers=None,
            max_urls=10,
            subdomains=False,
            insecure=False,
        )
    )


class ReportBuilderTests(unittest.TestCase):
    def test_html_report_escapes_payload_content(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = str(Path(tmpdir) / "report")
            config = build_config(output_path)
            findings = [
                Finding(
                    vuln_type="XSS (Reflected)",
                    severity=Severity.HIGH,
                    url="https://example.com/search",
                    parameter="q",
                    payload='<script>alert("x")</script>',
                    evidence='<script>alert("x")</script>',
                    request='GET /search?q=<script>alert("x")</script>',
                    response_snippet='<script>alert("x")</script>',
                    remediation="Escape output",
                    cvss_score=6.1,
                )
            ]
            endpoints = [Endpoint(url="https://example.com/search", method="GET")]
            builder = ReportBuilder(config, findings, endpoints=endpoints, crawl_stats={"pages_crawled": 1})
            builder.build()

            html_report = Path(f"{output_path}.html").read_text(encoding="utf-8")
            json_report = Path(f"{output_path}.json").read_text(encoding="utf-8")

            self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", html_report)
            self.assertIn('"total_findings": 1', json_report)
