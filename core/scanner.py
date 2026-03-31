import asyncio

from core.config import Config
from core.crawler import Crawler
from modules.idor import IDORScanner
from modules.sqli import SQLiScanner
from modules.ssrf import SSRFScanner
from modules.xss import XSSScanner
from reporting.report_builder import ReportBuilder


MODULE_MAP = {
    "xss": XSSScanner,
    "sqli": SQLiScanner,
    "ssrf": SSRFScanner,
    "idor": IDORScanner,
}


class Scanner:
    """
    Orchestrates the full scan pipeline:
        1. Crawl the target and build an attack surface
        2. Run each enabled module against every endpoint
        3. Collect findings and generate a report
    """

    def __init__(self, config: Config, logger):
        self.config = config
        self.logger = logger
        self.findings = []
        self.endpoints = []
        self.crawl_stats = {}

    async def run(self):
        self.logger.info("Phase 1/3 - Crawling target...")
        crawler = Crawler(self.config, self.logger)
        self.endpoints = await crawler.crawl()
        self.crawl_stats = crawler.stats
        self.logger.info("  -> %s endpoints discovered", len(self.endpoints))

        if self.crawl_stats.get("max_urls_reached"):
            self.logger.warning(
                "  -> Crawl limit reached (%s URLs). Increase --max-urls for broader coverage.",
                self.config.max_urls,
            )

        self.logger.info("Phase 2/3 - Running attack modules...")
        tasks = []
        for module_name in self.config.modules:
            module_class = MODULE_MAP[module_name]
            module = module_class(self.config, self.logger)
            tasks.append(module.run(self.endpoints))

        results = await asyncio.gather(*tasks)
        for module_findings in results:
            self.findings.extend(module_findings)

        severity_summary = self._count_severities()
        self.logger.info("  -> %s finding(s) detected", len(self.findings))
        if severity_summary:
            summary_text = ", ".join(
                f"{severity.upper()}={count}" for severity, count in severity_summary.items() if count
            )
            self.logger.info("  -> Severity summary: %s", summary_text)

        self.logger.info("Phase 3/3 - Generating report...")
        builder = ReportBuilder(
            self.config,
            self.findings,
            endpoints=self.endpoints,
            crawl_stats=self.crawl_stats,
        )
        generated_paths = builder.build()
        for path in generated_paths:
            self.logger.info("  -> Report saved to: %s", path)

    def _count_severities(self) -> dict[str, int]:
        counts = {}
        for finding in self.findings:
            severity = finding.severity.value
            counts[severity] = counts.get(severity, 0) + 1
        return counts
