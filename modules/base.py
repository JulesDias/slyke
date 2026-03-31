import asyncio
import time
from dataclasses import dataclass
from enum import Enum
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import aiohttp


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(slots=True)
class Finding:
    """A single confirmed vulnerability finding."""

    vuln_type: str
    severity: Severity
    url: str
    parameter: str
    payload: str
    evidence: str
    request: str
    response_snippet: str
    remediation: str = ""
    cvss_score: float = 0.0


@dataclass(slots=True)
class HTTPResult:
    """Normalized HTTP response data returned by request helpers."""

    status: int
    url: str
    body: str
    headers: dict[str, str]
    elapsed: float


class BaseModule:
    """
    Abstract base class for all vulnerability modules.
    Handles session management, rate limiting, and request logic.
    Subclasses implement `_check_endpoint()`.
    """

    NAME = "base"
    SEVERITY = Severity.INFO

    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        self.findings: list[Finding] = []
        self._session = None
        self._request_limiter = asyncio.Semaphore(self.config.threads)
        self._finding_keys: set[tuple] = set()

    async def run(self, endpoints: list) -> list[Finding]:
        connector = aiohttp.TCPConnector(limit=self.config.threads, ssl=self.config.verify_ssl)
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            cookies=self.config.cookies,
            headers=self.config.headers,
        ) as session:
            self._session = session
            tasks = [self._check_endpoint(endpoint) for endpoint in endpoints]
            if tasks:
                await asyncio.gather(*tasks)

        self.logger.info("  [%s] %s finding(s)", self.NAME.upper(), len(self.findings))
        return self.findings

    async def _check_endpoint(self, endpoint):
        raise NotImplementedError

    async def _send(
        self,
        url: str,
        method: str = "GET",
        params: dict | None = None,
        data: dict | None = None,
        headers: dict | None = None,
    ) -> HTTPResult | None:
        await asyncio.sleep(self.config.delay)
        async with self._request_limiter:
            try:
                start = time.monotonic()
                async with self._session.request(
                    method,
                    url,
                    params=params,
                    data=data,
                    headers=headers,
                    allow_redirects=True,
                ) as response:
                    body = await response.text(errors="ignore")
                    elapsed = time.monotonic() - start
                    return HTTPResult(
                        status=response.status,
                        url=str(response.url),
                        body=body,
                        headers=dict(response.headers),
                        elapsed=elapsed,
                    )
            except Exception as exc:
                self.logger.debug("Request failed %s: %s", url, exc)
                return None

    async def _send_endpoint(
        self,
        endpoint,
        params: dict | None = None,
        data: dict | None = None,
        url: str | None = None,
        headers: dict | None = None,
    ) -> HTTPResult | None:
        request_url = url or endpoint.url
        request_params = params if endpoint.method == "GET" else None
        request_data = data if endpoint.method == "POST" else None
        if endpoint.method == "POST" and endpoint.params:
            request_url = self._append_query_params(request_url, endpoint.params)

        return await self._send(
            url=request_url,
            method=endpoint.method,
            params=request_params,
            data=request_data,
            headers=headers,
        )

    def _append_query_params(self, url: str, params: dict[str, str]) -> str:
        if not params:
            return url
        parsed = urlparse(url)
        merged = dict(parse_qsl(parsed.query, keep_blank_values=True))
        merged.update(params)
        query = urlencode(merged, doseq=False)
        return urlunparse(parsed._replace(query=query))

    def _extract_context(self, body: str, marker: str, window: int = 120) -> str:
        idx = body.find(marker)
        if idx == -1:
            return body[:window * 2]
        start = max(0, idx - window)
        end = min(len(body), idx + len(marker) + window)
        return body[start:end]

    def _response_excerpt(self, body: str, limit: int = 500) -> str:
        compact = " ".join(body.split())
        return compact[:limit]

    def _add_finding(self, **kwargs):
        finding = Finding(**kwargs)
        finding_key = (
            finding.vuln_type,
            finding.url,
            finding.parameter,
            finding.payload,
        )
        if finding_key in self._finding_keys:
            return

        self._finding_keys.add(finding_key)
        self.findings.append(finding)
        self.logger.warning(
            "  [!] %s | %s | %s | param=%s",
            finding.vuln_type,
            finding.severity.upper(),
            finding.url,
            finding.parameter,
        )
