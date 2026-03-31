from urllib.parse import urlparse

from modules.base import BaseModule, Severity


SSRF_PARAM_KEYWORDS = [
    "url",
    "uri",
    "src",
    "source",
    "href",
    "link",
    "redirect",
    "next",
    "target",
    "dest",
    "destination",
    "path",
    "return",
    "callback",
    "proxy",
    "fetch",
    "image",
    "load",
    "open",
]

SSRF_PAYLOADS = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://0.0.0.0/",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/",
    "http://[::1]/",
]

SSRF_EVIDENCE_KEYWORDS = [
    "ami-id",
    "instance-id",
    "local-ipv4",
    "computemetadata",
    "root:",
    "localhost",
    "127.0.0.1",
    "connection refused",
    "connection reset",
]


class SSRFScanner(BaseModule):
    """
    Detects SSRF heuristically by:
    1. Finding parameters that accept URLs
    2. Injecting local or metadata addresses
    3. Looking for new internal-service fingerprints in the response
    """

    NAME = "ssrf"

    async def _check_endpoint(self, endpoint):
        all_params = {**endpoint.params, **endpoint.data}
        if not all_params:
            return

        baseline = await self._send_endpoint(endpoint, params=endpoint.params, data=endpoint.data)
        baseline_body = baseline.body.lower() if baseline is not None else ""

        for param_name, param_value in all_params.items():
            is_url_param = any(keyword in param_name.lower() for keyword in SSRF_PARAM_KEYWORDS)
            is_url_value = self._looks_like_url(str(param_value))
            if not (is_url_param or is_url_value):
                continue

            self.logger.debug("[SSRF] Testing param '%s' on %s", param_name, endpoint.url)

            for payload in SSRF_PAYLOADS:
                injected = {**all_params, param_name: payload}
                response = await self._send_endpoint(
                    endpoint,
                    params=injected,
                    data=injected,
                )
                if response is None:
                    continue

                body = response.body.lower()
                matched = next(
                    (
                        keyword
                        for keyword in SSRF_EVIDENCE_KEYWORDS
                        if keyword in body and keyword not in baseline_body
                    ),
                    None,
                )
                if not matched:
                    continue

                self._add_finding(
                    vuln_type="SSRF",
                    severity=Severity.HIGH,
                    url=endpoint.url,
                    parameter=param_name,
                    payload=payload,
                    evidence=f"Response contains internal-service indicator: '{matched}'",
                    request=f"{endpoint.method} {endpoint.url} | {param_name}={payload}",
                    response_snippet=self._response_excerpt(response.body),
                    remediation=(
                        "Whitelist destination hosts and schemes, block private address space, "
                        "and isolate backend fetchers from internal networks."
                    ),
                    cvss_score=8.6,
                )
                break

    def _looks_like_url(self, value: str) -> bool:
        try:
            parsed = urlparse(value)
            return parsed.scheme in {"http", "https", "ftp"} and bool(parsed.netloc)
        except Exception:
            return False
