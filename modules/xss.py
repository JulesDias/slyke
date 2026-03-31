from modules.base import BaseModule, Severity


XSS_MARKER = "SLYKE_XSS_PROBE"

# Payloads ordered from simple reflection probes to common executable contexts.
XSS_PAYLOADS = [
    f'<script>alert("{XSS_MARKER}")</script>',
    f'"><script>alert("{XSS_MARKER}")</script>',
    f"'><script>alert('{XSS_MARKER}')</script>",
    f'<img src=x onerror=alert("{XSS_MARKER}")>',
    f'<svg onload=alert("{XSS_MARKER}")>',
    f'javascript:alert("{XSS_MARKER}")',
]


class XSSScanner(BaseModule):
    """
    Detects reflected XSS by injecting payloads into every parameter
    and checking if a marker comes back in a potentially executable context.
    """

    NAME = "xss"

    async def _check_endpoint(self, endpoint):
        all_params = {**endpoint.params, **endpoint.data}
        if not all_params:
            return

        baseline = await self._send_endpoint(endpoint, params=endpoint.params, data=endpoint.data)
        baseline_body = baseline.body if baseline is not None else ""

        for param_name in all_params:
            for payload in XSS_PAYLOADS:
                injected = {**all_params, param_name: payload}
                response = await self._send_endpoint(
                    endpoint,
                    params=injected,
                    data=injected,
                )
                if response is None:
                    continue

                if self._is_reflected_xss(response.body, payload, baseline_body):
                    evidence = self._extract_context(response.body, XSS_MARKER)
                    self._add_finding(
                        vuln_type="XSS (Reflected)",
                        severity=Severity.HIGH,
                        url=endpoint.url,
                        parameter=param_name,
                        payload=payload,
                        evidence=evidence,
                        request=f"{endpoint.method} {endpoint.url} | {param_name}={payload}",
                        response_snippet=self._response_excerpt(evidence),
                        remediation=(
                            "Apply context-aware output encoding, validate input, "
                            "and enforce a restrictive Content-Security-Policy."
                        ),
                        cvss_score=6.1,
                    )
                    break

    def _is_reflected_xss(self, body: str, payload: str, baseline_body: str) -> bool:
        if payload not in body:
            return False
        if payload in baseline_body:
            return False
        return XSS_MARKER in body
