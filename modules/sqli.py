from modules.base import BaseModule, Severity


ERROR_PAYLOADS = [
    "'",
    '"',
    "' OR '1'='1",
    '" OR "1"="1',
    "' OR 1=1--",
    "1' ORDER BY 1--",
    "1' ORDER BY 999--",
]

ERROR_SIGNATURES = [
    "sql syntax",
    "mysql_fetch",
    "ora-01756",
    "unclosed quotation",
    "sqlite3.operationalerror",
    "pg::syntaxerror",
    "you have an error in your sql",
    "warning: mysql",
    "microsoft ole db provider for odbc",
    "syntax error",
    "sqlstate",
]

TIME_PAYLOADS = [
    ("MySQL", "' AND SLEEP(5)--"),
    ("PostgreSQL", "'; SELECT pg_sleep(5)--"),
    ("MSSQL", "'; WAITFOR DELAY '0:0:5'--"),
]

TIME_THRESHOLD = 3.5


class SQLiScanner(BaseModule):
    """
    Detects SQL injection via:
    1. Error-based fingerprints in responses
    2. Time-based blind responses with baseline comparison
    """

    NAME = "sqli"

    async def _check_endpoint(self, endpoint):
        all_params = {**endpoint.params, **endpoint.data}
        if not all_params:
            return

        baseline = await self._send_endpoint(endpoint, params=endpoint.params, data=endpoint.data)
        baseline_body = baseline.body.lower() if baseline is not None else ""
        baseline_elapsed = baseline.elapsed if baseline is not None else 0.0

        for param_name in all_params:
            for payload in ERROR_PAYLOADS:
                injected = {**all_params, param_name: payload}
                response = await self._send_endpoint(
                    endpoint,
                    params=injected,
                    data=injected,
                )
                if response is None:
                    continue

                body = response.body.lower()
                matched = self._find_new_signature(body, baseline_body)
                if matched:
                    self._add_finding(
                        vuln_type="SQLi (Error-based)",
                        severity=Severity.CRITICAL,
                        url=endpoint.url,
                        parameter=param_name,
                        payload=payload,
                        evidence=f"Database error fingerprint detected: '{matched}'",
                        request=f"{endpoint.method} {endpoint.url} | {param_name}={payload}",
                        response_snippet=self._response_excerpt(response.body),
                        remediation=(
                            "Use parameterized queries or prepared statements and "
                            "never concatenate untrusted input into SQL expressions."
                        ),
                        cvss_score=9.8,
                    )
                    return

            for db_name, payload in TIME_PAYLOADS:
                injected = {**all_params, param_name: payload}
                response = await self._send_endpoint(
                    endpoint,
                    params=injected,
                    data=injected,
                )
                if response is None:
                    continue

                delay_delta = response.elapsed - baseline_elapsed
                if delay_delta < TIME_THRESHOLD:
                    continue

                confirmation = await self._send_endpoint(
                    endpoint,
                    params=injected,
                    data=injected,
                )
                if confirmation is None:
                    continue

                confirmation_delta = confirmation.elapsed - baseline_elapsed
                if confirmation_delta >= TIME_THRESHOLD:
                    self._add_finding(
                        vuln_type=f"SQLi (Blind / Time-based - {db_name})",
                        severity=Severity.CRITICAL,
                        url=endpoint.url,
                        parameter=param_name,
                        payload=payload,
                        evidence=(
                            f"Baseline {baseline_elapsed:.2f}s, first probe {response.elapsed:.2f}s, "
                            f"confirmation {confirmation.elapsed:.2f}s"
                        ),
                        request=f"{endpoint.method} {endpoint.url} | {param_name}={payload}",
                        response_snippet="[time-based detection - no reliable body evidence]",
                        remediation=(
                            "Review every query touching this parameter and replace "
                            "string interpolation with parameterized access."
                        ),
                        cvss_score=9.8,
                    )
                    return

    def _find_new_signature(self, body: str, baseline_body: str) -> str | None:
        for signature in ERROR_SIGNATURES:
            if signature in body and signature not in baseline_body:
                return signature
        return None
