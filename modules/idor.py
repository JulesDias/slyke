import re
from difflib import SequenceMatcher

from modules.base import BaseModule, Severity


ID_PATTERN = re.compile(r"/(\d+)(?=(/|$|\?|#))")
ID_PARAM_KEYWORDS = [
    "id",
    "user_id",
    "uid",
    "account",
    "order_id",
    "invoice",
    "doc_id",
    "file_id",
    "record",
    "item",
]


class IDORScanner(BaseModule):
    """
    Detects IDOR heuristically by requesting neighboring identifiers and
    comparing the returned content against a baseline response.
    """

    NAME = "idor"
    TEST_RANGE = 3
    MIN_BODY_LENGTH = 40
    DIFFERENCE_THRESHOLD = 0.96

    async def _check_endpoint(self, endpoint):
        url_ids = ID_PATTERN.findall(endpoint.url)
        for original_id, _ in url_ids:
            await self._test_id_in_url(endpoint, int(original_id))

        all_params = {**endpoint.params, **endpoint.data}
        for param_name, param_value in all_params.items():
            is_id_param = any(keyword in param_name.lower() for keyword in ID_PARAM_KEYWORDS)
            is_numeric = str(param_value).isdigit()
            if is_id_param and is_numeric:
                await self._test_id_in_param(endpoint, param_name, int(param_value))

    async def _test_id_in_url(self, endpoint, original_id: int):
        baseline = await self._send_endpoint(endpoint, params=endpoint.params, data=endpoint.data)
        if baseline is None:
            return

        for new_id in self._candidate_ids(original_id):
            new_url = self._replace_first_id(endpoint.url, new_id)
            response = await self._send_endpoint(
                endpoint,
                url=new_url,
                params=endpoint.params,
                data=endpoint.data,
            )
            if response is None or response.status != 200:
                continue

            similarity = self._body_similarity(baseline.body, response.body)
            if self._looks_like_distinct_object(response.body, similarity):
                self._add_finding(
                    vuln_type="IDOR (Potential)",
                    severity=Severity.MEDIUM,
                    url=new_url,
                    parameter="[URL path ID]",
                    payload=str(new_id),
                    evidence=(
                        f"Original ID {original_id} -> {new_id} returned HTTP 200 "
                        f"with response similarity {similarity:.2f}. Manual review required."
                    ),
                    request=f"{endpoint.method} {new_url}",
                    response_snippet=self._response_excerpt(response.body),
                    remediation=(
                        "Enforce object-level authorization on every resource lookup "
                        "and verify access ownership server-side."
                    ),
                    cvss_score=6.5,
                )

    async def _test_id_in_param(self, endpoint, param_name: str, original_id: int):
        all_params = {**endpoint.params, **endpoint.data}
        baseline = await self._send_endpoint(endpoint, params=endpoint.params, data=endpoint.data)
        if baseline is None:
            return

        for new_id in self._candidate_ids(original_id):
            injected = {**all_params, param_name: str(new_id)}
            response = await self._send_endpoint(
                endpoint,
                params=injected,
                data=injected,
            )
            if response is None or response.status != 200:
                continue

            similarity = self._body_similarity(baseline.body, response.body)
            if self._looks_like_distinct_object(response.body, similarity):
                self._add_finding(
                    vuln_type="IDOR (Potential)",
                    severity=Severity.MEDIUM,
                    url=endpoint.url,
                    parameter=param_name,
                    payload=str(new_id),
                    evidence=(
                        f"Parameter '{param_name}' changed from {original_id} to {new_id} "
                        f"returned HTTP 200 with response similarity {similarity:.2f}. Manual review required."
                    ),
                    request=f"{endpoint.method} {endpoint.url} | {param_name}={new_id}",
                    response_snippet=self._response_excerpt(response.body),
                    remediation=(
                        "Enforce object-level authorization on every resource lookup "
                        "and verify access ownership server-side."
                    ),
                    cvss_score=6.5,
                )

    def _candidate_ids(self, original_id: int) -> list[int]:
        candidates = set()
        for delta in range(1, self.TEST_RANGE + 1):
            if original_id - delta > 0:
                candidates.add(original_id - delta)
            candidates.add(original_id + delta)
        return sorted(candidates)

    def _replace_first_id(self, url: str, new_id: int) -> str:
        return ID_PATTERN.sub(lambda match: f"/{new_id}", url, count=1)

    def _body_similarity(self, left: str, right: str) -> float:
        sample_left = left[:3000]
        sample_right = right[:3000]
        return SequenceMatcher(None, sample_left, sample_right).ratio()

    def _looks_like_distinct_object(self, body: str, similarity: float) -> bool:
        return len(body.strip()) >= self.MIN_BODY_LENGTH and similarity < self.DIFFERENCE_THRESHOLD
