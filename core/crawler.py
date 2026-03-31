import asyncio
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, parse_qs, urlencode, urljoin, urlparse, urlunparse

import aiohttp
from bs4 import BeautifulSoup


INTERESTING_RESPONSE_HEADERS = {
    "server",
    "x-powered-by",
    "content-security-policy",
    "x-frame-options",
    "strict-transport-security",
}


@dataclass(slots=True)
class Endpoint:
    """Represents a single discovered attack surface point."""

    url: str
    method: str = "GET"
    params: dict[str, str] = field(default_factory=dict)
    data: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    forms: list[dict] = field(default_factory=list)
    source_url: str = ""
    status_code: int = 0
    content_type: str = ""
    page_title: str = ""


class Crawler:
    """
    Async crawler that maps the target's attack surface.
    Discovers pages, query params, forms, and relevant response headers.
    """

    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        self.visited: set[str] = set()
        self.endpoints: list[Endpoint] = []
        self._endpoint_keys: set[tuple] = set()
        self._request_limiter = asyncio.Semaphore(self.config.threads)

        parsed_target = urlparse(config.target)
        self.base_host = parsed_target.hostname or ""
        self.base_domain = parsed_target.netloc
        self.stats = {
            "pages_crawled": 0,
            "forms_discovered": 0,
            "endpoints_discovered": 0,
            "interesting_headers_seen": set(),
            "max_urls_reached": False,
        }

    async def crawl(self) -> list[Endpoint]:
        connector = aiohttp.TCPConnector(limit=self.config.threads, ssl=self.config.verify_ssl)
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            cookies=self.config.cookies,
            headers=self.config.headers,
        ) as session:
            await self._crawl_page(session, self.config.target, depth=0)

        self.stats["interesting_headers_seen"] = sorted(self.stats["interesting_headers_seen"])
        return self.endpoints

    async def _crawl_page(self, session, url: str, depth: int):
        if depth > self.config.depth:
            return

        normalized_url = self._normalize_url(url)
        if not normalized_url:
            return
        if normalized_url in self.visited:
            return
        if len(self.visited) >= self.config.max_urls:
            self.stats["max_urls_reached"] = True
            return

        self.visited.add(normalized_url)

        async with self._request_limiter:
            await asyncio.sleep(self.config.delay)
            try:
                async with session.get(normalized_url, allow_redirects=True) as response:
                    body = await response.text(errors="ignore")
                    content_type = response.headers.get("Content-Type", "").lower()
                    final_url = self._normalize_url(str(response.url)) or normalized_url
                    self.logger.debug("Crawled [%s]: %s", response.status, final_url)
                    interesting_headers = {
                        key: value
                        for key, value in response.headers.items()
                        if key.lower() in INTERESTING_RESPONSE_HEADERS
                    }
            except Exception as exc:
                self.logger.debug("Failed to crawl %s: %s", normalized_url, exc)
                return

        parsed = urlparse(final_url)
        params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        soup = BeautifulSoup(body, "html.parser") if "html" in content_type else None
        page_title = self._extract_title(soup) if soup else ""

        self._record_endpoint(
            Endpoint(
                url=final_url,
                method="GET",
                params=params,
                headers=interesting_headers,
                source_url=normalized_url,
                status_code=response.status,
                content_type=content_type,
                page_title=page_title,
            )
        )
        self.stats["pages_crawled"] += 1
        self.stats["interesting_headers_seen"].update(interesting_headers)
        self.visited.add(final_url)

        if soup is None:
            return

        links = self._extract_links(soup, final_url)
        tasks = [self._crawl_page(session, link, depth + 1) for link in links]
        if tasks:
            await asyncio.gather(*tasks)

        forms = self._extract_forms(soup, final_url)
        for form_endpoint in forms:
            self._record_endpoint(form_endpoint)
        self.stats["forms_discovered"] += len(forms)

    def _extract_links(self, soup: BeautifulSoup, base_url: str) -> list[str]:
        links = []
        seen = set()

        for tag in soup.find_all("a", href=True):
            full_url = self._normalize_url(urljoin(base_url, tag["href"]))
            if not full_url or full_url in self.visited or full_url in seen:
                continue

            seen.add(full_url)
            links.append(full_url)

        return links

    def _extract_forms(self, soup: BeautifulSoup, base_url: str) -> list[Endpoint]:
        endpoints = []

        for form in soup.find_all("form"):
            action = self._normalize_url(urljoin(base_url, form.get("action") or base_url))
            if not action:
                continue

            method = form.get("method", "GET").upper()
            if method not in {"GET", "POST"}:
                method = "GET"

            data = self._extract_form_fields(form)
            descriptor = {
                "action": action,
                "method": method,
                "fields": list(data.keys()),
            }
            endpoints.append(
                Endpoint(
                    url=action,
                    method=method,
                    data=data if method == "POST" else {},
                    params=data if method == "GET" else {},
                    forms=[descriptor],
                    source_url=base_url,
                )
            )
            self.logger.debug(
                "Form found: [%s] %s - fields: %s",
                method,
                action,
                list(data.keys()),
            )

        return endpoints

    def _extract_form_fields(self, form) -> dict[str, str]:
        values = {}

        for element in form.find_all(["input", "textarea", "select"]):
            name = element.get("name")
            if not name:
                continue

            tag_name = element.name.lower()
            input_type = (element.get("type") or "").lower()
            if input_type in {"submit", "button", "reset", "file"}:
                continue

            if tag_name == "textarea":
                values[name] = element.text or "test"
            elif tag_name == "select":
                option = element.find("option")
                values[name] = option.get("value", "test") if option else "test"
            else:
                values[name] = element.get("value", "test") or "test"

        return values

    def _record_endpoint(self, endpoint: Endpoint):
        key = (
            endpoint.method,
            endpoint.url,
            tuple(sorted(endpoint.params.items())),
            tuple(sorted(endpoint.data.items())),
        )
        if key in self._endpoint_keys:
            return

        self._endpoint_keys.add(key)
        self.endpoints.append(endpoint)
        self.stats["endpoints_discovered"] = len(self.endpoints)

    def _normalize_url(self, url: str) -> str | None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            return None
        if not parsed.netloc or not self._is_in_scope(parsed):
            return None

        netloc = parsed.netloc.lower()
        if parsed.scheme == "http" and netloc.endswith(":80"):
            netloc = netloc[:-3]
        if parsed.scheme == "https" and netloc.endswith(":443"):
            netloc = netloc[:-4]

        path = parsed.path or "/"
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")

        query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
        return urlunparse((parsed.scheme, netloc, path, "", query, ""))

    def _is_in_scope(self, parsed) -> bool:
        hostname = parsed.hostname or ""
        if hostname == self.base_host:
            return True
        if self.config.allow_subdomains and hostname.endswith(f".{self.base_host}"):
            return True
        return False

    def _extract_title(self, soup: BeautifulSoup | None) -> str:
        if soup is None or soup.title is None or soup.title.string is None:
            return ""
        return soup.title.string.strip()
