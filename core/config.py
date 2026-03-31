import json
from urllib.parse import urlparse, urlunparse


DEFAULT_MODULES = ("xss", "sqli", "ssrf", "idor")


class ConfigError(ValueError):
    """Raised when CLI arguments cannot be converted into a usable config."""


class Config:
    """
    Central configuration object built from CLI args.
    Passed to every module so nothing is hardcoded.
    """

    def __init__(self, args):
        self.target = self._normalize_target(args.target)
        self.depth = self._validate_int(getattr(args, "depth", 2), "depth", minimum=0)
        self.threads = self._validate_int(getattr(args, "threads", 10), "threads", minimum=1)
        self.delay = self._validate_float(getattr(args, "delay", 0.5), "delay", minimum=0.0)
        self.timeout = self._validate_int(getattr(args, "timeout", 10), "timeout", minimum=1)
        self.output = getattr(args, "output", "report")
        self.format = getattr(args, "format", "html")
        self.verbose = bool(getattr(args, "verbose", False))
        self.max_urls = self._validate_int(getattr(args, "max_urls", 100), "max_urls", minimum=1)
        self.allow_subdomains = bool(getattr(args, "subdomains", False))
        self.verify_ssl = not bool(getattr(args, "insecure", False))

        modules = list(getattr(args, "modules", ["all"]))
        self.modules = list(DEFAULT_MODULES) if "all" in modules else list(dict.fromkeys(modules))
        if not self.modules:
            raise ConfigError("At least one scan module must be enabled.")

        self.cookies = self._parse_cookies(getattr(args, "cookies", None))
        self.headers = self._parse_headers(getattr(args, "headers", None))
        self.headers.setdefault("User-Agent", "Slyke/0.2 (Security Scanner)")

    def _normalize_target(self, raw_url: str) -> str:
        parsed = urlparse(raw_url.strip())
        if parsed.scheme not in {"http", "https"}:
            raise ConfigError("Target URL must start with http:// or https://")
        if not parsed.netloc:
            raise ConfigError("Target URL is missing a hostname")

        path = parsed.path or "/"
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")

        normalized = parsed._replace(path=path, params="", fragment="")
        return urlunparse(normalized)

    def _validate_int(self, value: int, name: str, minimum: int) -> int:
        if value < minimum:
            raise ConfigError(f"{name} must be >= {minimum}")
        return value

    def _validate_float(self, value: float, name: str, minimum: float) -> float:
        if value < minimum:
            raise ConfigError(f"{name} must be >= {minimum}")
        return value

    def _parse_cookies(self, raw: str | None) -> dict[str, str]:
        if not raw:
            return {}

        cookies = {}
        for part in raw.split(";"):
            part = part.strip()
            if "=" in part:
                key, value = part.split("=", 1)
                cookies[key.strip()] = value.strip()
        return cookies

    def _parse_headers(self, raw: str | None) -> dict[str, str]:
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Headers must be valid JSON: {exc.msg}") from exc

        if not isinstance(parsed, dict):
            raise ConfigError("Headers JSON must be an object of key/value pairs")

        return {str(key): str(value) for key, value in parsed.items()}
