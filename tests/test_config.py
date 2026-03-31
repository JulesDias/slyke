import unittest
from types import SimpleNamespace

from core.config import Config, ConfigError


def build_args(**overrides):
    base = {
        "target": "https://example.com/",
        "depth": 2,
        "threads": 10,
        "delay": 0.5,
        "timeout": 10,
        "output": "report",
        "format": "html",
        "verbose": False,
        "modules": ["all"],
        "cookies": "session=abc; theme=dark",
        "headers": '{"Authorization":"Bearer demo"}',
        "max_urls": 100,
        "subdomains": False,
        "insecure": False,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


class ConfigTests(unittest.TestCase):
    def test_config_normalizes_target_and_parses_fields(self):
        config = Config(build_args())
        self.assertEqual(config.target, "https://example.com/")
        self.assertEqual(config.cookies["session"], "abc")
        self.assertEqual(config.headers["Authorization"], "Bearer demo")
        self.assertTrue(config.verify_ssl)
        self.assertEqual(config.modules, ["xss", "sqli", "ssrf", "idor"])

    def test_invalid_target_raises_error(self):
        with self.assertRaises(ConfigError):
            Config(build_args(target="example.com"))

    def test_invalid_headers_raise_error(self):
        with self.assertRaises(ConfigError):
            Config(build_args(headers="not-json"))
