import unittest
from types import SimpleNamespace

from core.config import Config
from modules.idor import IDORScanner
from modules.xss import XSSScanner, XSS_MARKER
from utils.logger import setup_logger


def build_config():
    return Config(
        SimpleNamespace(
            target="https://example.com",
            depth=1,
            threads=2,
            delay=0.0,
            timeout=5,
            output="report",
            format="html",
            verbose=False,
            modules=["all"],
            cookies=None,
            headers=None,
            max_urls=10,
            subdomains=False,
            insecure=False,
        )
    )


class ModuleHelperTests(unittest.TestCase):
    def setUp(self):
        config = build_config()
        logger = setup_logger(False)
        self.xss = XSSScanner(config, logger)
        self.idor = IDORScanner(config, logger)

    def test_xss_reflection_requires_raw_payload(self):
        payload = f'<script>alert("{XSS_MARKER}")</script>'
        reflected = f"<html><body>{payload}</body></html>"
        escaped = f"<html><body>&lt;script&gt;alert(\"{XSS_MARKER}\")&lt;/script&gt;</body></html>"
        self.assertTrue(self.xss._is_reflected_xss(reflected, payload, baseline_body=""))
        self.assertFalse(self.xss._is_reflected_xss(escaped, payload, baseline_body=""))

    def test_idor_url_replacement_preserves_structure(self):
        replaced = self.idor._replace_first_id("https://example.com/api/users/42?view=full", 99)
        self.assertEqual(replaced, "https://example.com/api/users/99?view=full")
