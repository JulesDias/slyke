import unittest
from types import SimpleNamespace

from bs4 import BeautifulSoup

from core.config import Config
from core.crawler import Crawler
from utils.logger import setup_logger


def build_config(**overrides):
    args = {
        "target": "https://example.com",
        "depth": 2,
        "threads": 5,
        "delay": 0.0,
        "timeout": 10,
        "output": "report",
        "format": "html",
        "verbose": False,
        "modules": ["all"],
        "cookies": None,
        "headers": None,
        "max_urls": 25,
        "subdomains": False,
        "insecure": False,
    }
    args.update(overrides)
    return Config(SimpleNamespace(**args))


class CrawlerTests(unittest.TestCase):
    def setUp(self):
        self.crawler = Crawler(build_config(), setup_logger(False))

    def test_extract_links_stays_in_scope_and_normalizes(self):
        html = """
        <html>
          <body>
            <a href="/users?id=2#profile">User</a>
            <a href="https://example.com/admin/">Admin</a>
            <a href="https://evil.test/phish">External</a>
          </body>
        </html>
        """
        soup = BeautifulSoup(html, "html.parser")
        links = self.crawler._extract_links(soup, "https://example.com")
        self.assertEqual(
            links,
            [
                "https://example.com/users?id=2",
                "https://example.com/admin",
            ],
        )

    def test_extract_forms_builds_endpoint_metadata(self):
        html = """
        <form action="/login" method="post">
          <input type="text" name="username" value="">
          <input type="password" name="password" value="">
          <button type="submit">Send</button>
        </form>
        """
        soup = BeautifulSoup(html, "html.parser")
        forms = self.crawler._extract_forms(soup, "https://example.com")
        self.assertEqual(len(forms), 1)
        form_endpoint = forms[0]
        self.assertEqual(form_endpoint.url, "https://example.com/login")
        self.assertEqual(form_endpoint.method, "POST")
        self.assertEqual(set(form_endpoint.data), {"username", "password"})
