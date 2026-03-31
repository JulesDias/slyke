#!/usr/bin/env python3
"""
Slyke - Web Vulnerability Scanner
For authorized security testing only.
"""

import argparse
import asyncio
import sys

from core.config import Config, ConfigError
from core.scanner import Scanner
from utils.banner import print_banner
from utils.logger import setup_logger


VERSION = "0.2.0"


def parse_args():
    parser = argparse.ArgumentParser(
        description="Slyke - Web Vulnerability Scanner",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("target", help="Target URL (example: http://localhost:3000)")
    parser.add_argument(
        "-m",
        "--modules",
        nargs="+",
        choices=["xss", "sqli", "ssrf", "idor", "all"],
        default=["all"],
        help="Modules to run (default: all)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="report",
        help="Output file name without extension (default: report)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["html", "json", "both"],
        default="html",
        help="Report format (default: html)",
    )
    parser.add_argument(
        "--depth",
        type=int,
        default=2,
        help="Maximum crawl depth (default: 2)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Number of concurrent requests (default: 10)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        help="Delay between requests in seconds (default: 0.5)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--max-urls",
        type=int,
        default=100,
        help="Maximum number of crawlable pages before stopping (default: 100)",
    )
    parser.add_argument(
        "--subdomains",
        action="store_true",
        help="Allow crawling subdomains of the main target",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification",
    )
    parser.add_argument(
        "--cookies",
        type=str,
        default=None,
        help="Session cookies (example: 'session=abc123; token=xyz')",
    )
    parser.add_argument(
        "--headers",
        type=str,
        default=None,
        help='Custom headers in JSON format (example: \'{"Authorization":"Bearer ..."}\')',
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Verbose output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"Slyke {VERSION}",
    )
    return parser.parse_args()


async def main():
    args = parse_args()
    print_banner()

    logger = setup_logger(verbose=args.verbose)

    try:
        config = Config(args)
        scanner = Scanner(config, logger)
        logger.info("Starting scan on: %s", config.target)
        await scanner.run()
    except ConfigError as exc:
        logger.error("Configuration error: %s", exc)
        sys.exit(2)
    except KeyboardInterrupt:
        logger.warning("Scan interrupted by user.")
        sys.exit(0)
    except Exception as exc:
        logger.error("Fatal error: %s", exc)
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
