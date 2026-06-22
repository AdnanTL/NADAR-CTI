#!/usr/bin/env python3
"""
NADAR — Cyber Threat Intelligence & Digital Risk Protection
Author: Community Open Source
License: MIT
"""

import asyncio
import argparse
import sys
from pathlib import Path

# Ensure local imports work
sys.path.insert(0, str(Path(__file__).parent))

from core.config import load_config
from core.scanner import Scanner
from core.dashboard import Dashboard


def parse_args():
    parser = argparse.ArgumentParser(
        description="NADAR — Cyber Threat Intelligence Monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python nadar.py --target "Acme Corp" --domains acme.com acme.fr
  python nadar.py --config config.yaml
  python nadar.py --target "MyOrg" --domains myorg.com --export ./results --no-dashboard
        """
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config file (default: config.yaml)")
    parser.add_argument("--target", help="Target organization name")
    parser.add_argument("--domains", nargs="+", metavar="DOMAIN", help="Target domains to monitor")
    parser.add_argument("--keywords", nargs="+", metavar="KEYWORD", help="Extra keywords to monitor")
    parser.add_argument("--export", default="./exports", help="Export directory (default: ./exports)")
    parser.add_argument("--no-dashboard", action="store_true", help="Run in headless mode (no live UI)")
    parser.add_argument("--modules", nargs="+", metavar="MODULE",
                        choices=["hibp", "crtsh", "ransomware", "github", "urlscan", "shodan", "pastebin", "leakix"],
                        help="Run only specific modules")
    parser.add_argument("--version", action="version", version="NADAR v2.0")
    return parser.parse_args()


async def main():
    args = parse_args()

    # Load config (file + CLI overrides)
    config = load_config(args.config)

    if args.target:
        config["target"] = args.target
    if args.domains:
        config["domains"] = args.domains
    if args.keywords:
        config.setdefault("keywords", [])
        config["keywords"].extend(args.keywords)
    if args.export:
        config["export_dir"] = args.export
    if args.modules:
        config["enabled_modules"] = args.modules

    # Validate minimum config
    if not config.get("target") or not config.get("domains"):
        print("\n[!] ERROR: You must specify a --target and at least one --domain\n"
              "    Example: python nadar.py --target 'Acme Corp' --domains acme.com\n"
              "    Or fill in config.yaml first.\n")
        sys.exit(1)

    scanner = Scanner(config)

    if args.no_dashboard:
        print(f"[*] Starting NADAR scan for: {config['target']}")
        results = await scanner.run_all()
        print(f"[+] Scan complete. {len(results)} findings. Check {config['export_dir']}/")
    else:
        dashboard = Dashboard(scanner, config)
        await dashboard.run()


if __name__ == "__main__":
    asyncio.run(main())
