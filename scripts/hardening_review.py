#!/usr/bin/env python3
"""Offline release checks for LAN Share v3.7.1 source and packaging."""

from __future__ import annotations

import re
import sys
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class IdParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []

    def handle_starttag(self, _tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name == "id" and value:
                self.ids.append(value)


def main() -> int:
    python = (ROOT / "lan_share.py").read_text(encoding="utf-8")
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    css = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")
    javascript = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    runtime_requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    build_requirements = (ROOT / "requirements-build.txt").read_text(encoding="utf-8")

    checks: list[tuple[str, bool]] = [
        ("application version", 'APP_VERSION = "3.7.1"' in python and "LAN Share v3.7.1" in html),
        ("strict content security policy", all(value in python for value in ("default-src 'self'", "object-src 'none'", "base-uri 'none'"))),
        ("no remote frontend assets", not re.search(r"(?:src|href)=[\"']https?://", html, re.I)),
        ("runtime dependencies constrained", "qrcode[pil]==" in runtime_requirements and "cryptography>=" in runtime_requirements and "<" in runtime_requirements),
        ("build dependencies constrained", "pyinstaller>=" in build_requirements and "pystray>=" in build_requirements),
        ("host-only system routes", all(route in python for route in ("/api/system/diagnostics", "/api/system/settings-backup", "/api/system/settings-restore"))),
        ("password-encrypted key recovery", all(value in javascript for value in ("PBKDF2", "AES-GCM", "KEY_RECOVERY_ITERATIONS", "decryptKeyRecovery"))),
        ("Windows installer and tray", (ROOT / "installer" / "LANShare-v3.7.1.iss").is_file() and "pystray.Icon" in python),
        ("accessibility landmarks", all(value in html for value in ('class="skip-link"', 'id="host-main"', 'id="mobile-main"', 'aria-live="polite"'))),
        ("keyboard and touch styles", ":focus-visible" in css and "@media (pointer: coarse)" in css),
        ("reduced motion", "prefers-reduced-motion" in css),
    ]

    parser = IdParser()
    parser.feed(html)
    unique_ids = len(parser.ids) == len(set(parser.ids))
    literal_refs = set(re.findall(r'getElementById\(["\']([^"\']+)["\']\)', javascript))
    missing_refs = sorted(literal_refs - set(parser.ids))
    checks.extend(
        [
            ("unique HTML ids", unique_ids),
            ("literal DOM references resolve", not missing_refs),
        ]
    )

    failures = [name for name, passed in checks if not passed]
    for name, passed in checks:
        print(f"{'PASS' if passed else 'FAIL'}  {name}")
    if missing_refs:
        print("Missing DOM ids:", ", ".join(missing_refs))
    print(f"\n{len(checks) - len(failures)}/{len(checks)} hardening checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
