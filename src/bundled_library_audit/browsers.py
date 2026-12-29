"""Browsers that test and automation packages download (not in the package, but named by it): Playwright's
browsers.json (npm playwright-core, PyPI playwright: playwright/driver/package/browsers.json) lists the Chromium and
Firefox versions that version of Playwright installs; Puppeteer's revisions.js the Chrome version. These browsers
render untrusted pages (scraping, tests of third-party sites), and package scanners do not see them."""

from __future__ import annotations

import json
import re

from .detect import Found

__all__ = ["playwright_browsers", "puppeteer_browsers"]

_EVIDENCE = "the browser this package version installs ({})"


def playwright_browsers(text: str) -> list[Found]:
    """Chromium and Firefox versions from Playwright's browsers.json (WebKit has no release versions to check)."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out: dict[tuple[str, str], Found] = {}
    browsers = data.get("browsers") if isinstance(data, dict) else None
    for b in browsers if isinstance(browsers, list) else []:
        # Only those Playwright installs by default (not chromium-tip-of-tree and the like).
        if not isinstance(b, dict) or b.get("installByDefault") is False:
            continue
        name, version = str(b.get("name", "")), b.get("browserVersion")
        lib = "chromium" if name.startswith("chromium") else "firefox" if name == "firefox" else None
        if lib and isinstance(version, str) and re.fullmatch(r"\d+(\.\d+){1,3}", version):
            out[(lib, version)] = Found(lib, version, _EVIDENCE.format("browsers.json"))
    return list(out.values())


def puppeteer_browsers(text: str) -> list[Found]:
    """The Chrome version from Puppeteer's revisions.js ("chrome: '160.0.8195.19'"; Firefox there is a channel)."""
    m = re.search(r"\bchrome:\s*'(\d+(?:\.\d+)+)'", text)
    return [Found("chromium", m.group(1), _EVIDENCE.format("revisions.js"))] if m else []
