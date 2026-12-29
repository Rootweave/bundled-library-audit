import json
from pathlib import Path

from bundled_library_audit.browsers import playwright_browsers, puppeteer_browsers
from bundled_library_audit.npm import scan_node_modules
from bundled_library_audit.vulns import affected


def test_parsers() -> None:
    # playwright-core 1.66.1's browsers.json (shortened) and puppeteer-core 26.3.0's revisions.js.
    pw = {"browsers": [{"name": "chromium", "revision": "1260", "browserVersion": "161.0.8219.4"},
                       {"name": "chromium-headless-shell", "revision": "1260", "browserVersion": "161.0.8219.4"},
                       {"name": "firefox", "revision": "1589", "browserVersion": "162.0.1"},
                       {"name": "webkit", "revision": "2413", "browserVersion": "27.2"}, {"name": "ffmpeg", "revision": "1013"}]}
    assert sorted((f.library, f.version) for f in playwright_browsers(json.dumps(pw))) == [("chromium", "161.0.8219.4"), ("firefox", "162.0.1")]
    js = "export const PUPPETEER_REVISIONS = Object.freeze({\n    chrome: '160.0.8195.19',\n    firefox: 'stable_162.0',\n});"
    assert [(f.library, f.version) for f in puppeteer_browsers(js)] == [("chromium", "160.0.8195.19")]
    assert playwright_browsers("not json") == [] and puppeteer_browsers("") == []


def test_browser_data() -> None:
    ids = lambda lib, v: {x.id for x in affected(lib, v)}  # noqa: E731
    # Chrome's CNA: {"version": X, "lessThan": X} is every version below X.
    assert "CVE-2026-7902" in ids("chromium", "148.0.7778.95") and "CVE-2026-7902" not in ids("chromium", "148.0.7778.96")
    # Mozilla's records list unaffected ranges only (ESR line, and from the fix on).
    assert "CVE-2026-7321" in ids("firefox", "149.0") and "CVE-2026-7321" in ids("firefox", "140.9")
    assert "CVE-2026-7321" not in ids("firefox", "150.0") and "CVE-2026-7321" not in ids("firefox", "140.10.1")
    # Start = end elsewhere is a typo, not "everything below" (OpenSSL's CVE-2023-2650: 1.1.1 fixed in 1.1.1u).
    assert "CVE-2023-2650" not in ids("openssl", "1.1.1w")


def test_node_modules_playwright(tmp_path: Path) -> None:
    d = tmp_path / "node_modules" / "playwright-core"
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": "playwright-core", "version": "1.49.0"}))
    (d / "browsers.json").write_text(json.dumps({"browsers": [{"name": "chromium", "browserVersion": "131.0.6778.33"}]}))
    (b,) = scan_node_modules(tmp_path / "node_modules").bundled
    assert (b.distribution, b.found.library, b.found.version) == ("playwright-core", "chromium", "131.0.6778.33")
