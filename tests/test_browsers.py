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


def test_cverecords() -> None:
    from bundled_library_audit.cverecords import complement, entry_range, text_ranges
    assert entry_range({"version": "unspecified", "lessThan": "92.0.4515.131"}, "Chrome") == [{"introduced": "0", "fixed": "92.0.4515.131"}]
    assert entry_range({"version": "148.0.7778.96", "lessThan": "148.0.7778.96"}, "Chrome") == [{"introduced": "0", "fixed": "148.0.7778.96"}]
    assert entry_range({"version": "3.1.1", "lessThan": "3.1.1"}, "openssl") == [{"introduced": "3.1.1", "fixed": "3.1.1"}]
    assert entry_range({"version": "< 85"}, "mozilla") == [{"introduced": "0", "fixed": "85"}]
    assert entry_range({"version": "gibberish"}, "openssl") is None
    assert text_ranges("Fixed in OpenSSL 1.1.1m (Affected 1.1.1-1.1.1l)") == [{"introduced": "1.1.1", "last_affected": "1.1.1l"}]
    # Unaffected: the ESR line 140.10.1 .. 140.*, and from 150 on; given unsorted.
    assert complement([("150", "*", True), ("140.10.1", "140.*", True)]) == [{"introduced": "0", "fixed": "140.10.1"}, {"introduced": "141", "fixed": "150"}]
    assert complement([("140.10.1", "140.10.*", True)]) == [{"introduced": "0", "fixed": "140.10.1"}, {"introduced": "140.11"}]
    assert complement([("x", "*", True)]) is None and complement([("1.0", "2.0", True)]) is None


def test_npm_review_cases(tmp_path: Path) -> None:
    import os
    nm = tmp_path / "node_modules"
    # pnpm: packages in .pnpm, linked from node_modules.
    real = nm / ".pnpm" / "@img+sharp-libvips-linux-x64@1.0.4" / "node_modules" / "@img" / "sharp-libvips-linux-x64"
    real.mkdir(parents=True)
    (real / "package.json").write_text(json.dumps({"name": "@img/sharp-libvips-linux-x64", "version": "1.0.4"}))
    (real / "versions.json").write_text(json.dumps({"xml": "2.13.3", "png": "1.6.43", "bad": "\x1b[31mred"}))
    (nm / "@img").mkdir()
    os.symlink(real, nm / "@img" / "sharp-libvips-linux-x64")
    # sharp's Windows package ships versions.json too.
    win = nm / "@img" / "sharp-win32-x64"
    win.mkdir()
    (win / "package.json").write_text(json.dumps({"name": "@img/sharp-win32-x64", "version": "0.35.6"}))
    (win / "versions.json").write_text(json.dumps({"png": "1.6.59"}))
    # A malformed browsers.json does not stop the scan.
    pw = nm / "playwright-core"
    pw.mkdir()
    (pw / "package.json").write_text(json.dumps({"name": "playwright-core", "version": "1.0.0"}))
    (pw / "browsers.json").write_text(json.dumps({"browsers": 5}))
    got = sorted((b.distribution, b.found.library, b.found.version) for b in scan_node_modules(nm).bundled)
    assert got == [("@img/sharp-libvips-linux-x64", "libpng", "1.6.43"), ("@img/sharp-libvips-linux-x64", "libxml2", "2.13.3"), ("@img/sharp-win32-x64", "libpng", "1.6.59")]
