"""Bundled libraries in a node_modules tree: npm packages that ship native code.

- sharp's ``@img/sharp-libvips-*`` packages bundle libvips with the libraries it uses, linked into one shared library,
  and list their versions in ``versions.json``: that list is the source.
- Other packages: compiled addons (``*.node``) are searched for statically linked libraries, and shared libraries
  shipped in the package are identified like those in wheels.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .browsers import playwright_browsers, puppeteer_browsers
from .detect import Found, identify_stream, is_extension_module, library_of, static_libraries_stream
from .scan import BUDGET, STATIC_MAX, Bundled, Scan, _siblings

__all__ = ["SHARP_NAMES", "scan_node_modules"]

# sharp-libvips versions.json names -> library names (the vulnerability data's); unlisted names are kept as they are.
SHARP_NAMES = {
    "png": "libpng", "webp": "libwebp", "tiff": "libtiff", "xml2": "libxml2", "heif": "libheif", "lcms": "lcms2",
    "exif": "libexif", "rsvg": "librsvg", "archive": "libarchive", "ffi": "libffi", "vips": "libvips",
}
# Not release versions (mozjpeg is written as a commit).
_SKIP = {"mozjpeg", "proxy-libintl"}


def _packages(root: Path):
    """Package directories under node_modules (scoped packages and nested node_modules included)."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            if not e.is_dir(follow_symlinks=False) or e.name.startswith("."):
                continue
            p = Path(e.path)
            if e.name.startswith("@"):
                stack.append(p)
            elif (p / "package.json").is_file():
                yield p
                if (p / "node_modules").is_dir():
                    stack.append(p / "node_modules")


def scan_node_modules(root: str | os.PathLike[str]) -> Scan:
    """The bundled libraries of the npm packages in a node_modules directory."""
    result = Scan()
    budget = [BUDGET]
    for pkg in _packages(Path(root)):
        try:
            meta = json.loads((pkg / "package.json").read_text("utf-8", "replace")[:1_000_000])
        except (OSError, ValueError) as e:
            result.warnings.append(f"{pkg / 'package.json'}: not read ({e})")
            continue
        if not isinstance(meta, dict):
            continue
        name, version = str(meta.get("name", pkg.name)), str(meta.get("version", ""))
        result.distributions += 1
        found: list[Bundled] = []
        # Browsers that Playwright and Puppeteer download.
        browser_files = {"playwright-core": ["browsers.json"], "puppeteer-core": ["lib/puppeteer/revisions.js", "lib/cjs/puppeteer/revisions.js", "lib/esm/puppeteer/revisions.js"]}.get(name, [])
        for rel in browser_files:
            f = pkg / rel
            if f.is_file():
                text = f.read_text("utf-8", "replace")[:1_000_000]
                parsed = playwright_browsers(text) if rel.endswith(".json") else puppeteer_browsers(text)
                result.bundled.extend(Bundled(name, version, str(f), x) for x in parsed)
                break
        manifest = pkg / "versions.json"
        if name.startswith("@img/sharp-libvips-") and manifest.is_file():
            try:
                versions = json.loads(manifest.read_text("utf-8", "replace")[:1_000_000])
            except (OSError, ValueError) as e:
                result.warnings.append(f"{manifest}: not read ({e})")
                versions = {}
            for key, ver in sorted(versions.items()) if isinstance(versions, dict) else []:
                if key in _SKIP or not isinstance(ver, str):
                    continue
                found.append(Bundled(name, version, str(manifest), Found(SHARP_NAMES.get(key, key), ver, "the package's versions.json")))
            result.bundled.extend(found)
            continue
        for dirpath, dirnames, filenames in os.walk(pkg):
            dirnames[:] = [d for d in dirnames if d != "node_modules"]
            for fn in filenames:
                path = Path(dirpath) / fn
                extension = fn.endswith(".node") or (is_extension_module(fn) and library_of(fn) is None)
                if not extension and library_of(fn) is None:
                    continue
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    size = path.stat().st_size
                    with open(path, "rb") as f:
                        if extension:
                            if size <= STATIC_MAX:
                                found.extend(Bundled(name, version, str(path), x) for x in static_libraries_stream(f, budget))
                        else:
                            x = identify_stream(fn, f, budget)
                            if x is not None:
                                found.append(Bundled(name, version, str(path), x))
                except OSError as e:
                    result.warnings.append(f"{path}: not read ({e})")
        result.bundled.extend(_siblings(found))
    return result
