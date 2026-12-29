"""Bundled libraries in a node_modules tree: npm packages that ship native code.

- sharp's ``@img/sharp-libvips-*`` packages bundle libvips with the libraries it uses, linked into one shared library,
  and list their versions in ``versions.json``: that list is the source.
- Other packages: compiled addons (``*.node``) are searched for statically linked libraries, and shared libraries
  shipped in the package are identified like those in wheels.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .browsers import playwright_browsers, puppeteer_browsers
from .detect import Found, identify_stream, is_extension_module, library_of, static_libraries_stream
from .scan import BUDGET, STATIC_MAX, Bundled, Scan, _siblings

__all__ = ["SHARP_NAMES", "scan_node_modules"]

# sharp-libvips versions.json names -> library names (the vulnerability data's); unlisted names are kept as they are.
SHARP_NAMES = {
    "png": "libpng", "webp": "libwebp", "tiff": "libtiff", "xml2": "libxml2", "xml": "libxml2", "heif": "libheif", "lcms": "lcms2",
    "exif": "libexif", "rsvg": "librsvg", "archive": "libarchive", "ffi": "libffi", "vips": "libvips",
}
# Not release versions (mozjpeg is written as a commit).
_SKIP = {"mozjpeg", "proxy-libintl"}
# Packages that ship sharp's versions.json next to libvips (Linux and macOS: sharp-libvips-*; Windows and wasm: the
# sharp-* binding packages themselves).
_SHARP = re.compile(r"^@img/(?:sharp-libvips-.+|sharp-win32-.+|sharp-wasm32)$")
_VERSION = re.compile(r"^[\w.+-]{1,64}$")
_SMALL = 1_000_000


def _read(path: Path) -> str:
    with open(path, "rb") as f:
        return f.read(_SMALL).decode("utf-8", "replace")


def _packages(root: Path):
    """Package directories under node_modules: scoped packages, nested node_modules, and pnpm's layout (packages in
    node_modules/.pnpm/NAME@VERSION/node_modules/, reached through symlinks); each real directory once."""
    stack = [root]
    seen: set[str] = set()
    while stack:
        d = stack.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=True):
                    continue
            except OSError:
                continue
            p = Path(e.path)
            if e.name == ".pnpm":
                stack.extend(sorted(x / "node_modules" for x in p.iterdir() if (x / "node_modules").is_dir()))
                continue
            if e.name.startswith("."):
                continue
            if e.name.startswith("@"):
                stack.append(p)
                continue
            if (p / "package.json").is_file():
                real = os.path.realpath(p)
                if real in seen:
                    continue
                seen.add(real)
                yield p
                if (p / "node_modules").is_dir():
                    stack.append(p / "node_modules")


def scan_node_modules(root: str | os.PathLike[str]) -> Scan:
    """The bundled libraries of the npm packages in a node_modules directory."""
    result = Scan()
    budget = [BUDGET]
    for pkg in _packages(Path(root)):
        try:
            meta = json.loads(_read(pkg / "package.json"))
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
                text = _read(f)
                parsed = playwright_browsers(text) if rel.endswith(".json") else puppeteer_browsers(text)
                result.bundled.extend(Bundled(name, version, str(f), x) for x in parsed)
                break
        manifest = pkg / "versions.json"
        # sharp before 0.33 downloaded libvips into node_modules/sharp/vendor/VERSION/PLATFORM/versions.json.
        if name == "sharp" and not manifest.is_file():
            manifest = next(iter(sorted((pkg / "vendor").glob("*/*/versions.json"))), manifest) if (pkg / "vendor").is_dir() else manifest
        if (_SHARP.match(name) or name == "sharp") and manifest.is_file():
            try:
                versions = json.loads(_read(manifest))
            except (OSError, ValueError) as e:
                result.warnings.append(f"{manifest}: not read ({e})")
                versions = {}
            for key, ver in sorted(versions.items()) if isinstance(versions, dict) else []:
                if key in _SKIP or not isinstance(ver, str) or not _VERSION.match(ver) or not _VERSION.match(str(key)):
                    continue
                found.append(Bundled(name, version, str(manifest), Found(SHARP_NAMES.get(str(key), str(key)), ver, "the package's versions.json")))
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

