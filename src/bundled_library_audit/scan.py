"""Bundled libraries in wheel files and in installed environments.

A wheel's bundled libraries are its members that name a known library (auditwheel's ``PKG.libs/``, delocate's
``.dylibs/``, delvewheel's ``PKG.libs``, or a library a project ships next to its modules); extension modules are
searched for statically linked copies. In an installed environment, each distribution's ``RECORD`` lists its files,
so a bundled library is attributed to the distribution that installed it.

Wheels and installed files are untrusted input: small files (METADATA, RECORD) are read up to a size limit, the
bytes read from one wheel or environment are capped (BUDGET), RECORD entries outside the scanned directory, and
anything that is not a regular file, are skipped, and a broken wheel or distribution is reported and skipped.
"""

from __future__ import annotations

import csv
import io
import os
import stat
import sys
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from .browsers import playwright_browsers
from .detect import Found, identify_stream, is_extension_module, library_of, static_libraries_stream

# PyPI playwright's driver names the browsers it installs.
_PLAYWRIGHT = "driver/package/browsers.json"

__all__ = ["BUDGET", "Bundled", "Scan", "scan_environment", "scan_wheel"]

# Bytes read (decompressed) per wheel or per environment at most.
BUDGET = 2 * 1024 * 1024 * 1024
# METADATA and RECORD larger than this are not read (real ones are a few KB to a few MB).
SMALL = 16 * 1024 * 1024
# Members that decompress to more than this many times their stored size are not read (zip bombs; real shared
# libraries compress 2 to 60 times): identified by name only.
MAX_RATIO = 200
# Extension modules and unknown shared libraries larger than this are not searched for static copies (CUDA libraries
# of hundreds of MB would spend the budget).
STATIC_MAX = 256 * 1024 * 1024
STATIC_EVIDENCE = "version string (statically linked)"


@dataclass(frozen=True)
class Bundled:
    """A library file bundled by a distribution."""

    distribution: str
    distribution_version: str
    path: str
    found: Found


@dataclass
class Scan:
    """The result of a scan: the bundled libraries, and what could not be read (warnings)."""

    bundled: list[Bundled] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    distributions: int = 0


def _metadata(text: str) -> tuple[str, str]:
    name = version = ""
    for line in text.splitlines():
        if not line.strip():
            break
        if line.startswith("Name:") and not name:
            name = line[5:].strip()
        elif line.startswith("Version:") and not version:
            version = line[8:].strip()
    return name, version


def _siblings(found: list[Bundled]) -> list[Bundled]:
    """Files of one library in one directory of one distribution (libssl next to libcrypto, the Kerberos libraries)
    come from one build: those without a version of their own get the others' version, if they all agree. Statically
    linked copies (inside extension modules) do not count."""
    groups: dict[tuple[str, str, str], set[str]] = {}
    for b in found:
        if b.found.version is not None and b.found.evidence != STATIC_EVIDENCE:
            groups.setdefault((b.distribution, os.path.dirname(b.path), b.found.library), set()).add(b.found.version)
    out = []
    for b in found:
        versions = groups.get((b.distribution, os.path.dirname(b.path), b.found.library), set())
        if b.found.version is None and len(versions) == 1:
            b = Bundled(b.distribution, b.distribution_version, b.path, Found(b.found.library, next(iter(versions)), "another file of the same library and directory"))
        out.append(b)
    return out


def scan_wheel(wheel: str | os.PathLike[str] | IO[bytes], contents: Iterable[str] | None = None, static: bool = True, warnings: list[str] | None = None) -> list[Bundled]:
    """The bundled libraries of a wheel file (a path or a binary file object, which may be a lazy remote file).

    ``contents``: the libraries whose files are read for version strings (default: all); others are identified by
    their names only, which saves reading large files from a remote wheel. ``static``: also search the extension
    modules for statically linked libraries. ``warnings``: gets what could not be read. Raises (zipfile.BadZipFile,
    OSError, ...) if the wheel itself cannot be read; a broken member is skipped with a warning.
    """
    warn = warnings.append if warnings is not None else (lambda _: None)
    read = None if contents is None else set(contents)
    budget = [BUDGET]
    with zipfile.ZipFile(wheel) as z:
        infos = z.infolist()
        meta = next((i for i in infos if i.filename.count("/") == 1 and i.filename.endswith(".dist-info/METADATA")), None)
        dist = version = ""
        if meta is not None:
            with z.open(meta) as f:
                dist, version = _metadata(f.read(min(meta.file_size, SMALL)).decode("utf-8", "replace"))
        out: list[Bundled] = []
        budget_noted = False
        for info in infos:
            n = info.filename
            if n.endswith("/"):
                continue
            if n.endswith(_PLAYWRIGHT) and info.file_size <= SMALL:
                out.extend(Bundled(dist, version, n, x) for x in playwright_browsers(z.read(info).decode("utf-8", "replace")))
                continue
            named = library_of(n)
            extension = static and named is None and is_extension_module(n)
            if named is None and not extension:
                continue
            bomb = info.file_size > 1024 * 1024 and info.file_size > MAX_RATIO * max(1, info.compress_size)
            readable = not bomb and budget[0] > 0
            if bomb:
                warn(f"{n}: decompresses to {info.file_size} bytes from {info.compress_size}: not read")
            elif budget[0] <= 0 and not budget_noted:
                warn(f"read budget of {BUDGET} bytes spent: later files identified by name only")
                budget_noted = True
            try:
                if extension:
                    if readable and info.file_size <= STATIC_MAX:
                        with z.open(info) as f:
                            out.extend(Bundled(dist, version, n, found) for found in static_libraries_stream(f, budget))
                    continue
                assert named is not None
                if readable and (read is None or named[0].name in read) and named[0].content is not None:
                    with z.open(info) as f:
                        found = identify_stream(n, f, budget)
                else:
                    found = identify_stream(n, None)
            except Exception as e:  # noqa: BLE001 - a broken member (zlib/lzma/bz2 errors, bad CRC, ...)
                warn(f"{n}: not read ({type(e).__name__}: {e})")
                found = identify_stream(n, None) if named is not None else None
            if found is not None:
                out.append(Bundled(dist, version, n, found))
        return _siblings(out)


def _records(site: Path, warnings: list[str]) -> Iterator[tuple[str, str, list[str]]]:
    for info in sorted(site.glob("*.dist-info")):
        try:
            with open(info / "METADATA", "rb") as f:
                name, version = _metadata(f.read(SMALL).decode("utf-8", "replace"))
            with open(info / "RECORD", "rb") as f:
                raw = f.read(SMALL + 1)
            if len(raw) > SMALL:
                warnings.append(f"{info / 'RECORD'}: larger than {SMALL} bytes, only its beginning is read")
            text = raw[:SMALL].decode("utf-8", "replace").replace("\x00", "")
            csv.field_size_limit(max(csv.field_size_limit(), SMALL))
            rows = list(csv.reader(io.StringIO(text)))
        except (OSError, csv.Error, ValueError) as e:
            warnings.append(f"{info}: not read ({e})")
            continue
        yield name or info.name, version, [r[0] for r in rows if r and r[0]]


def _prefix(site: Path) -> Path:
    """The environment prefix of a site-packages directory (prefix/lib/pythonX.Y/site-packages, prefix/Lib/site-packages):
    RECORD entries may point there (the data scheme: prefix/lib/libssl.so.3)."""
    if site.name == "site-packages":
        return site.parents[2] if site.parent.name.lower().startswith("python") and len(site.parents) > 2 else site.parent.parent
    return site


def scan_environment(paths: Iterable[str] | None = None) -> Scan:
    """The bundled libraries of the distributions installed in ``paths`` (default: ``sys.path``'s directories)."""
    result = Scan()
    budget = [BUDGET]
    seen_dirs: set[Path] = set()
    seen_files: set[Path] = set()
    for p in paths if paths is not None else sys.path:
        site = Path(p or ".").resolve()
        if site in seen_dirs or not site.is_dir():
            continue
        seen_dirs.add(site)
        found: list[Bundled] = []
        prefix = _prefix(site)
        for name, version, files in _records(site, result.warnings):
            result.distributions += 1
            for rel in files:
                if rel.endswith(_PLAYWRIGHT):
                    try:
                        with open(site / rel, "rb") as f:
                            found.extend(Bundled(name, version, str(site / rel), x) for x in playwright_browsers(f.read(SMALL).decode("utf-8", "replace")))
                    except OSError as e:
                        result.warnings.append(f"{site / rel}: not read ({e})")
                    continue
                extension = is_extension_module(rel)
                if not extension and library_of(rel) is None:
                    continue
                try:
                    # Inside the environment (by the path as written: an installer may link files from a cache, as uv
                    # does), a regular file (the link's target), once.
                    lexical = Path(os.path.normpath(site / rel))
                    if prefix != lexical and prefix not in lexical.parents:
                        result.warnings.append(f"{site / rel}: outside the environment, not read")
                        continue
                    path = lexical.resolve()
                    st = os.stat(path)
                    if path in seen_files or not stat.S_ISREG(st.st_mode):
                        continue
                    seen_files.add(path)
                    with open(path, "rb") as f:
                        if extension:
                            if st.st_size <= STATIC_MAX:
                                found.extend(Bundled(name, version, str(path), x) for x in static_libraries_stream(f, budget))
                        else:
                            x = identify_stream(rel, f, budget)
                            if x is not None:
                                found.append(Bundled(name, version, str(path), x))
                except (OSError, ValueError) as e:
                    result.warnings.append(f"{site / rel}: not read ({e})")
                    named_only = identify_stream(rel, None)
                    if named_only is not None:
                        found.append(Bundled(name, version, str(site / rel), named_only))
        result.bundled.extend(_siblings(found))
    if budget[0] <= 0:
        result.warnings.append(f"stopped reading after {BUDGET} bytes; some files were not searched")
    return result
