"""Bundled libraries in wheel files and in installed environments.

A wheel's bundled libraries are its members that name a known library (auditwheel's ``PKG.libs/``, delocate's
``.dylibs/``, delvewheel's ``PKG.libs``, or a library a project ships next to its modules). In an installed
environment, each distribution's ``RECORD`` lists its files, so a bundled library is attributed to the
distribution that installed it.
"""

from __future__ import annotations

import csv
import io
import os
import sys
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from .detect import Found, identify, is_extension_module, library_of, static_libraries

__all__ = ["Bundled", "scan_environment", "scan_wheel"]


def _siblings(found: list[Bundled]) -> list[Bundled]:
    """Files of one library in one directory of one distribution (libssl next to libcrypto, the Kerberos libraries)
    come from one build: those without a version of their own get the others' version, if they all agree."""
    groups: dict[tuple[str, str, str], set[str]] = {}
    for b in found:
        if b.found.version is not None:
            groups.setdefault((b.distribution, os.path.dirname(b.path), b.found.library), set()).add(b.found.version)
    out = []
    for b in found:
        versions = groups.get((b.distribution, os.path.dirname(b.path), b.found.library), set())
        if b.found.version is None and len(versions) == 1:
            b = Bundled(b.distribution, b.distribution_version, b.path, Found(b.found.library, next(iter(versions)), "another file of the same library and directory"))
        out.append(b)
    return out

# Bundled libraries are rarely larger than this; bigger files are read only up to it (version strings sit early
# enough in the read-only data of every library checked so far).
MAX_READ = 64 * 1024 * 1024


@dataclass(frozen=True)
class Bundled:
    """A library file bundled by a distribution."""

    distribution: str
    distribution_version: str
    path: str
    found: Found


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


def scan_wheel(wheel: str | os.PathLike[str] | IO[bytes], contents: Iterable[str] | None = None, static: bool = True) -> list[Bundled]:
    """The bundled libraries of a wheel file (a path or a binary file object, which may be a lazy remote file).

    ``contents``: the libraries whose files are read for version strings (default: all); others are identified by
    their names only, which saves reading large files from a remote wheel. ``static``: also read the extension
    modules for statically linked libraries.
    """
    read = None if contents is None else set(contents)
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        meta = next((n for n in names if n.count("/") == 1 and n.endswith(".dist-info/METADATA")), None)
        dist, version = _metadata(z.read(meta).decode("utf-8", "replace")) if meta else ("", "")
        out = []
        for n in names:
            if static and is_extension_module(n):
                with z.open(n) as f:
                    for found in static_libraries(f.read(MAX_READ)):
                        out.append(Bundled(dist, version, n, found))
                continue
            named = library_of(n)
            if n.endswith("/") or named is None:
                continue
            data = None
            if read is None or named[0].name in read:
                with z.open(n) as f:
                    data = f.read(MAX_READ)
            found = identify(n, data)
            if found is not None:
                out.append(Bundled(dist, version, n, found))
        return _siblings(out)


def _records(site: Path) -> Iterator[tuple[str, str, list[str]]]:
    for info in sorted(site.glob("*.dist-info")):
        try:
            name, version = _metadata((info / "METADATA").read_text("utf-8", "replace"))
            rows = list(csv.reader(io.StringIO((info / "RECORD").read_text("utf-8", "replace"))))
        except OSError:
            continue
        yield name, version, [r[0] for r in rows if r]


def scan_environment(paths: Iterable[str] | None = None) -> list[Bundled]:
    """The bundled libraries of the distributions installed in ``paths`` (default: ``sys.path``'s directories)."""
    out = []
    seen: set[Path] = set()
    for p in paths if paths is not None else sys.path:
        site = Path(p or ".").resolve()
        if site in seen or not site.is_dir():
            continue
        seen.add(site)
        for name, version, files in _records(site):
            for rel in files:
                extension = is_extension_module(rel)
                if not extension and library_of(rel) is None:
                    continue
                path = (site / rel).resolve()
                try:
                    with open(path, "rb") as f:
                        data = f.read(MAX_READ)
                except OSError:
                    continue
                if extension:
                    out.extend(Bundled(name, version, str(path), found) for found in static_libraries(data))
                    continue
                found = identify(rel, data)
                if found is not None:
                    out.append(Bundled(name, version, str(path), found))
    return _siblings(out)
