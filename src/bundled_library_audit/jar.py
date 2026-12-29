"""Bundled native libraries in Java archives (JNI libraries shipped in JARs: sqlite-jdbc's libsqlitejdbc.so with SQLite
linked in, netty-tcnative, zstd-jni, rocksdbjni, ...). A JAR is named by its Maven coordinates (META-INF/maven/
GROUP/ARTIFACT/pom.properties) or else its file name; nested JARs (Spring Boot's BOOT-INF/lib/) are read one level
deep."""

from __future__ import annotations

import io
import os
import re
import zipfile
from typing import IO

from .detect import identify_stream, library_of, static_libraries_stream
from .scan import BUDGET, MAX_RATIO, SMALL, STATIC_MAX, Bundled, _siblings

__all__ = ["scan_jar"]

_NATIVE = re.compile(r"\.(?:so(?:\.\d+)*|dll|dylib|jnilib)$", re.I)
# Nested JARs read into memory up to this size.
NESTED_MAX = 256 * 1024 * 1024


def _coordinates(z: zipfile.ZipFile, fallback: str) -> tuple[str, str]:
    props = [i for i in z.infolist() if re.fullmatch(r"META-INF/maven/[^/]+/[^/]+/pom\.properties", i.filename)]
    if len(props) == 1 and props[0].file_size <= SMALL:
        text = z.read(props[0]).decode("utf-8", "replace")
        kv = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
        if kv.get("groupId") and kv.get("artifactId"):
            return f"{kv['groupId'].strip()}:{kv['artifactId'].strip()}", kv.get("version", "").strip()
    m = re.fullmatch(r"(.+?)-(\d[\w.\-]*)\.jar", fallback)
    return (m.group(1), m.group(2)) if m else (fallback, "")


def scan_jar(jar: str | os.PathLike[str] | IO[bytes], name: str | None = None, warnings: list[str] | None = None, _depth: int = 0, _budget: list[int] | None = None) -> list[Bundled]:
    """The native libraries bundled in a JAR (and in the JARs nested in it)."""
    warn = warnings.append if warnings is not None else (lambda _: None)
    budget = _budget if _budget is not None else [BUDGET]
    label = name or (os.path.basename(os.fspath(jar)) if not hasattr(jar, "read") else "archive.jar")
    out: list[Bundled] = []
    with zipfile.ZipFile(jar) as z:
        dist, version = _coordinates(z, label)
        found: list[Bundled] = []
        for info in z.infolist():
            n = info.filename
            if info.file_size > 1024 * 1024 and info.file_size > MAX_RATIO * max(1, info.compress_size):
                warn(f"{label}!{n}: decompresses to {info.file_size} bytes from {info.compress_size}: not read")
                continue
            try:
                if n.lower().endswith(".jar") and _depth == 0 and info.file_size <= NESTED_MAX and budget[0] > 0:
                    data = z.read(info)
                    budget[0] -= len(data)
                    out.extend(scan_jar(io.BytesIO(data), os.path.basename(n), warnings, _depth + 1, budget))
                    continue
                if not _NATIVE.search(n) or budget[0] <= 0:
                    continue
                named = library_of(n)
                with z.open(info) as f:
                    if named is not None:
                        x = identify_stream(n, f, budget)
                        if x is not None:
                            found.append(Bundled(dist, version, f"{label}!{n}", x))
                    elif info.file_size <= STATIC_MAX:
                        found.extend(Bundled(dist, version, f"{label}!{n}", x) for x in static_libraries_stream(f, budget))
            except Exception as e:  # noqa: BLE001 - a broken member
                warn(f"{label}!{n}: not read ({type(e).__name__}: {e})")
        out.extend(_siblings(found))
    return out
