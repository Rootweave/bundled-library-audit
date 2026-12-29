"""Which native library a bundled file is, and which version of it.

A file is identified by its name (auditwheel, delocate and delvewheel keep the library's name and add a hash:
``libcrypto-5d91a9a8.so.1.1``, ``libwebp.7.dylib``, ``libcrypto-3-x64-5d91a9a8.dll``), its version by the most
reliable evidence the library offers: a version string compiled into it (OpenSSL, libpng, libtiff, libjpeg-turbo,
Kerberos, FFmpeg, curl), or the shared library's version number where it is the
release version (GEOS, zstd, Brotli, xz, OpenJPEG, Little CMS, libpng, zlib) or encodes it (HarfBuzz), or a release
table built from the library's upstream tags (libwebp, FreeType, ZeroMQ, libsodium, libavif). Where nothing tells the
release, the version is None: not guessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import IO, Any
from collections.abc import Callable

__all__ = ["Found", "LIBRARIES", "STATIC", "identify", "identify_stream", "is_extension_module", "library_of", "static_libraries", "static_libraries_stream"]

# Files are searched in chunks (version strings sit in read-only data, which can come after a large code section:
# FFmpeg's libavcodec has it at 12.9 MB); the overlap keeps a string that spans two chunks.
CHUNK = 8 * 1024 * 1024
OVERLAP = 4096


def first_matches(f: IO[bytes], patterns: list[re.Pattern[bytes]], budget: list[int] | None = None) -> list[re.Match[bytes] | None]:
    """The first match of each pattern in a stream, reading it once in overlapping chunks. ``budget``: a one-element
    list of bytes that may still be read (shared across files; reading stops when it is spent, and what was read is
    searched). A match that ends near a chunk's end is taken only from the next window, which holds it whole (all
    patterns match far fewer than OVERLAP bytes)."""
    found: list[re.Match[bytes] | None] = [None] * len(patterns)
    tail = b""
    while True:
        n = CHUNK if budget is None else min(CHUNK, max(0, budget[0]))
        chunk = f.read(n) if n > 0 else b""
        if budget is not None:
            budget[0] -= len(chunk)
        last = not chunk
        window = tail + chunk
        for i, p in enumerate(patterns):
            if found[i] is None:
                m = p.search(window)
                if m and (last or m.end() <= len(window) - OVERLAP):
                    found[i] = m
        if last or all(found):
            return found
        tail = window[-2 * OVERLAP:]


@dataclass(frozen=True)
class Found:
    """A bundled library: its name (as in ``LIBRARIES``), version (None if unknown) and how that was found."""

    library: str
    version: str | None
    evidence: str


@dataclass(frozen=True)
class _Library:
    name: str
    # The file's base name without the bundlers' hash and the version suffix: "libcrypto", "libpng16".
    stems: tuple[str, ...]
    # Version from the file's contents (the first match of the pattern; group 1 is the version).
    content: re.Pattern[bytes] | None = None
    # Version from the shared library's version numbers (the dotted suffix: "6.0.1" of libtiff.so.6.0.1).
    soname: Callable[[str], str | None] | None = None


def _same(v: str) -> str | None:
    return v if re.fullmatch(r"\d+\.\d+\.\d+", v) else None


def _png(v: str) -> str | None:
    # libpng16.so.16.40.0 is libpng 1.6.40.
    m = re.fullmatch(r"16\.(\d+)\.0", v)
    return f"1.6.{m.group(1)}" if m else None


def _lcms(v: str) -> str | None:
    # liblcms2.so.2.0.15 is Little CMS 2.15.
    m = re.fullmatch(r"2\.0\.(\d+)", v)
    return f"2.{m.group(1)}" if m else None


def _hb(n: int) -> str | None:
    # libharfbuzz.so.0.60730.0 is HarfBuzz 7.3.0 (its version string says so): 60000 + major*100 + minor*10 + micro.
    if n < 60000:
        return None
    rest = n - 60000
    major, minor, micro = rest // 100, (rest // 10) % 10, rest % 10
    return f"{major}.{minor}.{micro}"


# Content patterns are the ones checked against real bundled copies (see tests/test_detect.py); libraries without
# a pattern or soname rule are identified by name only (their release tables come later).
LIBRARIES: tuple[_Library, ...] = (
    # OPENSSL_VERSION_TEXT with its release date ("OpenSSL 1.1.1k  FIPS 25 Mar 2021", "OpenSSL 3.0.7-fips 1 Nov 2022");
    # BoringSSL and AWS-LC write "OpenSSL 1.1.1 (compatible; BoringSSL)" and are not OpenSSL.
    _Library("openssl", ("libcrypto", "libssl"), re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-fips)? {1,2}(?:FIPS )?\d{1,2} [A-Z][a-z]{2} \d{4}")),
    _Library("libpng", ("libpng16",), re.compile(rb"libpng version (1\.\d+\.\d+)"), _png),
    _Library("libtiff", ("libtiff",), re.compile(rb"LIBTIFF, Version (\d+\.\d+\.\d+)")),
    _Library("libjpeg-turbo", ("libjpeg", "libturbojpeg"), re.compile(rb"libjpeg-turbo version (\d+\.\d+\.\d+(?:\.\d+)?)")),
    _Library("kerberos", ("libkrb5", "libgssapi_krb5", "libk5crypto", "libkrb5support"), re.compile(rb"krb5-(\d+\.\d+(?:\.\d+)?)-final")),
    _Library("ffmpeg", ("libavcodec", "libavformat", "libavutil", "libswscale", "libswresample", "libavfilter", "libavdevice"), re.compile(rb"FFmpeg version n?(\d+\.\d+(?:\.\d+)?)(?![\w.+-])")),
    _Library("geos", ("libgeos", "libgeos_c")),
    _Library("zstd", ("libzstd",), None, _same),
    _Library("brotli", ("libbrotlicommon", "libbrotlidec", "libbrotlienc", "brotlicommon", "brotlidec", "brotlienc"), None, _same),
    _Library("xz", ("liblzma",), None, _same),
    _Library("openjpeg", ("libopenjp2",), None, _same),
    _Library("lcms2", ("liblcms2",), None, _lcms),
    _Library("harfbuzz", ("libharfbuzz",), None, lambda v: _hb(int(v.split(".")[1])) if re.fullmatch(r"0\.\d{5}\.0", v) else None),
    _Library("libwebp", ("libwebp", "libwebpdemux", "libwebpmux", "libsharpyuv")),
    _Library("freetype", ("libfreetype",)),
    _Library("libxml2", ("libxml2",)),
    _Library("libxslt", ("libxslt", "libexslt")),
    _Library("zlib", ("libz", "zlib1"), None, _same),
    # "libcurl/8.24.0" (the version text), or "libcurl 7.61.1" followed by a line break (older builds); not
    # "requires libcurl 7.19.4" and the like.
    _Library("curl", ("libcurl",), re.compile(rb"libcurl(?:/(\d+\.\d+\.\d+)(?![\w.])| (\d+\.\d+\.\d+)\r?\n)")),
    _Library("expat", ("libexpat",)),
    # The source id compiled into every copy (mapped to the release by data/sonames.json's "sqlite-source-id"), or
    # builds that number the shared library with the release (libsqlite3.so.3.53.4, pyproj's); libtool's default
    # numbering (libsqlite3.so.0.8.6) is not the release.
    _Library("sqlite", ("libsqlite3",), re.compile(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ([0-9a-f]{10})[0-9a-f]{30,54}"), lambda v: v if re.fullmatch(r"3\.\d+\.\d+", v) else None),
    _Library("openblas", ("libopenblas", "libscipy_openblas", "libscipy_openblas64_", "libopenblasp", "libopenblaso")),
    _Library("libpq", ("libpq",)),
    _Library("openldap", ("libldap", "liblber", "libldap_r")),
    _Library("cyrus-sasl", ("libsasl2",)),
    _Library("zeromq", ("libzmq",)),
    _Library("libsodium", ("libsodium",)),
    _Library("libavif", ("libavif",)),
    _Library("aom", ("libaom",)),
    # Checked against opencv-python's, h5py's, netCDF4's and pillow-heif's copies (2026-12-29).
    _Library("qt", ("libQt5Core", "libQt5Gui", "libQt5Widgets", "libQt5Test", "libQt5XcbQpa", "libQt5Network", "libQt6Core", "libQt6Gui"), re.compile(rb"Qt (\d+\.\d+\.\d+) \("), _same),
    _Library("hdf5", ("libhdf5", "libhdf5_hl"), re.compile(rb"HDF5 library version: (\d+\.\d+\.\d+)")),
    _Library("bzip2", ("libbz2",), re.compile(rb"(1\.0\.\d+), \d{1,2}-[A-Z][a-z]+-\d{4}"), _same),
    _Library("libheif", ("libheif",), None, _same),
    _Library("libvpx", ("libvpx",)),
    _Library("dav1d", ("libdav1d",)),
    _Library("nghttp2", ("libnghttp2",)),
)

_BY_STEM = {stem: lib for lib in LIBRARIES for stem in lib.stems}

# auditwheel: libcrypto-5d91a9a8.so.1.1 (also two hashes: libgfortran-040039e1-0352e75f.so.5.0.0);
# delocate: libwebp.7.dylib; delvewheel: libcrypto-3-x64-5d91a9a8.dll or libwebp-7-5d91a9a8.dll.
_ELF = re.compile(r"^(?P<stem>lib[A-Za-z0-9_+]+?)(?:-[0-9a-f]{8})*\.so(?:\.(?P<ver>\d+(?:\.\d+)*[a-z]{0,2}))?$")
_MACHO = re.compile(r"^(?P<stem>lib[A-Za-z0-9_+]+?)(?:\.(?P<ver>\d+(?:\.\d+)*))?\.dylib$")
_PE = re.compile(r"^(?P<stem>(?:lib)?[A-Za-z0-9_+]+?)(?:-\d+)?(?:-x64|-arm64)?(?:-[0-9a-f]{8,32})?\.dll$", re.I)


# OpenBLAS names its library with the release: libopenblasp-r0.3.3.so, which auditwheel makes libopenblasp-r0-<hash>.3.3.so.
_OPENBLAS = re.compile(r"^libopenblas[po]?-r(\d+)(?:-[0-9a-f]{8})?\.(\d+\.\d+)\.so$")


def library_of(filename: str) -> tuple[_Library, str | None] | None:
    """The library a bundled file's name names, and the version numbers in the name (soname suffix), or None."""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    m = _OPENBLAS.match(base)
    if m:
        return _BY_STEM["libopenblasp"], f"{m.group(1)}.{m.group(2)}"
    for pattern in (_ELF, _MACHO, _PE):
        m = pattern.match(base)
        if m:
            stem = m.group("stem")
            lib = _BY_STEM.get(stem)
            if lib is not None:
                return lib, m.groupdict().get("ver")
    return None


# Libraries whose main file's shared library version maps to releases by a table (data/sonames.json, from the
# libtool version-info at each upstream release tag: scripts/soname-tables.py): library -> its main file's stem.
_TABLE_STEMS = {"libwebp": "libwebp", "freetype": "libfreetype", "zeromq": "libzmq", "libsodium": "libsodium", "libavif": "libavif",
                "libvpx": "libvpx", "dav1d": "libdav1d", "nghttp2": "libnghttp2"}


@cache
def _tables() -> dict[str, dict[str, Any]]:
    return json.loads(resources.files(__package__).joinpath("data/sonames.json").read_text("utf-8"))


def _stem(filename: str) -> str | None:
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    for pattern in (_ELF, _MACHO, _PE):
        m = pattern.match(base)
        if m:
            return m.group("stem")
    return None


def identify(filename: str, data: bytes | None = None) -> Found | None:
    """The library a bundled file is and its version (from ``data``, the file's contents, where it says), or None."""
    named = library_of(filename)
    if named is None:
        return None
    lib, numbers = named
    m = lib.content.search(data) if data is not None and lib.content is not None else None
    return _identified(filename, lib, numbers, m)


def identify_stream(filename: str, f: IO[bytes] | None, budget: list[int] | None = None) -> Found | None:
    """identify() reading the file's contents from a stream in chunks (only if the library has a content pattern)."""
    named = library_of(filename)
    if named is None:
        return None
    lib, numbers = named
    m = first_matches(f, [lib.content], budget)[0] if f is not None and lib.content is not None else None
    return _identified(filename, lib, numbers, m)


def sqlite_release(source_id: str) -> str | None:
    """The SQLite release of a source id's check-in (its first 10 hex digits), or None if not a release's."""
    release = _tables().get("sqlite-source-id", {}).get(source_id[:10])
    return release if isinstance(release, str) else None


def _identified(filename: str, lib: _Library, numbers: str | None, m: re.Match[bytes] | None) -> Found:
    if m:
        version = next(g for g in m.groups() if g is not None).decode("ascii")
        if lib.name != "sqlite":
            return Found(lib.name, version, "version string")
        release = sqlite_release(version)
        if release is not None:
            return Found(lib.name, release, "source id")
    if numbers is not None and _TABLE_STEMS.get(lib.name) == _stem(filename):
        releases = _tables().get(lib.name, {}).get(numbers)
        if releases is not None and len(releases) == 1:
            return Found(lib.name, releases[0], f"shared library version {numbers} (release table)")
        if releases:
            return Found(lib.name, None, f"shared library version {numbers}: one of {', '.join(releases)}")
    if lib.name == "openblas" and numbers is not None and re.fullmatch(r"\d+\.\d+\.\d+", numbers):
        return Found(lib.name, numbers, "file name (release)")
    if numbers is not None and lib.soname is not None:
        version = lib.soname(numbers)
        if version is not None:
            return Found(lib.name, version, f"shared library version {numbers}")
    if lib.name == "geos" and numbers is not None and lib.stems[0] in filename:
        # libgeos.so.3.14.1 is GEOS 3.14.1 (libgeos_c's own numbering is not: libgeos_c.so.1.20.5).
        base = filename.replace("\\", "/").rsplit("/", 1)[-1]
        if re.match(r"libgeos(?:-[0-9a-f]{8})*\.(?:so|\d)", base):
            return Found(lib.name, _same(numbers), f"shared library version {numbers}")
    return Found(lib.name, None, "file name")


# Libraries linked statically into an extension module (cryptography links OpenSSL into _rust.abi3.so), recognized by
# version strings specific enough not to occur otherwise: OpenSSL's OPENSSL_VERSION_TEXT with its release date, zlib's
# copyright line. The module's name says nothing, so only such strings count.
STATIC: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("openssl", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-fips)? {1,2}(?:FIPS )?\d{1,2} [A-Z][a-z]{2} \d{4}")),
    ("zlib", re.compile(rb"(?:inflate|deflate) (1\.\d+(?:\.\d+)*) Copyright 1995-\d{4} ")),
    # Pillow's Windows wheels link these into _imaging.pyd.
    ("libpng", re.compile(rb"libpng version (1\.\d+\.\d+) - [A-Z][a-z]+ \d{1,2}, \d{4}")),
    ("libtiff", re.compile(rb"LIBTIFF, Version (\d+\.\d+\.\d+)")),
    ("libjpeg-turbo", re.compile(rb"libjpeg-turbo version (\d+\.\d+\.\d+(?:\.\d+)?) \(build \d{8}\)")),
    ("curl", re.compile(rb"libcurl/(\d+\.\d+\.\d+)(?![\w.])")),
    # SQLite's source id (the amalgamation linked into better-sqlite3, sqlite-jdbc, apsw, ...): see sqlite_release.
    ("sqlite", re.compile(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ([0-9a-f]{10})[0-9a-f]{30,54}")),
)

_EXTENSION = re.compile(r"\.(?:so|pyd|dylib|dll)(?:\.\d+)*$", re.I)


def is_extension_module(filename: str) -> bool:
    """A compiled module or shared library that is not a known bundled library (where static copies may hide)."""
    return bool(_EXTENSION.search(filename)) and library_of(filename) is None


def static_libraries(data: bytes) -> list[Found]:
    """Libraries statically linked into a module, by their version strings (one per library: the first)."""
    return _static([pattern.search(data) for _, pattern in STATIC])


def static_libraries_stream(f: IO[bytes], budget: list[int] | None = None) -> list[Found]:
    """static_libraries() reading a stream in chunks."""
    return _static(first_matches(f, [pattern for _, pattern in STATIC], budget))


def _static(matches: list[re.Match[bytes] | None]) -> list[Found]:
    out = []
    for (name, _), m in zip(STATIC, matches, strict=True):
        if not m:
            continue
        version: str | None = m.group(1).decode("ascii")
        if name == "sqlite" and version is not None:
            version = sqlite_release(version)
            if version is None:
                continue  # a date and hash that is not a SQLite release's check-in
        out.append(Found(name, version, "version string (statically linked)"))
    return out
