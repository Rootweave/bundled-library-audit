"""Which native library a bundled file is, and which version of it.

A file is identified by its name (auditwheel, delocate and delvewheel keep the library's name and add a hash:
``libcrypto-5d91a9a8.so.1.1``, ``libwebp.7.dylib``, ``libcrypto-3-x64-5d91a9a8.dll``), its version by the most
reliable evidence the library offers: a version string compiled into it (OpenSSL, libpng, libtiff, libjpeg-turbo,
Kerberos, FFmpeg, curl), or the shared library's version number where it is the
release version (GEOS, zstd, Brotli, xz, OpenJPEG, Little CMS, libpng) or encodes it (HarfBuzz). Where neither
tells the release (libwebp, libtiff and FreeType number their sonames independently of releases), the version is
None: not guessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Callable

__all__ = ["Found", "LIBRARIES", "STATIC", "identify", "is_extension_module", "library_of", "static_libraries"]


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
    _Library("openssl", ("libcrypto", "libssl"), re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})[ \x00]")),
    _Library("libpng", ("libpng16",), re.compile(rb"libpng version (1\.\d+\.\d+)"), _png),
    _Library("libtiff", ("libtiff",), re.compile(rb"LIBTIFF, Version (\d+\.\d+\.\d+)")),
    _Library("libjpeg-turbo", ("libjpeg", "libturbojpeg"), re.compile(rb"libjpeg-turbo version (\d+\.\d+\.\d+(?:\.\d+)?)")),
    _Library("kerberos", ("libkrb5", "libgssapi_krb5", "libk5crypto", "libkrb5support"), re.compile(rb"krb5-(\d+\.\d+(?:\.\d+)?)-final")),
    _Library("ffmpeg", ("libavcodec", "libavformat", "libavutil", "libswscale", "libswresample", "libavfilter", "libavdevice"), re.compile(rb"FFmpeg version n?(\d+\.\d+(?:\.\d+)?)")),
    _Library("geos", ("libgeos", "libgeos_c")),
    _Library("zstd", ("libzstd",), None, _same),
    _Library("brotli", ("libbrotlicommon", "libbrotlidec", "libbrotlienc"), None, _same),
    _Library("xz", ("liblzma",), None, _same),
    _Library("openjpeg", ("libopenjp2",), None, _same),
    _Library("lcms2", ("liblcms2",), None, _lcms),
    _Library("harfbuzz", ("libharfbuzz",), None, lambda v: _hb(int(v.split(".")[1])) if re.fullmatch(r"0\.\d{5}\.0", v) else None),
    _Library("libwebp", ("libwebp", "libwebpdemux", "libwebpmux", "libsharpyuv")),
    _Library("freetype", ("libfreetype",)),
    _Library("libxml2", ("libxml2",)),
    _Library("libxslt", ("libxslt", "libexslt")),
    _Library("zlib", ("libz",)),
    _Library("curl", ("libcurl",), re.compile(rb"libcurl[/ ](\d+\.\d+\.\d+)")),
    _Library("expat", ("libexpat",)),
    # Builds that number the shared library with the release (libsqlite3.so.3.53.4, pyproj's); libtool's default
    # numbering (libsqlite3.so.0.8.6) is not the release.
    _Library("sqlite", ("libsqlite3",), None, lambda v: v if re.fullmatch(r"3\.\d+\.\d+", v) else None),
    _Library("openblas", ("libopenblas", "libscipy_openblas", "libscipy_openblas64_")),
    _Library("libpq", ("libpq",)),
    _Library("openldap", ("libldap", "liblber", "libldap_r")),
    _Library("cyrus-sasl", ("libsasl2",)),
    _Library("zeromq", ("libzmq",)),
    _Library("libsodium", ("libsodium",)),
    _Library("libavif", ("libavif",)),
    _Library("aom", ("libaom",)),
)

_BY_STEM = {stem: lib for lib in LIBRARIES for stem in lib.stems}

# auditwheel: libcrypto-5d91a9a8.so.1.1 (also two hashes: libgfortran-040039e1-0352e75f.so.5.0.0);
# delocate: libwebp.7.dylib; delvewheel: libcrypto-3-x64-5d91a9a8.dll or libwebp-7-5d91a9a8.dll.
_ELF = re.compile(r"^(?P<stem>lib[A-Za-z0-9_+]+?)(?:-[0-9a-f]{8})*\.so(?:\.(?P<ver>\d+(?:\.\d+)*[a-z]{0,2}))?$")
_MACHO = re.compile(r"^(?P<stem>lib[A-Za-z0-9_+]+?)(?:\.(?P<ver>\d+(?:\.\d+)*))?\.dylib$")
_PE = re.compile(r"^(?P<stem>(?:lib)?[A-Za-z0-9_+]+?)(?:-\d+)?(?:-x64|-arm64)?(?:-[0-9a-f]{8,32})?\.dll$", re.I)


def library_of(filename: str) -> tuple[_Library, str | None] | None:
    """The library a bundled file's name names, and the version numbers in the name (soname suffix), or None."""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    for pattern in (_ELF, _MACHO, _PE):
        m = pattern.match(base)
        if m:
            stem = m.group("stem")
            lib = _BY_STEM.get(stem) or (_BY_STEM.get(f"lib{stem}") if not stem.startswith("lib") else None)
            if lib is not None:
                return lib, m.groupdict().get("ver")
    return None


# Libraries whose main file's shared library version maps to releases by a table (data/sonames.json, from the
# libtool version-info at each upstream release tag: scripts/soname-tables.py): library -> its main file's stem.
_TABLE_STEMS = {"libwebp": "libwebp", "freetype": "libfreetype", "zeromq": "libzmq", "libsodium": "libsodium", "libavif": "libavif"}


@cache
def _tables() -> dict[str, dict[str, list[str]]]:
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
    if data is not None and lib.content is not None:
        m = lib.content.search(data)
        if m:
            version = m.group(1).decode("ascii")
            return Found(lib.name, version, "version string")
    if numbers is not None and _TABLE_STEMS.get(lib.name) == _stem(filename):
        releases = _tables().get(lib.name, {}).get(numbers)
        if releases is not None and len(releases) == 1:
            return Found(lib.name, releases[0], f"shared library version {numbers} (release table)")
        if releases:
            return Found(lib.name, None, f"shared library version {numbers}: one of {', '.join(releases)}")
    if numbers is not None and lib.soname is not None:
        version = lib.soname(numbers)
        if version is not None:
            return Found(lib.name, version, f"shared library version {numbers}")
    if lib.name == "geos" and numbers is not None and lib.stems[0] in filename:
        # libgeos.so.3.14.1 is GEOS 3.14.1 (libgeos_c's own numbering is not: libgeos_c.so.1.20.5).
        base = filename.replace("\\", "/").rsplit("/", 1)[-1]
        if base.startswith("libgeos-") or base.startswith("libgeos.so"):
            return Found(lib.name, _same(numbers), f"shared library version {numbers}")
    return Found(lib.name, None, "file name")


# Libraries linked statically into an extension module (cryptography links OpenSSL into _rust.abi3.so), recognized by
# version strings specific enough not to occur otherwise: OpenSSL's OPENSSL_VERSION_TEXT with its release date, zlib's
# copyright line. The module's name says nothing, so only such strings count.
STATIC: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("openssl", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2}) {1,2}\d{1,2} [A-Z][a-z]{2} \d{4}")),
    ("zlib", re.compile(rb"(?:inflate|deflate) (1\.\d+(?:\.\d+)*) Copyright 1995-\d{4} ")),
    # Pillow's Windows wheels link these into _imaging.pyd.
    ("libpng", re.compile(rb"libpng version (1\.\d+\.\d+) - [A-Z][a-z]+ \d{1,2}, \d{4}")),
    ("libtiff", re.compile(rb"LIBTIFF, Version (\d+\.\d+\.\d+)")),
    ("libjpeg-turbo", re.compile(rb"libjpeg-turbo version (\d+\.\d+\.\d+(?:\.\d+)?) \(build \d{8}\)")),
    ("curl", re.compile(rb"libcurl/(\d+\.\d+\.\d+)")),
)

_EXTENSION = re.compile(r"\.(?:so|pyd|dylib)(?:\.\d+)*$")


def is_extension_module(filename: str) -> bool:
    """A compiled module or shared library that is not a known bundled library (where static copies may hide)."""
    return bool(_EXTENSION.search(filename)) and library_of(filename) is None


def static_libraries(data: bytes) -> list[Found]:
    """Libraries statically linked into a module, by their version strings (one per library: the first)."""
    out = []
    for name, pattern in STATIC:
        m = pattern.search(data)
        if m:
            out.append(Found(name, m.group(1).decode("ascii"), "version string (statically linked)"))
    return out
