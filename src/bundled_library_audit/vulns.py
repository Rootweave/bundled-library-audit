"""Known vulnerabilities of libraries, by library version (data/vulnerabilities.json, built by
scripts/library-cves.py from the CVE records the libraries' own CNAs write, or NVD's CPE configurations)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources

__all__ = ["BUILD_IMAGE_VERSIONS", "Vulnerability", "affected", "build_image", "version_key"]

# Library versions that the manylinux build images' distributions package (manylinux2014: CentOS 7; manylinux_2_28:
# AlmaLinux 8; manylinux_2_34: AlmaLinux 9): auditwheel copies such a library from the image when a project links the
# system's copy. Those distribution packages carry backported fixes that the upstream version number does not show,
# so upstream vulnerabilities are not reported for them.
BUILD_IMAGE_VERSIONS: dict[tuple[str, str], str] = {
    ("kerberos", "1.15.1"): "CentOS 7 (manylinux2014)",
    ("kerberos", "1.18.2"): "AlmaLinux 8 (manylinux_2_28)",
    ("kerberos", "1.21.1"): "AlmaLinux 9 (manylinux_2_34)",
    ("openssl", "1.0.2k"): "CentOS 7 (manylinux2014)",
    ("openssl", "1.1.1k"): "AlmaLinux 8 (manylinux_2_28)",
    ("openssl", "3.0.7"): "AlmaLinux 9 (manylinux_2_34)",
    ("curl", "7.29.0"): "CentOS 7 (manylinux2014)",
    ("curl", "7.61.1"): "AlmaLinux 8 (manylinux_2_28)",
    ("curl", "7.76.1"): "AlmaLinux 9 (manylinux_2_34)",
    ("libxml2", "2.9.1"): "CentOS 7 (manylinux2014)",
    ("libxml2", "2.9.7"): "AlmaLinux 8 (manylinux_2_28)",
    ("libxml2", "2.9.13"): "AlmaLinux 9 (manylinux_2_34)",
}


def build_image(library: str, version: str, path: str = "libx.so", static: bool = False) -> str | None:
    """The manylinux build image whose distribution packages this library version (backports possible), or None.
    Only for Linux shared libraries bundled as files (libX-hash.so.N): a statically linked copy, or a macOS or Windows
    library of the same version, is a build from source."""
    base = path.replace("\\", "/").rsplit("/", 1)[-1]
    if static or not re.match(r"lib[\w+]+(?:-[0-9a-f]{8})*\.so(?:\.|$)", base):
        return None
    return BUILD_IMAGE_VERSIONS.get((library, version))


@dataclass(frozen=True)
class Vulnerability:
    id: str
    summary: str | None
    published: str | None


def version_key(library: str, version: str) -> tuple[object, ...] | None:
    """A sort key for a library's release version, or None if it is not one.

    OpenSSL: numbers, then the letter suffix by length and value (1.1.1w < 1.1.1za); others: dotted numbers.
    """
    v = version.strip()
    if library == "openssl":
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)([a-z]*)", v)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), len(m.group(4)), m.group(4)) if m else None
    if not re.fullmatch(r"\d+(\.\d+)*", v):
        return None
    parts = [int(x) for x in v.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


@cache
def _file() -> dict:
    return json.loads(resources.files(__package__).joinpath("data/vulnerabilities.json").read_text("utf-8"))


def _data() -> dict[str, list[dict]]:
    return _file()["libraries"]


def cpe_product(library: str) -> str | None:
    """The NVD CPE "vendor:product" of a library (openssl:openssl, webmproject:libwebp), or None."""
    return _file().get("cpe", {}).get(library)


def data_info() -> dict[str, str | None]:
    """When the vulnerability data was built and from which cvelistV5 release."""
    d = _file()
    return {"built": d.get("built"), "cvelist": d.get("cvelist")}


def _in(library: str, key: tuple[object, ...], r: dict) -> bool:
    if "version" in r:
        return version_key(library, r["version"]) == key
    lo = version_key(library, r.get("introduced", "")) if r.get("introduced") not in (None, "", "0") else ()
    if lo is None:
        return False
    above = lo < key if r.get("introduced_exclusive") else lo <= key
    if "fixed" in r:
        hi = version_key(library, r["fixed"])
        return hi is not None and above and key < hi
    if "last_affected" in r:
        hi = version_key(library, r["last_affected"])
        return hi is not None and above and key <= hi
    return above  # no end: every version from the start


def affected(library: str, version: str) -> list[Vulnerability]:
    """The known vulnerabilities of ``library`` whose affected versions include ``version`` (empty if the library has
    no data or the version is not one of its release versions)."""
    key = version_key(library, version)
    if key is None:
        return []
    return [Vulnerability(v["id"], v.get("summary"), v.get("published")) for v in _data().get(library, []) if any(_in(library, key, r) for r in v["ranges"])]


def has_data(library: str) -> bool:
    return library in _data()
