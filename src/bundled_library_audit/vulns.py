"""Known vulnerabilities of libraries, by library version (data/vulnerabilities.json, built by
scripts/library-cves.py from the CVE records the libraries' own CNAs write, or NVD's CPE configurations)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources

__all__ = ["Vulnerability", "affected", "version_key"]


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
def _data() -> dict[str, list[dict]]:
    text = resources.files(__package__).joinpath("data/vulnerabilities.json").read_text("utf-8")
    return json.loads(text)["libraries"]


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
