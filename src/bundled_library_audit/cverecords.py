"""Reading CVE JSON 5 version entries into ranges (used by scripts/library-cves.py; here so that it is tested)."""

from __future__ import annotations

import re

__all__ = ["complement", "entry_range", "text_ranges"]

V = r"\d+\.\d+\.\d+[a-z]*"
_OPEN_START = {"", "0", "unspecified", "*", "n/a", "-"}


def text_ranges(ver: str) -> list[dict]:
    """OpenSSL's early records write versions as text: "Fixed in OpenSSL 1.1.1m (Affected 1.1.1-1.1.1l)", "(Affected
    3.0.0,3.0.1)", "openssl-1.1.0", "1.1.0 - 1.1.0f", "Affects OpenSSL 3.0.4". Unreadable text gives no ranges."""
    m = re.search(rf"\(Affected ({V})-({V})\)", ver) or re.fullmatch(rf"({V}) ?- ?({V})", ver)
    if m:
        return [{"introduced": m.group(1), "last_affected": m.group(2)}]
    m = re.search(rf"\(Affected ((?:{V},)*{V})\)", ver)
    if m:
        return [{"version": x} for x in m.group(1).split(",")]
    m = re.fullmatch(rf"(?:openssl-|Affects OpenSSL )({V})", ver)
    return [{"version": m.group(1)}] if m else []


def entry_range(v: dict, cna: str) -> list[dict] | None:
    """One "affected" version entry as ranges; None if its version is text that could not be read."""
    ver = str(v.get("version", "")).strip()
    start = "0" if ver.lower() in _OPEN_START else ver
    if "lessThan" in v:
        fixed = str(v["lessThan"]).strip()
        # Chrome's CNA writes {"version": X, "lessThan": X} for every version below X (only there: elsewhere start = end
        # is a typo, as in OpenSSL's CVE-2023-2650, and matches nothing).
        if ver == fixed and cna == "Chrome":
            start = "0"
        return [{"introduced": start, "fixed": fixed}]
    if "lessThanOrEqual" in v:
        return [{"introduced": start, "last_affected": str(v["lessThanOrEqual"]).strip()}]
    if ver.lower() in _OPEN_START:
        return []
    if not re.fullmatch(r"[\d.]+[a-z]*", ver):
        # A bound written in the version field ("< 85", "<= 91.0.1", Mozilla's older records).
        m = re.fullmatch(r"(<=?)\s*(\d+(?:\.\d+)*)", ver)
        if m:
            return [{"introduced": "0", ("fixed" if m.group(1) == "<" else "last_affected"): m.group(2)}]
        parsed = text_ranges(ver)
        return parsed or None
    return [{"version": ver}]


def _vkey(v: str) -> list[int]:
    return [int(x) for x in v.split(".")]


def complement(unaffected: list[tuple[str, str, bool]]) -> list[dict] | None:
    """Mozilla's records list only unaffected ranges ("140.10.1" up to and including "140.*", "150" up to "*"); every
    other version is affected: the gaps between them, as introduced/fixed pairs. Each entry is (start, end,
    end_inclusive); None if an entry cannot be read (the CVE is then reported as not read)."""
    spans = []
    for lo, hi, inclusive in unaffected:
        if not re.fullmatch(r"\d+(\.\d+)*", lo):
            return None
        if hi == "*":
            end = None
        elif inclusive and re.fullmatch(r"\d+(\.\d+)*\.\*", hi):
            parts = hi.split(".")[:-1]
            parts[-1] = str(int(parts[-1]) + 1)
            end = ".".join(parts)  # "140.*" -> below 141; "140.10.*" -> below 140.11
        elif not inclusive and re.fullmatch(r"\d+(\.\d+)*", hi):
            end = hi
        else:
            return None
        spans.append((lo, end))
    spans.sort(key=lambda x: _vkey(x[0]))
    out: list[dict] = []
    cursor: str | None = "0"
    for lo, end in spans:
        if cursor is None:
            break
        if _vkey(lo) > _vkey(cursor):
            out.append({"introduced": cursor, "fixed": lo})
        if end is None:
            cursor = None
        elif _vkey(end) > _vkey(cursor):
            cursor = end
    if cursor is not None:
        out.append({"introduced": cursor})
    return out
