"""CycloneDX 1.6 JSON: the scanned distributions as components, their bundled libraries as nested components (with
the library's CPE, where the file is, and how the version was found), and the known vulnerabilities as
vulnerabilities affecting those nested components. Tools that read SBOMs (Dependency-Track, Grype) can then match the
bundled libraries with their own data too."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .vulns import cpe_product, data_info

__all__ = ["to_cyclonedx"]


def _cpe(library: str, version: str | None) -> str | None:
    vp = cpe_product(library)
    if vp is None or version is None:
        return None
    esc = re.sub(r"([^A-Za-z0-9._-])", r"\\\1", version)
    return f"cpe:2.3:a:{vp}:{esc}:*:*:*:*:*:*:*"


def to_cyclonedx(rows: list[dict]) -> dict:
    """The CycloneDX document for the CLI's rows (one per bundled library file)."""
    parents: dict[tuple[str, str], dict] = {}
    vulns: dict[str, dict] = {}
    for r in rows:
        dist, dver = r["distribution"], r["distribution_version"]
        name = re.sub(r"[-_.]+", "-", dist).lower()
        purl = f"pkg:pypi/{name}@{dver}" if dver else f"pkg:pypi/{name}"
        parent = parents.setdefault((dist, dver), {"type": "library", "bom-ref": purl, "name": dist, "version": dver, "purl": purl, "components": []})
        ref = f"{purl}#{r['library']}@{r['version'] or 'unknown'}"
        child = next((c for c in parent["components"] if c["bom-ref"] == ref), None)
        if child is None:
            child = {"type": "library", "bom-ref": ref, "name": r["library"], **({"version": r["version"]} if r["version"] else {}),
                     "evidence": {"occurrences": [], "identity": [{"field": "version", "methods": [{"technique": "binary-analysis", "confidence": 1.0 if r["version"] else 0.0, "value": r["evidence"]}]}]}}
            cpe = _cpe(r["library"], r["version"])
            if cpe:
                child["cpe"] = cpe
            if r.get("build_image"):
                child["properties"] = [{"name": "bundled-library-audit:build-image", "value": r["build_image"]}]
            parent["components"].append(child)
        child["evidence"]["occurrences"].append({"location": r["path"]})
        for cid in r["vulnerabilities"]:
            v = vulns.setdefault(cid, {"id": cid, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cid}"}, "affects": []})
            if not any(a["ref"] == ref for a in v["affects"]):
                v["affects"].append({"ref": ref})
    info = data_info()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "bundled-library-audit", "version": __version__}]},
            "properties": [{"name": "bundled-library-audit:data-built", "value": str(info["built"])}],
        },
        "components": sorted(parents.values(), key=lambda c: (c["name"].lower(), c["version"])),
        "vulnerabilities": sorted(vulns.values(), key=lambda v: v["id"]),
    }
