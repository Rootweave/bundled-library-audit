"""Builds src/bundled_library_audit/data/vulnerabilities.json from a cvelistV5 baseline zip: the CVE records that a
library's own CNA writes with version ranges (OpenSSL: CNA "openssl", product OpenSSL; curl: CNA "curl", product
curl). Git commit ranges are left out; ranges ("version" .. "lessThan"/"lessThanOrEqual") and single versions kept.
Usage: python3 -I scripts/library-cves.py BASELINE.zip.zip OUT.json"""
import datetime
import io
import json
import sys
import zipfile

SOURCES = {"openssl": ("openssl", "openssl"), "curl": ("curl", "curl")}  # library: (CNA short name, product)

out = {name: [] for name in SOURCES}
with zipfile.ZipFile(sys.argv[1]) as outer:
    inner = next(x for x in outer.namelist() if x.endswith(".zip"))
    release = inner
    with zipfile.ZipFile(io.BytesIO(outer.read(inner))) as z:
        for n in z.namelist():
            if not n.endswith(".json") or "/CVE-" not in n:
                continue
            raw = z.read(n)
            if not any(f'"{cna}"'.encode() in raw for cna, _ in SOURCES.values()):
                continue
            r = json.loads(raw)
            meta = r.get("cveMetadata", {})
            if meta.get("state") != "PUBLISHED":
                continue
            for lib, (cna, product) in SOURCES.items():
                if meta.get("assignerShortName") != cna:
                    continue
                ranges = []
                for a in r["containers"]["cna"].get("affected", []) or []:
                    if str(a.get("product", "")).strip().lower() != product:
                        continue
                    for v in a.get("versions", []) or []:
                        if not isinstance(v, dict) or v.get("status") != "affected" or v.get("versionType") == "git":
                            continue
                        ver = str(v.get("version", "")).strip()
                        if "lessThan" in v:
                            ranges.append({"introduced": ver, "fixed": str(v["lessThan"]).strip()})
                        elif "lessThanOrEqual" in v:
                            ranges.append({"introduced": ver, "last_affected": str(v["lessThanOrEqual"]).strip()})
                        elif ver:
                            ranges.append({"version": ver})
                if ranges:
                    cna_c = r["containers"]["cna"]
                    out[lib].append({"id": meta["cveId"], "published": meta.get("datePublished"), "summary": cna_c.get("title"), "ranges": ranges})
for lib in out:
    out[lib].sort(key=lambda x: x["id"])
data = {"built": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "cvelist": release, "sources": {k: f"CVE records of CNA {v[0]}" for k, v in SOURCES.items()}, "libraries": out}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(data, f, separators=(",", ":"), sort_keys=True)
    f.write("\n")
print({k: len(v) for k, v in out.items()})
