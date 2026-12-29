"""Builds src/bundled_library_audit/data/vulnerabilities.json:
- from a cvelistV5 baseline zip, the CVE records that a library's own CNA writes with version ranges (OpenSSL: CNA
  "openssl", product OpenSSL; curl: CNA "curl", product curl). Git commit ranges are left out; ranges ("version" ..
  "lessThan"/"lessThanOrEqual") and single versions are kept;
- for the other libraries, from NVD's JSON 2.0 CVE feeds (NVD_DIR/nvdcve-2.0-YYYY.json.gz), the vulnerable CPE matches
  of the library's CPE products: version bounds (versionStart/End Including/Excluding) or the version in the CPE
  name. Configurations that combine the library with a platform count as the library alone (NVD's "running on").
Usage: [NVD_DIR=DIR] python3 -I scripts/library-cves.py BASELINE.zip.zip OUT.json"""
import datetime
import glob
import gzip
import io
import json
import os
import re
import sys
import zipfile

# library: (CNA short name, product). Chrome's CNA records are Chromium's (Playwright and Puppeteer download Chromium).
SOURCES = {"openssl": ("openssl", "openssl"), "curl": ("curl", "curl"), "chromium": ("Chrome", "chrome"), "firefox": ("mozilla", "firefox")}

V = r"\d+\.\d+\.\d+[a-z]*"


def text_ranges(ver):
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


def vkey(v):
    return [int(x) for x in v.split(".")]


def complement(unaffected):
    """Mozilla's records list only unaffected ranges ("140.10.1" up to "140.*", "150" up to "*"); every other version
    is affected. The affected ranges are the gaps between them, as introduced/fixed pairs."""
    spans = []
    for lo, hi in unaffected:
        if not re.fullmatch(r"\d+(\.\d+)*", lo):
            return []
        if hi == "*":
            end = None
        elif re.fullmatch(r"\d+\.\*", hi):
            end = str(int(hi.split(".")[0]) + 1)
        elif re.fullmatch(r"\d+(\.\d+)*", hi):
            return []  # an inclusive end would need the next version: not used by Mozilla's records
        else:
            return []
        spans.append((lo, end))
    spans.sort(key=lambda x: vkey(x[0]))
    out, cursor = [], "0"
    for lo, end in spans:
        if cursor is None:
            break
        if vkey(lo) > vkey(cursor):
            out.append({"introduced": cursor, "fixed": lo})
        if end is None:
            cursor = None
        elif vkey(end) > vkey(cursor):
            cursor = end
    if cursor is not None:
        out.append({"introduced": cursor})
    return out


out = {name: [] for name in SOURCES}
unparsed = {name: set() for name in SOURCES}  # CVEs with version text that could not be read: NVD fills in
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
                    vs = [v for v in a.get("versions", []) or [] if isinstance(v, dict)]
                    if vs and all(v.get("status") == "unaffected" for v in vs):
                        ranges.extend(complement([(str(v.get("version", "")), str(v.get("lessThanOrEqual", v.get("lessThan", "")))) for v in vs]))
                        continue
                    for v in a.get("versions", []) or []:
                        if not isinstance(v, dict) or v.get("status") != "affected" or v.get("versionType") == "git":
                            continue
                        ver = str(v.get("version", "")).strip()
                        if not re.fullmatch(r"[\d.]+[a-z]*", ver) and ver not in ("", "0"):
                            parsed = text_ranges(ver)
                            if not parsed:
                                unparsed[lib].add(meta["cveId"])
                                print(f"{meta['cveId']}: version text not read: {ver!r}", file=sys.stderr)
                            ranges.extend(parsed)
                            continue
                        if "lessThan" in v:
                            fixed = str(v["lessThan"]).strip()
                            # Chrome's CNA writes {"version": X, "lessThan": X} for every version below X (only there:
                            # elsewhere start = end is a typo, as in OpenSSL's CVE-2023-2650, and matches nothing).
                            ranges.append({"introduced": "0" if ver == fixed and cna == "Chrome" else ver, "fixed": fixed})
                        elif "lessThanOrEqual" in v:
                            ranges.append({"introduced": ver, "last_affected": str(v["lessThanOrEqual"]).strip()})
                        elif ver:
                            ranges.append({"version": ver})
                if ranges:
                    cna_c = r["containers"]["cna"]
                    out[lib].append({"id": meta["cveId"], "published": meta.get("datePublished"), "summary": cna_c.get("title"), "ranges": ranges})
for lib in out:
    out[lib].sort(key=lambda x: x["id"])
# NVD: library -> CPE vendor:product pairs (products numbered with the library's releases: NVD's generic
# mit:kerberos uses protocol-era versions like 4.0 and 5.0, so only mit:kerberos_5).
NVD_PRODUCTS = {
    "libpng": ["libpng:libpng"], "libtiff": ["libtiff:libtiff"], "libjpeg-turbo": ["libjpeg-turbo:libjpeg-turbo"],
    "libwebp": ["webmproject:libwebp", "google:libwebp"], "freetype": ["freetype:freetype"],
    "libxml2": ["xmlsoft:libxml2", "gnome:libxml2"], "libxslt": ["xmlsoft:libxslt", "gnome:libxslt"],
    "sqlite": ["sqlite:sqlite"], "expat": ["libexpat_project:libexpat"], "zlib": ["zlib:zlib", "gnu:zlib"],
    "xz": ["tukaani:xz"], "zstd": ["facebook:zstandard"], "brotli": ["google:brotli"], "openjpeg": ["uclouvain:openjpeg"],
    "lcms2": ["littlecms:little_cms", "littlecms:lcms2"], "harfbuzz": ["harfbuzz_project:harfbuzz"], "ffmpeg": ["ffmpeg:ffmpeg"],
    "geos": ["osgeo:geos"], "kerberos": ["mit:kerberos_5"], "openldap": ["openldap:openldap"],
    "libsodium": ["libsodium_project:libsodium"], "zeromq": ["zeromq:libzmq", "zeromq:zeromq"], "libavif": ["aomedia:libavif"],
    "aom": ["aomedia:aomedia", "aomedia:libaom"], "cyrus-sasl": ["cmu:cyrus-sasl"],
    "qt": ["qt:qt"], "hdf5": ["hdfgroup:hdf5"], "bzip2": ["bzip:bzip2", "bzip2_project:bzip2"], "libheif": ["struktur:libheif"],
    "libvpx": ["webmproject:libvpx"], "dav1d": ["videolan:dav1d"], "nghttp2": ["nghttp2:nghttp2"], "openblas": ["openblas_project:openblas"],
    # sharp-libvips (npm) libraries.
    "cairo": ["cairographics:cairo"], "glib": ["gnome:glib"], "librsvg": ["gnome:librsvg"], "libarchive": ["libarchive:libarchive"],
    "libexif": ["libexif_project:libexif"], "pango": ["gnome:pango"], "pixman": ["pixman:pixman"], "fontconfig": ["fontconfig_project:fontconfig"],
    "libffi": ["libffi_project:libffi"], "libvips": ["libvips:libvips"], "fribidi": ["gnu:fribidi"],
}
# For the CNA libraries, NVD fills in the CVEs the CNA wrote no usable record for (curl became its own CNA in 2024).
NVD_SUPPLEMENT = {"openssl": ["openssl:openssl"], "curl": ["haxx:curl", "haxx:libcurl"]}
nvd_dir = os.environ.get("NVD_DIR")
nvd_stats = {}
if nvd_dir:
    wanted = {vp: lib for lib, vps in {**NVD_PRODUCTS, **NVD_SUPPLEMENT}.items() for vp in vps}
    found = {lib: {} for lib in {**NVD_PRODUCTS, **NVD_SUPPLEMENT}}
    for path in sorted(glob.glob(os.path.join(nvd_dir, "nvdcve-2.0-*.json.gz"))):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            items = json.load(f).get("vulnerabilities", [])
        for it in items:
            cve = it.get("cve", {})
            if cve.get("vulnStatus") == "Rejected":
                continue
            for conf in cve.get("configurations", []) or []:
                for node in conf.get("nodes", []) or []:
                    if node.get("negate"):
                        continue
                    for m in node.get("cpeMatch", []) or []:
                        if not m.get("vulnerable"):
                            continue
                        parts = str(m.get("criteria", "")).split(":")
                        if len(parts) < 6 or parts[2] != "a":
                            continue
                        lib = wanted.get(f"{parts[3]}:{parts[4]}")
                        if lib is None:
                            continue
                        r = {}
                        if parts[5] not in ("*", "-"):
                            # A version in the name (with an update field: a pre-release, kept as written).
                            r = {"version": parts[5] if parts[6] in ("*", "-", "") else f"{parts[5]}-{parts[6]}"}
                        else:
                            lo = m.get("versionStartIncluding") or m.get("versionStartExcluding") or "0"
                            if "versionEndExcluding" in m:
                                r = {"introduced": lo, "fixed": m["versionEndExcluding"]}
                            elif "versionEndIncluding" in m:
                                r = {"introduced": lo, "last_affected": m["versionEndIncluding"]}
                            elif lo != "0":
                                r = {"introduced": lo}
                            else:
                                continue  # every version, no bound: not usable
                        if "versionStartExcluding" in m:
                            r["introduced_exclusive"] = True
                        entry = found[lib].setdefault(cve["id"], {"id": cve["id"], "published": cve.get("published"), "summary": None, "ranges": []})
                        if r not in entry["ranges"]:
                            entry["ranges"].append(r)
    for lib, entries in found.items():
        if lib in NVD_SUPPLEMENT:
            have = {x["id"]: x for x in out[lib]}
            # CVEs with unreadable version text: NVD's ranges added to the CNA's.
            for cid in unparsed[lib]:
                if cid in have and cid in entries:
                    have[cid]["ranges"] += [r for r in entries[cid]["ranges"] if r not in have[cid]["ranges"]]
            extra = [e for cid, e in entries.items() if cid not in have]
            for e in extra:
                e["source"] = "nvd"
            out[lib] = sorted(out[lib] + extra, key=lambda x: x["id"])
            nvd_stats[lib] = len(extra)
        else:
            out[lib] = sorted(entries.values(), key=lambda x: x["id"])
            nvd_stats[lib] = len(entries)

# CVEs that NVD attaches to a library's product but that are not in the library as bundled (each with its reason).
EXCLUDE = {
    ("zlib", "CVE-2023-45853"): "in minizip (zlib's contrib directory), which is not part of libz",
}
for (lib, cid), _reason in EXCLUDE.items():
    out[lib] = [x for x in out.get(lib, []) if x["id"] != cid]

data = {"built": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "cvelist": release, "sources": {**{k: f"CVE records of CNA {v[0]}" + (" (and NVD for CVEs without such a record)" if nvd_dir and k in NVD_SUPPLEMENT else "") for k, v in SOURCES.items()}, **{k: f"NVD CPE configurations ({', '.join(v)})" for k, v in NVD_PRODUCTS.items() if nvd_dir}}, "excluded": {f"{lib}/{cid}": reason for (lib, cid), reason in EXCLUDE.items()},
        # The NVD CPE vendor:product of each library (for SBOMs).
        "cpe": {**{k: v[0] for k, v in NVD_PRODUCTS.items()}, **{k: v[0] for k, v in NVD_SUPPLEMENT.items()}}, "libraries": out}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(data, f, indent=0, sort_keys=True)
    f.write("\n")
print({k: len(v) for k, v in out.items()})
