"""All binary wheels (one per platform tag) of each release since SINCE: bundled library versions with known CVEs.
Usage: PYTHONPATH=src python3 platforms.py SINCE OUT.jsonl PROJECT..."""
import concurrent.futures as cf, io, json, sys, urllib.request
sys.path.insert(0, "scripts")
from survey import RangeFile
from bundled_library_audit.scan import scan_wheel
from bundled_library_audit.vulns import affected, build_image
since, out_file, projects = sys.argv[1], sys.argv[2], sys.argv[3:]
items = []
for p in projects:
    d = json.load(urllib.request.urlopen(urllib.request.Request(f"https://pypi.org/pypi/{p}/json", headers={"User-Agent": "rootweave-research"})))
    for ver, files in d["releases"].items():
        whls = [f for f in files if f["filename"].endswith(".whl") and not f.get("yanked") and f["upload_time"] >= since and "none-any" not in f["filename"]]
        seen = {}
        for f in whls:
            plat = f["filename"].rsplit("-", 1)[1][:-4]
            seen.setdefault(plat, f)  # one per platform tag (first Python tag)
        items += [(p, ver, plat, f) for plat, f in seen.items()]
def one(it):
    p, ver, plat, f = it
    try:
        b = scan_wheel(io.BufferedReader(RangeFile(f["url"]), buffer_size=1 << 16), contents={"openssl", "libpng", "libtiff", "libjpeg-turbo", "curl", "hdf5", "bzip2", "kerberos", "qt"})
        cves = sorted({v.id for x in b if x.found.version and not build_image(x.found.library, x.found.version, x.path, x.found.evidence.endswith("(statically linked)")) for v in affected(x.found.library, x.found.version)})
        return {"project": p, "version": ver, "platform": plat, "cves": cves, "libs": sorted({(x.found.library, x.found.version or "?") for x in b})}
    except Exception as e:
        return {"project": p, "version": ver, "platform": plat, "error": str(e)[:80]}
print(len(items), "wheels", file=sys.stderr)
with cf.ThreadPoolExecutor(8) as ex, open(out_file, "w") as out:
    for r in ex.map(one, items):
        out.write(json.dumps(r) + "\n")
