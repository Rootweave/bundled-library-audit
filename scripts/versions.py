"""For projects that bundle native libraries: the libraries and versions in the manylinux x86_64 wheel of each release
since a date, read remotely (zip directory and the members whose versions come from their contents).
Usage: python3 -I scripts/versions.py SINCE OUT.jsonl PROJECT...   (run with PYTHONPATH=src)"""
import concurrent.futures as cf
import io
import json
import sys
import urllib.request

sys.path.insert(0, "src")
from bundled_library_audit.scan import scan_wheel  # noqa: E402

sys.path.insert(0, "scripts")
from survey import RangeFile, pick  # noqa: E402

CONTENTS = {"openssl", "libpng", "libtiff", "libjpeg-turbo", "kerberos", "curl", "qt", "hdf5", "bzip2"}


def releases(project, since):
    with urllib.request.urlopen(urllib.request.Request(f"https://pypi.org/pypi/{project}/json", headers={"User-Agent": "rootweave-research"}), timeout=30) as r:
        d = json.load(r)
    out = []
    for version, files in d["releases"].items():
        f = pick([x for x in files if not x.get("yanked")])
        if f and f["upload_time"] >= since:
            out.append((project, version, f))
    return out


def one(item):
    project, version, f = item
    try:
        bundled = scan_wheel(io.BufferedReader(RangeFile(f["url"]), buffer_size=1 << 16), contents=CONTENTS)
        libs = sorted({(b.found.library, b.found.version) for b in bundled}, key=lambda x: (x[0], x[1] or ""))
        return {"project": project, "version": version, "uploaded": f["upload_time"][:10], "wheel": f["filename"], "libraries": libs}
    except Exception as e:  # noqa: BLE001
        return {"project": project, "version": version, "error": str(e)[:120]}


since, out_file, projects = sys.argv[1], sys.argv[2], sys.argv[3:]
items = [x for p in projects for x in releases(p, since)]
print(len(items), "wheels", file=sys.stderr)
with cf.ThreadPoolExecutor(8) as ex, open(out_file, "w") as out:
    for res in ex.map(one, items):
        out.write(json.dumps(res) + "\n")
        out.flush()
