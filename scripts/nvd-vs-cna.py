"""Precision of NVD-derived ranges, measured on the libraries whose own CNA writes ranges (OpenSSL, curl): for each
release version of the library seen in the CNA data, the CVEs NVD's CPE configurations put it in vs the CVEs the
CNA's records put it in (only CVEs present in both sources).
Usage: NVD_DIR=DIR python3 -I scripts/nvd-vs-cna.py BASELINE.zip.zip"""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, "src")
from bundled_library_audit.vulns import _in, version_key  # noqa: E402

tmp = tempfile.mkdtemp()
cna_file, nvd_file = os.path.join(tmp, "cna.json"), os.path.join(tmp, "nvd.json")
env = {k: v for k, v in os.environ.items() if k != "NVD_DIR"}
subprocess.run([sys.executable, "-I", "scripts/library-cves.py", sys.argv[1], cna_file], check=True, env=env, capture_output=True)
# The same script with OpenSSL and curl taken from NVD instead (a patched copy of its tables).
src = open("scripts/library-cves.py").read().replace('SOURCES = {"openssl": ("openssl", "openssl"), "curl": ("curl", "curl")}', "SOURCES = {}")
src = src.replace('NVD_PRODUCTS = {', 'NVD_PRODUCTS = {"openssl": ["openssl:openssl"], "curl": ["haxx:curl", "haxx:libcurl"], ')
patched = os.path.join(tmp, "nvd-variant.py")
open(patched, "w").write(src)
subprocess.run([sys.executable, "-I", patched, sys.argv[1], nvd_file], check=True, capture_output=True)
cna = json.load(open(cna_file))["libraries"]
nvd = json.load(open(nvd_file))["libraries"]
for lib in ("openssl", "curl"):
    c = {x["id"]: x for x in cna[lib]}
    n = {x["id"]: x for x in nvd[lib]}
    common = sorted(set(c) & set(n))
    versions = sorted({r[k] for x in c.values() for r in x["ranges"] for k in ("introduced", "fixed", "version") if k in r and version_key(lib, r[k]) is not None}, key=lambda v: version_key(lib, v))
    agree = extra = missing = both_true = 0
    per_cve_same = 0
    for v in versions:
        key = version_key(lib, v)
        for cid in common:
            a = any(_in(lib, key, r) for r in c[cid]["ranges"])
            b = any(_in(lib, key, r) for r in n[cid]["ranges"])
            agree += a == b
            extra += b and not a
            missing += a and not b
            both_true += a and b
    total = agree + extra + missing
    print(f"{lib}: CNA {len(c)} CVEs, NVD {len(n)}, both {len(common)}; {len(versions)} versions x {len(common)} CVEs = {total} decisions: "
          f"agree {agree} ({100 * agree / total:.2f}%), NVD says affected where the CNA does not {extra}, NVD misses {missing}")
    same = sum(1 for cid in common if all(any(_in(lib, version_key(lib, v), r) for r in c[cid]["ranges"]) == any(_in(lib, version_key(lib, v), r) for r in n[cid]["ranges"]) for v in versions))
    print(f"   affected decisions: precision {100 * both_true / (both_true + extra):.1f}% (of NVD's), recall {100 * both_true / (both_true + missing):.1f}% (of the CNA's); CVEs with the same affected set: {same} of {len(common)}")
