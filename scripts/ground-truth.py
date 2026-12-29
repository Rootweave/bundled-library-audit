"""Precision of the version detection: install binary wheels of packages that report their bundled libraries'
versions at runtime, run the detection on the environment, and compare.
Usage: python3 -I scripts/ground-truth.py OUT.json PACKAGE==VERSION ...   (needs uv)"""
import json
import os
import subprocess
import sys
import tempfile

# Runtime probes: package -> Python code printing a JSON object {library: version} (library names as detect.py's).
PROBES = {
    "pillow": """
from PIL import features
# "jpg" is the libjpeg API level (6.2); "libjpeg_turbo" the release. zlib is left out: its runtime version can be
# the system's library rather than a bundled copy.
m = {"libwebp": "webp", "freetype": "freetype2", "libtiff": "libtiff", "libjpeg-turbo": "libjpeg_turbo",
     "lcms2": "littlecms2", "openjpeg": "jpg_2000", "harfbuzz": "harfbuzz", "libavif": "avif"}
out = {}
for lib, name in m.items():
    try:
        v = features.version(name)
    except Exception:
        v = None
    if v:
        out[lib] = v
print(json.dumps(out))""",
    "pycurl": """
import pycurl, re
v = pycurl.version
out = {}
for lib, pat in [("curl", r"libcurl/([\\d.]+)"), ("openssl", r"OpenSSL/([\\w.]+)"), ("brotli", r"brotli/([\\d.]+)"), ("zstd", r"zstd/([\\d.]+)")]:
    m = re.search(pat, v)
    if m: out[lib] = m.group(1)
print(json.dumps(out))""",
    "psycopg2-binary": """
import psycopg2.extensions as e
n = e.libpq_version()
print(json.dumps({"libpq": f"{n // 10000}.{n % 10000}" if n >= 100000 else f"{n // 10000}.{(n // 100) % 100}.{n % 100}"}))""",
    "cryptography": """
from cryptography.hazmat.backends.openssl import backend
import re
print(json.dumps({"openssl": re.match(r"OpenSSL (\\S+)", backend.openssl_version_text()).group(1)}))""",
    "lxml": """
from lxml import etree
print(json.dumps({"libxml2": ".".join(map(str, etree.LIBXML_VERSION)), "libxslt": ".".join(map(str, etree.LIBXSLT_VERSION))}))""",
    "shapely": """
import shapely
print(json.dumps({"geos": shapely.geos_version_string}))""",
    "pyzmq": """
import zmq
print(json.dumps({"zeromq": zmq.zmq_version()}))""",
}

out_file, specs = sys.argv[1], sys.argv[2:]
here = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(os.path.dirname(here), "src")
results = []
for spec in specs:
    name = spec.split("==")[0].lower()
    with tempfile.TemporaryDirectory() as d:
        venv = os.path.join(d, "venv")
        subprocess.run(["uv", "venv", "-q", "--python", "3.12", venv], check=True)
        py = os.path.join(venv, "bin", "python")
        r = subprocess.run(["uv", "pip", "install", "-q", "--python", py, "--only-binary", ":all:", spec], capture_output=True, text=True)
        if r.returncode != 0:
            results.append({"spec": spec, "error": r.stderr[-200:]})
            continue
        probe = subprocess.run([py, "-c", "import json\n" + PROBES[name]], capture_output=True, text=True)
        runtime = json.loads(probe.stdout) if probe.returncode == 0 and probe.stdout.strip() else {}
        site = subprocess.run([py, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"], capture_output=True, text=True).stdout.strip()
        det = subprocess.run([sys.executable, "-m", "bundled_library_audit", "--json", site], capture_output=True, text=True, env={**os.environ, "PYTHONPATH": src})
        rows = json.loads(det.stdout) if det.stdout.strip() else []
        dist_norm = name.replace("-binary", "")
        detected = {}
        for row in rows:
            if row["distribution"].lower().replace("_", "-").startswith(dist_norm.split("-")[0]):
                detected.setdefault(row["library"], set()).add(row["version"])
        cmp = {}
        for lib, v in runtime.items():
            got = sorted(x for x in detected.get(lib, set()) if x)
            norm = lambda x: x.rstrip(".0") if x else x  # noqa: E731
            cmp[lib] = {"runtime": v, "detected": got, "verdict": "not found" if lib not in detected else "unknown" if not got else "same" if any(g == v or norm(g) == norm(v) for g in got) else "different"}
        results.append({"spec": spec, "probe_error": probe.stderr[-200:] if probe.returncode else None, "libraries": cmp})
        print(spec, {k: (c["runtime"], c["detected"], c["verdict"]) for k, c in cmp.items()}, file=sys.stderr)
json.dump(results, open(out_file, "w"), indent=1)
