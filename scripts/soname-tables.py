"""Builds src/bundled_library_audit/data/sonames.json: for libraries whose shared library numbers are not their
release numbers, the libtool version-info of each release tag (from the upstream repository at that tag), as the
Linux shared library version it gives (libX.so.(current-age).(age).(revision)) -> releases.
Usage: GH_TOKEN=... python3 -I scripts/soname-tables.py OUT.json"""
import json
import re
import subprocess
import sys
import urllib.request

def libtool(pattern):
    """version-info current:revision:age -> the Linux shared library version (current-age).age.revision."""
    def f(text):
        m = re.search(pattern, text)
        if not m:
            return None
        current, revision, age = (int(x) for x in m.groups())
        return f"{current - age}.{age}.{revision}"
    return f


def cmake_avif(text):
    parts = [re.search(rf"set\(LIBRARY_VERSION_{k} (\d+)\)", text) for k in ("MAJOR", "MINOR", "PATCH")]
    return ".".join(p.group(1) for p in parts) if all(parts) else None


def three(a, b, c):
    """MAJOR.MINOR.PATCH from three assignments (libvpx's libs.mk, dav1d's version.h)."""
    def f(text):
        ms = [re.search(p, text) for p in (a, b, c)]
        return ".".join(m.group(1) for m in ms) if all(ms) else None
    return f


def nghttp2(text):
    ms = [re.search(rf"AC_SUBST\({k}, (\d+)\)", text) for k in ("LT_CURRENT", "LT_REVISION", "LT_AGE")]
    if not all(ms):
        return None
    current, revision, age = (int(m.group(1)) for m in ms)
    return f"{current - age}.{age}.{revision}"


# library: (GitHub repository, tag pattern -> release, file at the tag, shared library version from the file)
TABLES = {
    "libwebp": ("webmproject/libwebp", r"^v(\d+\.\d+\.\d+)$", "src/Makefile.am", libtool(r"libwebp_la_LDFLAGS[^\n]*-version-info (\d+):(\d+):(\d+)")),
    "freetype": ("freetype/freetype", r"^VER-(\d+)-(\d+)-(\d+)$", "builds/unix/configure.raw", libtool(r"version_info='(\d+):(\d+):(\d+)'")),
    "zeromq": ("zeromq/libzmq", r"^v(\d+\.\d+\.\d+)$", "configure.ac", libtool(r'LTVER="(\d+):(\d+):(\d+)"')),
    "libsodium": ("jedisct1/libsodium", r"^(\d+\.\d+\.\d+)-RELEASE$", "configure.ac", libtool(r"SODIUM_LIBRARY_VERSION=(\d+):(\d+):(\d+)")),
    "libavif": ("AOMediaCodec/libavif", r"^v(\d+\.\d+\.\d+)$", "CMakeLists.txt", cmake_avif),
    "libvpx": ("webmproject/libvpx", r"^v(\d+\.\d+\.\d+)$", "libs.mk", three(r"SO_VERSION_MAJOR := (\d+)", r"SO_VERSION_MINOR := (\d+)", r"SO_VERSION_PATCH := (\d+)")),
    "dav1d": ("videolan/dav1d", r"^(\d+\.\d+\.\d+)$", "include/dav1d/version.h", three(r"#define DAV1D_API_VERSION_MAJOR (\d+)", r"#define DAV1D_API_VERSION_MINOR (\d+)", r"#define DAV1D_API_VERSION_PATCH (\d+)")),
    "nghttp2": ("nghttp2/nghttp2", r"^v(\d+\.\d+\.\d+)$", "configure.ac", nghttp2),
}


def tags(repo):
    out = subprocess.run(["gh", "api", "--paginate", f"repos/{repo}/tags?per_page=100", "-q", ".[].name"], capture_output=True, text=True, check=True).stdout.split()
    return out


result = {}
for lib, (repo, tag_re, path, extract) in TABLES.items():
    table = {}
    for tag in tags(repo):
        m = re.match(tag_re, tag)
        if not m:
            continue
        release = ".".join(m.groups()) if len(m.groups()) > 1 else m.group(1)
        try:
            with urllib.request.urlopen(f"https://raw.githubusercontent.com/{repo}/{tag}/{path}", timeout=30) as r:
                text = r.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        so = extract(text)
        if so is not None:
            table.setdefault(so, []).append(release)
    result[lib] = {k: sorted(v, key=lambda x: [int(p) for p in x.split(".")]) for k, v in sorted(table.items())}
    print(lib, len(result[lib]), "shared library versions", file=sys.stderr)
# SQLite: the source id compiled into every copy ("2024-01-30 16:01:20 e876e51a0e...") -> release, from sqlite.org's
# release chronology (each release's check-in, as the first 10 hex digits).
with urllib.request.urlopen("https://sqlite.org/chronology.html", timeout=60) as r:
    page = r.read().decode("utf-8", "replace")
rows = re.findall(r"timeline\?c=([0-9a-f]{10,})&y=ci'>\d{4}-\d\d-\d\d</a></td>\s*<td[^>]*><a href=\"releaselog/[^\"]+\">([\d.]+)</a>", page)
if len(rows) < 200:
    sys.exit(f"sqlite.org chronology: only {len(rows)} releases read")
result["sqlite-source-id"] = {h[:10]: v for h, v in sorted(rows)}
print("sqlite", len(rows), "releases", file=sys.stderr)

with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(result, f, indent=1, sort_keys=True)
    f.write("\n")
