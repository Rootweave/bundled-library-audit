"""Builds src/bundled_library_audit/data/sonames.json: for libraries whose shared library numbers are not their
release numbers, the libtool version-info of each release tag (from the upstream repository at that tag), as the
Linux shared library version it gives (libX.so.(current-age).(age).(revision)) -> releases.
Usage: GH_TOKEN=... python3 -I scripts/soname-tables.py OUT.json"""
import json
import re
import subprocess
import sys
import urllib.request

# library: (GitHub repository, tag pattern -> release, file at the tag, version-info pattern)
TABLES = {
    "libwebp": ("webmproject/libwebp", r"^v(\d+\.\d+\.\d+)$", "src/Makefile.am", r"libwebp_la_LDFLAGS[^\n]*-version-info (\d+):(\d+):(\d+)"),
    "freetype": ("freetype/freetype", r"^VER-(\d+)-(\d+)-(\d+)$", "builds/unix/configure.raw", r"version_info='(\d+):(\d+):(\d+)'"),
}


def tags(repo):
    out = subprocess.run(["gh", "api", "--paginate", f"repos/{repo}/tags?per_page=100", "-q", ".[].name"], capture_output=True, text=True, check=True).stdout.split()
    return out


result = {}
for lib, (repo, tag_re, path, info_re) in TABLES.items():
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
        v = re.search(info_re, text)
        if not v:
            continue
        current, revision, age = (int(x) for x in v.groups())
        table.setdefault(f"{current - age}.{age}.{revision}", []).append(release)
    result[lib] = {k: sorted(v, key=lambda x: [int(p) for p in x.split(".")]) for k, v in sorted(table.items())}
    print(lib, len(result[lib]), "shared library versions", file=sys.stderr)
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(result, f, indent=1, sort_keys=True)
    f.write("\n")
