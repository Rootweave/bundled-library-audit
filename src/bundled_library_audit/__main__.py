"""bundled-library-audit [--json] [WHEEL | SITE-PACKAGES ...]: the native libraries bundled in installed wheels (or in
wheel files), their versions, and the known vulnerabilities in them. Exit status 1 if any library has a known
vulnerability, 2 on errors."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .scan import Bundled, scan_environment, scan_wheel
from .vulns import affected, build_image, has_data


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    if any(a in ("-h", "--help") for a in args):
        print(__doc__)
        return 0
    bundled: list[Bundled] = []
    wheels = [a for a in args if a.endswith(".whl")]
    sites = [a for a in args if not a.endswith(".whl")]
    try:
        for w in wheels:
            bundled += scan_wheel(w)
        if sites or not wheels:
            for s in sites:
                if not Path(s).is_dir():
                    raise OSError(f"not a directory: {s}")
            bundled += scan_environment(sites or None)
    except (OSError, ValueError) as e:
        print(f"bundled-library-audit: {e}", file=sys.stderr)
        return 2
    rows = []
    for b in bundled:
        image = build_image(b.found.library, b.found.version) if b.found.version else None
        vulns = affected(b.found.library, b.found.version) if b.found.version and image is None else []
        rows.append({
            "distribution": b.distribution, "distribution_version": b.distribution_version, "path": b.path,
            "library": b.found.library, "version": b.found.version, "evidence": b.found.evidence,
            "vulnerability_data": has_data(b.found.library), "vulnerabilities": [v.id for v in vulns], "build_image": image,
        })
    if as_json:
        print(json.dumps(rows, indent=1))
    else:
        for r in sorted(rows, key=lambda r: (r["distribution"].lower(), r["library"], r["path"])):
            note = f"{len(r['vulnerabilities'])} known vulnerabilities: {', '.join(r['vulnerabilities'][:5])}{' ...' if len(r['vulnerabilities']) > 5 else ''}" if r["vulnerabilities"] \
                else "version unknown" if r["version"] is None \
                else f"the version {r['build_image']} packages: probably that package, whose backported fixes the version does not show; not checked" if r["build_image"] \
                else "no vulnerability data for this library yet" if not r["vulnerability_data"] else "none known"
            print(f"{r['distribution']} {r['distribution_version']}: {r['library']} {r['version'] or '?'} ({Path(r['path']).name}) - {note}")
        print(f"{len(rows)} bundled library files in {len({r['distribution'] for r in rows})} distributions; {sum(1 for r in rows if r['vulnerabilities'])} with known vulnerabilities.")
    return 1 if any(r["vulnerabilities"] for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
