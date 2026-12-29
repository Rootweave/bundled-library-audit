"""bundled-library-audit [--json | --cyclonedx] [--python INTERPRETER] [WHEEL | SITE-PACKAGES | NODE_MODULES | JAR ...]

The native libraries bundled in installed wheels (default: the environment of the Python running this command, or of
INTERPRETER), in wheel files, in npm packages (a node_modules directory, or a project directory with one), or in Java
archives (JAR files, or a directory of them), their versions, and the known vulnerabilities in them.
Exit status: 0 if no bundled library has a known vulnerability, 1 if one has, 2 on errors (nothing could be scanned)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from .jar import scan_jar
from .npm import scan_node_modules
from .scan import Bundled, scan_environment, scan_wheel
from .vulns import affected, build_image, has_data


def _interpreter_paths(python: str) -> list[str]:
    out = subprocess.run([python, "-c", "import json, sys; print(json.dumps(sys.path))"], capture_output=True, text=True, timeout=60, check=True)
    return [p for p in json.loads(out.stdout) if p]


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if any(a in ("-h", "--help") for a in args):
        print(__doc__)
        return 0
    as_json = "--json" in args
    as_cyclonedx = "--cyclonedx" in args
    args = [a for a in args if a not in ("--json", "--cyclonedx")]
    python = None
    if "--python" in args:
        i = args.index("--python")
        if i + 1 >= len(args):
            print("bundled-library-audit: --python needs an interpreter", file=sys.stderr)
            return 2
        python = args[i + 1]
        del args[i:i + 2]
    unknown = [a for a in args if a.startswith("-")]
    if unknown:
        print(f"bundled-library-audit: unknown option {unknown[0]}\n{__doc__}", file=sys.stderr)
        return 2
    bundled: list[Bundled] = []
    warnings: list[str] = []
    wheels = [a for a in args if a.endswith(".whl")]
    jars = [a for a in args if a.lower().endswith(".jar")]
    sites = [a for a in args if not a.endswith(".whl") and not a.lower().endswith(".jar")]
    # A directory of JARs (no Python or npm installation in it): its JARs.
    for s in list(sites):
        sd = Path(s)
        if sd.is_dir() and sd.name != "node_modules" and not (sd / "node_modules").is_dir() and not any(sd.glob("*.dist-info")):
            found_jars = sorted(str(j) for j in sd.rglob("*") if j.suffix.lower() == ".jar" and j.is_file())
            if found_jars:
                jars += found_jars
                sites.remove(s)
    scanned = 0  # wheels read, plus installed distributions found
    if python is not None and args:
        print("bundled-library-audit: --python scans that interpreter's environment; it cannot be combined with wheels or directories", file=sys.stderr)
        return 2
    for w in wheels:
        try:
            bundled += scan_wheel(w, warnings=warnings)
            scanned += 1
        except Exception as e:  # noqa: BLE001 - any broken wheel: zip, zlib, lzma, OS errors
            warnings.append(f"{w}: not a readable wheel ({type(e).__name__}: {e})")
    for j in jars:
        try:
            bundled += scan_jar(j, warnings=warnings)
            scanned += 1
        except Exception as e:  # noqa: BLE001 - any broken archive
            warnings.append(f"{j}: not a readable JAR ({type(e).__name__}: {e})")
    for s in sites:
        if not Path(s).is_dir():
            warnings.append(f"{s}: not a directory")
    # node_modules directories (or a project directory with one): npm packages.
    npm_dirs = [s for s in sites if Path(s).is_dir() and not any(Path(s).glob("*.dist-info")) and (Path(s).name == "node_modules" or (Path(s) / "node_modules").is_dir())]
    for d in npm_dirs:
        nm = Path(d) if Path(d).name == "node_modules" else Path(d) / "node_modules"
        result = scan_node_modules(nm)
        bundled += result.bundled
        warnings += result.warnings
        scanned += result.distributions
        if result.distributions == 0:
            warnings.append(f"{nm}: no npm packages found")
        if (Path(d) / ".venv").is_dir():
            warnings.append(f"{d}: only its node_modules was scanned; for the Python environment use --python {Path(d) / '.venv' / 'bin' / 'python'} or its site-packages")
    sites = [s for s in sites if s not in npm_dirs]
    if sites or not (wheels or npm_dirs or jars):
        try:
            # Directories given: those (never the running environment instead); else INTERPRETER's or this one's.
            paths = [s for s in sites if Path(s).is_dir()] if sites else (_interpreter_paths(python) if python else None)
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            print(f"bundled-library-audit: cannot ask {python} for its sys.path ({e})", file=sys.stderr)
            return 2
        if paths != []:
            result = scan_environment(paths)
            bundled += result.bundled
            warnings += result.warnings
            scanned += result.distributions
            if result.distributions == 0:
                warnings.append("no installed distributions (*.dist-info) found in " + (", ".join(sites) if sites else "the environment") + ": nothing was scanned")
    for w in warnings:
        print(f"bundled-library-audit: warning: {w}", file=sys.stderr)
    rows: list[dict[str, Any]] = []
    for b in bundled:
        image = build_image(b.found.library, b.found.version, b.path, static=b.found.evidence.endswith("(statically linked)")) if b.found.version else None
        vulns = affected(b.found.library, b.found.version) if b.found.version and image is None else []
        rows.append({
            "distribution": b.distribution, "distribution_version": b.distribution_version, "path": b.path,
            "library": b.found.library, "version": b.found.version, "evidence": b.found.evidence,
            "vulnerability_data": has_data(b.found.library), "vulnerabilities": [v.id for v in vulns], "build_image": image,
        })
    if as_cyclonedx:
        from .cyclonedx import to_cyclonedx
        print(json.dumps(to_cyclonedx(rows), indent=1))
    elif as_json:
        print(json.dumps(rows, indent=1))
    else:
        # One line per distribution, library and version (a library's files: libssl and libcrypto, one per platform in
        # a JAR); --json lists every file.
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for r in rows:
            key = (r["distribution"].lower(), r["distribution"], r["distribution_version"], r["library"], r["version"] or "", tuple(r["vulnerabilities"]), r["build_image"] or "", r["vulnerability_data"])
            groups.setdefault(key, []).append(r)
        for key in sorted(groups):
            members = groups[key]
            r = members[0]
            note = f"{len(r['vulnerabilities'])} known vulnerabilities: {', '.join(r['vulnerabilities'][:5])}{' ...' if len(r['vulnerabilities']) > 5 else ''}" if r["vulnerabilities"] \
                else "version unknown" if r["version"] is None \
                else f"the version {r['build_image']} packages: probably that package, whose backported fixes the version does not show; not checked" if r["build_image"] \
                else "no vulnerability data for this library yet" if not r["vulnerability_data"] else "none known"
            names = sorted({Path(m["path"]).name for m in members})
            more = len(members) - 1
            where = names[0] if more == 0 else f"{names[0]} and {more} more file{'s' if more > 1 else ''}"
            print(f"{r['distribution']} {r['distribution_version']}: {r['library']} {r['version'] or '?'} ({where}) - {note}")
        print(f"{len(rows)} bundled library files in {len({r['distribution'] for r in rows})} distributions; {sum(1 for r in rows if r['vulnerabilities'])} with known vulnerabilities.")
    if any(r["vulnerabilities"] for r in rows):
        return 1
    return 0 if scanned > 0 else 2


if __name__ == "__main__":
    sys.exit(main())
