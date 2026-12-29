# bundled-library-audit

**Not released yet.** Work in progress; nothing is published on PyPI.

Binary wheels bundle native libraries: auditwheel copies shared libraries
into `PACKAGE.libs/`, delocate into `.dylibs`, delvewheel into `PACKAGE.libs`
on Windows, and some projects link libraries statically. Vulnerability
scanners for Python (pip-audit, osv-scanner, Dependabot) look up the Python
package and its version only, so a vulnerable library inside a wheel is
invisible to them unless the Python project publishes its own advisory.

Two examples, checked on 2026-12-29:

- opencv-python-headless bundles `libcrypto.so.1.1`, OpenSSL 1.1.1w of
  September 2023, in every release from 4.9.0.80 (December 2023) to 5.1.0.95
  (November 2026). The 1.1.1 line is past its end of life; the OpenSSL
  project's CVE records list 34 vulnerabilities whose affected ranges include
  1.1.1w, fixed only in non-public releases. OSV has no advisory for these
  opencv-python-headless versions.
- psycopg2-binary 2.9.13 bundles OpenSSL 3.5.8, in the affected ranges of 26
  CVEs fixed in 3.5.9 and 3.5.10; OSV has no advisory for it either.
- Pillow 10.0.0 bundles libwebp 1.3.1, affected by CVE-2023-4863 (Pillow
  published its own advisory for that one).

Syft 1.58.0 (`syft dir:`) on these unpacked wheels reports FFmpeg's
libavcodec but not the bundled OpenSSL, libwebp or libpq.

## State (on main)

- Detection of bundled library files in installed environments (by each
  distribution's `RECORD`) and in wheel files, with versions from version
  strings checked against real bundled copies (OpenSSL, libpng, libtiff,
  libjpeg-turbo, Kerberos, FFmpeg, curl) or from shared library numbers where
  they are the release (zstd, Brotli, xz, OpenJPEG, Little CMS, HarfBuzz,
  GEOS, SQLite). Libraries whose files do not say their release (libwebp,
  FreeType, libpq, OpenLDAP, ...) are reported with an unknown version, not
  a guessed one.
- Known vulnerabilities for OpenSSL and curl, from the CVE records that these
  projects publish as their own CNAs (`scripts/library-cves.py`).
- A command: `python -m bundled_library_audit [--json] [WHEEL | SITE-PACKAGES
  ...]` (default: the running interpreter's environment); exit status 1 if a
  bundled library has known vulnerabilities.

```
$ python -m bundled_library_audit opencv_python_headless-5.1.0.95-...manylinux...whl
opencv-python-headless 5.1.0.95: openssl 1.1.1w (libcrypto-5d91a9a8.so.1.1) - 34 known vulnerabilities: CVE-2023-5678, CVE-2024-0727, ...
```

Planned next: release tables for libraries that number their shared
libraries independently (libwebp, FreeType), vulnerability data for the other
bundled libraries (NVD CPE configurations where the projects write no ranges
themselves), libraries linked statically into extension modules, and OSV
records under the Python package (for example, the opencv-python-headless
versions whose binary wheels bundle OpenSSL 1.1.1w), so that existing
scanners see them without changes.

Limitations to keep in mind: a library copied from the build image (CentOS 7's
Kerberos 1.15.1 in psycopg2-binary) carries that distribution's backported
fixes, which its version number does not show.

Why, who needs it, and what exists today:
[notes on the gap](https://github.com/Rootweave/bundled-library-audit/blob/main/docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
