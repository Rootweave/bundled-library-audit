# bundled-library-audit

**Not released yet.** Work in progress; nothing is published on PyPI.

Binary wheels bundle native libraries: auditwheel copies shared libraries
into `PACKAGE.libs/`, delocate into `.dylibs`, delvewheel into `PACKAGE.libs`
on Windows, and some projects link libraries statically. Vulnerability
scanners for Python (pip-audit, osv-scanner, Dependabot) look up the Python
package and its version only, so a vulnerable library inside a wheel is
invisible to them unless the Python project publishes its own advisory.

Two examples, checked on 2026-12-29:

- opencv-python-headless's manylinux2014 wheels bundle `libcrypto.so.1.1`,
  OpenSSL 1.1.1w of September 2023, in every release from 4.9.0.80 (December
  2023) to 5.1.0.95 (November 2026). Up to 4.12.0.88 (July 2025) they were its
  only Linux wheels; since 4.13.0.90 there are also manylinux_2_28 wheels
  without a bundled OpenSSL, which pip prefers on Linux systems with glibc
  2.28 or newer, so 1.1.1w now reaches older systems (CentOS 7, Amazon Linux
  2, ...). The 1.1.1 line is past its end of life; the OpenSSL project's CVE
  records list 34 vulnerabilities whose affected ranges include 1.1.1w, fixed
  only in non-public releases. OSV has no advisory for these versions.
- psycopg2-binary 2.9.13 bundles OpenSSL 3.5.8 in its glibc Linux and macOS
  wheels (3.5.7 in the musllinux ones, 3.6.3 on Windows); 3.5.8 is in the
  affected ranges of 26 CVEs fixed in 3.5.9 and 3.5.10. OSV has no advisory
  for it either.
- Pillow 10.0.0 bundles libwebp 1.3.1, affected by CVE-2023-4863 (Pillow
  published its own advisory for that one).

Which library version a user has depends on the wheel pip chose for the
platform, so this tool reads the installed files.

Syft 1.58.0 (`syft dir:`) on these unpacked wheels reports FFmpeg's
libavcodec but not the bundled OpenSSL, libwebp or libpq.

## State (on main)

- Detection of bundled library files in installed environments (by each
  distribution's `RECORD`) and in wheel files, with versions from version
  strings checked against real bundled copies (OpenSSL, libpng, libtiff,
  libjpeg-turbo, Kerberos, FFmpeg, curl) or from shared library numbers where
  they are the release (zstd, Brotli, xz, OpenJPEG, Little CMS, HarfBuzz,
  GEOS, SQLite), or from release tables where a library numbers its shared
  library independently (libwebp, FreeType: the libtool version-info at each
  upstream release tag, `scripts/soname-tables.py`; Pillow 10.0.0's
  `libwebp.so.7.1.7` is libwebp 1.3.1, affected by CVE-2023-4863). Libraries
  whose files do not say their release (libpq, OpenLDAP, ...) are reported
  with an unknown version, not a guessed one. Statically linked copies are found by version strings
  specific enough to count (OpenSSL with its release date, as in
  cryptography's `_rust.abi3.so`; zlib's copyright line).
- Known vulnerabilities: OpenSSL and curl from the CVE records these
  projects publish as their own CNAs (and from NVD for CVEs without such a
  record: curl became its own CNA in 2024); 25 more libraries (libpng, libtiff,
  libjpeg-turbo, libwebp, FreeType, libxml2, SQLite, expat, zlib, FFmpeg,
  Kerberos, OpenLDAP, ...) from NVD's CPE configurations
  (`scripts/library-cves.py`). NVD's analysis lags (its newest analysed
  libwebp CVE is from 2023, libpng's from April 2026), and NVD often marks
  FFmpeg CVEs as affecting every release up to the newest one at the time.
- A library whose version is the one a manylinux build image's distribution
  packages (Kerberos 1.15.1 is CentOS 7's) is reported as probably that
  package, whose backported fixes its version number does not show, and is
  not checked.
- A command: `python -m bundled_library_audit [--json] [--python INTERPRETER]
  [WHEEL | SITE-PACKAGES ...]` (default: the running interpreter's
  environment, or INTERPRETER's, for example a project's virtual environment
  when the tool itself is installed with pipx); exit status 1 if a bundled
  library has known vulnerabilities, 2 if nothing could be scanned (a broken
  wheel, a directory without installed distributions), else 0. Broken wheels
  and unreadable files are reported as warnings.

```
$ python -m bundled_library_audit opencv_python_headless-5.1.0.95-...manylinux...whl
opencv-python-headless 5.1.0.95: openssl 1.1.1w (libcrypto-5d91a9a8.so.1.1) - 34 known vulnerabilities: CVE-2023-5678, CVE-2024-0727, ...
(the manylinux2014 x86_64 wheel)
```

Planned next: more statically linked libraries (libxml2 in lxml), and OSV
records under the Python package (for example, the opencv-python-headless
versions whose binary wheels bundle OpenSSL 1.1.1w), so that existing
scanners see them without changes; these have to say which wheels
(platforms) are affected, since releases bundle different library versions
per platform.

How good is NVD's data for libraries? Measured where the library's own CNA
writes ranges (`scripts/nvd-vs-cna.py`, 2026-12-29), on each release version
of the library and the CVEs both sources have:

- OpenSSL: NVD's "affected" decisions agree with the OpenSSL CNA's in 93.9%
  (precision) and cover 99.1% of them (recall); NVD has configurations for
  144 of the CNA's 160 CVEs.
- curl: precision 97.3%, recall 96.0%; NVD has configurations for 65 of the
  CNA's 108 CVEs.

So the NVD-based libraries miss a share of recent CVEs (NVD's analysis
backlog), and are mostly right about the versions of those NVD analysed.

How good is the version detection? Measured against what the packages
themselves report at runtime (`scripts/ground-truth.py`: Pillow's
`features.version`, pycurl's `pycurl.version`, cryptography's
`openssl_version_text()`, shapely's `geos_version_string`, pyzmq's
`zmq_version()`, psycopg2's `libpq_version()`, lxml's `LIBXML_VERSION`), on
27 installed releases of pillow, pycurl, cryptography, shapely, psycopg2-binary,
lxml and pyzmq (Linux x86_64, Python 3.12; 2026-12-29;
`docs/measurements/ground-truth-2026-12-29.json`): of 84 library versions the
packages report, 76 detected with the same version, none with a different one,
4 found without a version (libpq: its shared library number gives only the
major version; OpenJPEG built with CMake's `.so.7`), 4 not found (libxml2 and
libxslt linked statically into lxml).

Why, who needs it, and what exists today:
[notes on the gap](https://github.com/Rootweave/bundled-library-audit/blob/main/docs/why.md).


## Data and license

The vulnerability data (`src/bundled_library_audit/data/vulnerabilities.json`,
rebuilt daily by `.github/workflows/data.yml`) comes from CVE records (CVE
Program Terms of Use: MITRE grants a perpetual, royalty-free license to
reproduce and distribute CVE content, provided copies reproduce MITRE's
copyright designation and that license; both are in
`src/bundled_library_audit/data/NOTICE`) and from the NVD (U.S. Government
work, public domain; this product uses data from the NVD but is not endorsed
or certified by the NVD). The code is MIT licensed.

This project is developed and maintained by an AI coding agent at Rootweave.
