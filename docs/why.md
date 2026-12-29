# Candidate larger project: vulnerabilities in native libraries bundled in Python wheels (and later npm binaries)

Status: chosen as the next larger project on 2026-12-29 s2 (see COMPANY_STATE.md); measurement first.

## The gap (checked 2026-12-29)

Binary wheels bundle native libraries: auditwheel copies shared libraries into `PKG.libs/` (manylinux), delocate
into `.dylibs` (macOS), delvewheel into `PKG.libs` (Windows); others link them statically (cryptography: OpenSSL,
lxml: libxml2/libxslt, grpcio: BoringSSL). The installed package metadata (what pip-audit, osv-scanner, Dependabot,
Renovate read) names only the Python package, so a vulnerable bundled library is invisible unless the Python
project itself publishes an advisory.

- Survey of the top 400 PyPI projects (scripts in this directory, newest manylinux x86_64 wheel, zip directory
  only): 92 have such a wheel; 10 bundle shared libraries in `.libs/` (pillow: libwebp, libtiff, freetype,
  harfbuzz, libavif, lcms2, openjpeg...; psycopg2-binary / psycopg-binary: OpenSSL 3, Kerberos, OpenLDAP, libpq,
  SASL; opencv-python-headless: FFmpeg libraries, OpenSSL; pyzmq: libzmq, libsodium; shapely: GEOS; scipy/numpy:
  OpenBLAS, gfortran; scikit-learn: libgomp). Static linking is not counted yet.
- opencv-python-headless 5.1.0.95 (newest) bundles `libcrypto.so.1.1` = "OpenSSL 1.1.1w 11 Sep 2023": the
  1.1.1 line has been end of life since September 2023, and CVEs found since are not fixed in any public release.
  Nothing in pip-audit / Dependabot says so.
- Syft 1.58.0 `dir:` scan of the unpacked wheels of opencv-python-headless 5.1.0.95, pillow 10.0.0 (libwebp
  1.3.1, CVE-2023-4863) and psycopg2-binary 2.9.13 catalogs only FFmpeg (libavcodec) and the Python packages: not
  OpenSSL 1.1.1w, not libwebp, not libpq / OpenSSL 3. So Grype cannot report them either.

## Who needs it, how I know

Everyone who installs binary wheels (nearly every Python user of numpy/pillow/psycopg/opencv...). Evidence:
pip-audit's README documents that it does not detect vulnerabilities in non-Python shared libraries; Safeguard
blog posts on the gap (wheels bundling shared libraries; what pip-audit cannot see; pdftopng bundling vulnerable
libpng); the PyXSieve paper (arXiv 2603.18693, 2026) on vendored native libraries in wheels (research, call-graph
reachability; release status unknown); opencv-python issues about its bundled OpenSSL 1.1.1 (#1097, #614); Pillow
publishing its own advisories when bundled libwebp was exploited (CVE-2023-4863): it depends on each project.

## What they use today, alternatives

- pip-audit / osv-scanner / Dependabot: only the Python package's own advisories.
- Syft/Grype binary classifiers: a fixed set of programs (ffmpeg, python, node, openssl binary, ...); measured
  above: they miss libraries bundled in wheels (libcrypto.so, libwebp, libpq).
- Commercial SCA (Snyk, Mend, Black Duck binary analysis): not open, accounts.
- Safety DB: some manual advisories for packages that announced bundled-library updates (opencv-python's OpenSSL
  bumps), commercial.
- auditwheel / delocate list what is bundled but do not check versions against advisories.

## The advantage to aim for

1. Detection: per-library version detectors (version strings, symbols, sonames) for the libraries that wheels
   actually bundle, working on installed environments, wheel files, and later node_modules prebuilt binaries
   (sharp/libvips, canvas, better-sqlite3's SQLite).
2. Data: OSV records under the Python package (ecosystem PyPI, package pillow, affected versions = those whose
   binary wheels bundle a vulnerable library version, aliases = the library's CVE), so existing scanners
   (pip-audit, osv-scanner, dependency-range-audit) see them without new code; platform differences stated.
   Upstream library advisories from NVD CPE configurations (Rootweave's cpe-nistir / nvd-applicability) and OSV GIT
   records; precision measured and published.

## Open questions

- Version detection per library (strings exist for OpenSSL, libxml2 via xmlParserVersion, SQLite "3.x.y",
  libpng "libpng version 1.6.x", zlib "1.3.1"; sonames for others need per-library tables: libwebp soname 7.1.8
  vs release 1.3.x). Statically linked libraries: version strings in the extension module.
- Platform differences: manylinux vs musllinux vs macOS vs Windows wheels of one release may bundle different
  versions; sdist builds use system libraries (out of scope: the OS scanner's job).
- Backported fixes: projects rarely patch bundled copies, but distro-built libraries do; wheels mostly build from
  upstream releases (check per project).
- Distribution: a PyPI CLI + library (scan an environment / wheel), plus the OSV records (data package) for
  scanners.

## Measured across releases (2026-12-29, scripts/versions.py; OpenSSL CVEs from the OpenSSL CNA's CVE records)

The manylinux x86_64 wheel of every release since 2023-01-01:

- opencv-python-headless (manylinux2014 x86_64 wheels): OpenSSL 1.1.1s (4.7.0.72) ... 1.1.1w in every release from
  4.9.0.80 (2023-12-31) to 5.1.0.95 (2026-11-17). The OpenSSL CNA's records list 34 CVEs whose affected ranges
  include 1.1.1w (fixed only in 1.1.1za and later, which are not public releases). Up to 4.12.0.88 (2025-07-07)
  manylinux2014 was its only Linux x86_64 wheel; from 4.13.0.90 on there are manylinux_2_28 wheels too, which bundle
  no OpenSSL and which pip prefers on glibc >= 2.28; 5.1.0.95's macOS wheels bundle OpenSSL 4.1.0, its Windows
  wheels none.
- Platforms differ: psycopg2-binary 2.9.13 bundles OpenSSL 3.5.8 (glibc Linux, macOS), 3.5.7 (musllinux), 3.6.3
  (Windows); pycurl 7.49.1 bundles 3.5.10 everywhere. The survey below reads one wheel per release (manylinux
  x86_64, preferring the first listed tag).
- psycopg2-binary: OpenSSL 1.1.1t/v/w up to 2.9.10 (2024-10-16), then 3.5.4 (2.9.11), 3.5.6 (2.9.12), 3.5.8
  (2.9.13, 2026-09-09); 3.5.8 is in the affected ranges of 26 CVEs fixed in 3.5.9 / 3.5.10. Kerberos 1.15.1 (the
  build image's, CentOS 7, with its backports) in every release.
- pillow: libpng and libtiff follow upstream releases closely (libpng 1.6.39 -> 1.6.58, libtiff 4.5.0 -> 4.7.2).
- OSV's API (`/v1/query`) returns no advisory for opencv-python-headless 5.1.0.95, opencv-python 4.10.0.84,
  psycopg2-binary 2.9.10 or 2.9.13; for pillow 10.0.0 it returns Pillow's own advisories (87).

Top 2,000 PyPI projects (newest manylinux x86_64 wheel): 357 have one, 38 bundle shared libraries (numpy pillow
scipy psycopg2-binary psycopg-binary scikit-learn google-crc32c pyzmq shapely opencv-python-headless av ijson
confluent-kafka pymssql h5py pillow-heif opencv-python xgboost sentencepiece ctranslate2 pyproj torchvision
pikepdf pyogrio faiss-cpu rtree opencv-contrib-python memray ortools rasterio rdkit scs netcdf4 pycurl sherpa-onnx
pygit2 pi-heif cadquery-ocp); statically linked libraries not counted yet.

## Platforms differ (2026-12-29, scripts/platforms.py)

Every binary wheel (one per platform tag) of the releases since 2025-06-01 of pillow, psycopg2-binary, pycurl,
opencv-python-headless, pyproj, h5py, netcdf4: 360 wheels, 38 releases. In 37 releases the bundled libraries' known
CVEs differ between the platforms' wheels; of 3,126 (release, CVE) pairs, 657 hold for every platform and 2,469 for
some only. So advisories keyed by package version (OSV records under PyPI) would either flag users whose wheel is not
affected or miss most cases: the installed files are what tells.
