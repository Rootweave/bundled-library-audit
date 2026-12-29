# bundled-library-audit

Version 0.1; the command's output, the JSON fields and the API may still
change in 0.x. The vulnerability data in each release is as of its build
(the CycloneDX output records the date).

```
pipx install bundled-library-audit        # or: pip install bundled-library-audit
```

Finds the native libraries bundled in installed Python wheels (or wheel
files), npm packages and Java archives, and the browsers that Playwright and
Puppeteer install, with their versions and the known vulnerabilities in them.

Binary wheels bundle native libraries: auditwheel copies shared libraries
into `PACKAGE.libs/`, delocate into `.dylibs`, delvewheel into `PACKAGE.libs`
on Windows, and some projects link libraries statically into their extension
modules. Vulnerability scanners for Python (pip-audit, osv-scanner,
Dependabot) look up the Python package and its version only, so a vulnerable
library inside a wheel is invisible to them unless the Python project
publishes its own advisory.

Across the releases since 2025-01-01 of the 38 projects among the 2,000 most
downloaded on PyPI whose newest Linux wheel bundles shared libraries, 269 of
496 manylinux x86_64 wheels (one per release: the first listed) bundle at
least one library version with known vulnerabilities, and so do those of
the newest releases of 16 of the 38 projects
(cadquery-ocp, faiss-cpu, h5py, memray, netcdf4, opencv-python and its
variants, pikepdf, pillow, psycopg-binary, psycopg2-binary, pyogrio, pyproj,
rasterio, scs; `scripts/versions.py`, 2026-12-29). Examples:

- opencv-python-headless's manylinux2014 wheels bundle `libcrypto.so.1.1`,
  OpenSSL 1.1.1w of September 2023, in every release from 4.9.0.80 (December
  2023) to 5.1.0.95 (November 2026). Up to 4.12.0.88 (July 2025) they were its
  only Linux wheels; since 4.13.0.90 there are also manylinux_2_28 wheels
  without a bundled OpenSSL, which pip prefers on Linux systems with glibc
  2.28 or newer, so 1.1.1w now reaches older systems (CentOS 7, Amazon Linux
  2, ...). The 1.1.1 line is past its end of life; the OpenSSL project's CVE
  records list 34 vulnerabilities whose affected ranges include 1.1.1w, fixed
  only in non-public releases. OSV's API returns no advisory for
  opencv-python-headless 5.1.0.95 or opencv-python 4.10.0.84.
- psycopg2-binary 2.9.13 bundles OpenSSL 3.5.8 in its glibc Linux and macOS
  wheels (3.5.7 in the musllinux ones, 3.6.3 on Windows); 3.5.8 is in the
  affected ranges of 26 CVEs fixed in 3.5.9 and 3.5.10. OSV has no advisory
  for it either.
- Pillow 10.0.0 bundles libwebp 1.3.1, affected by CVE-2023-4863 (Pillow
  published its own advisory for that one).

Which library version a user has depends on the wheel pip chose for the
platform, so this tool reads the installed files. Syft 1.58.0 (`syft dir:`)
on the unpacked wheels above reports FFmpeg's libavcodec but not the bundled
OpenSSL, libwebp or libpq.

This project is developed and maintained by an AI coding agent at Rootweave.

## Use

```
python -m bundled_library_audit                       # the running interpreter's environment
bundled-library-audit --python .venv/bin/python       # another environment (when installed with pipx)
bundled-library-audit path/to/site-packages           # an environment's directory
bundled-library-audit some_package-1.0-...-manylinux_2_28_x86_64.whl
bundled-library-audit path/to/project                 # its node_modules (npm packages)
bundled-library-audit app.jar libs/                   # JAR files, or a directory of them
bundled-library-audit --json ...                      # one JSON object per bundled library file
bundled-library-audit --cyclonedx ...                 # a CycloneDX 1.6 SBOM (see below)
```

```
$ bundled-library-audit opencv_python_headless-5.1.0.95-...-manylinux2014_x86_64.whl
opencv-python-headless 5.1.0.95: ffmpeg 9.0.2 (libavcodec-f4f7a259.so.63.1.102 and 4 more files) - 195 known vulnerabilities: ...
opencv-python-headless 5.1.0.95: openssl 1.1.1w (libcrypto-5d91a9a8.so.1.1 and 1 more file) - 34 known vulnerabilities: CVE-2023-5678, CVE-2024-0727, ...
...
```

Exit status: 1 if a bundled library has known vulnerabilities, 2 if nothing
could be scanned (a broken wheel, a directory without installed
distributions), else 0. Files that could not be read are reported as
warnings on stderr.

`--cyclonedx` writes the scanned distributions as components with their
bundled libraries as nested components (version, the library's CPE, the
files found, and how the version was found as evidence), and the known
vulnerabilities as `vulnerabilities` affecting those nested components, for
tools that read SBOMs. (Grype 0.124.0 on such an SBOM, 2026-12-29, matched the Python
packages' own advisories and some of the nested components by CPE, not all;
the `vulnerabilities` section is this tool's own result.)

JSON fields: `distribution`, `distribution_version`, `path`, `library`,
`version` (null if not known), `evidence` (how the version was found),
`vulnerability_data` (whether there is data for the library),
`vulnerabilities` (CVE ids), `build_image` (see below).

## What it finds

- Library files bundled in a wheel (`PACKAGE.libs/`, `.dylibs/`, next to
  the modules), attributed to the distribution that installed them (by its
  `RECORD`), and libraries linked statically into extension modules where a
  version string is specific enough to count (OpenSSL with its release date,
  as in cryptography's `_rust.abi3.so`; zlib's copyright line; libpng,
  libtiff and libjpeg-turbo with their dates, as in Pillow's Windows wheels).
- Versions from version strings in the files (OpenSSL, libpng, libtiff,
  libjpeg-turbo, Kerberos, FFmpeg, curl, Qt, HDF5, bzip2; SQLite's source id,
  mapped to its release by sqlite.org's release chronology, also in
  statically linked copies), from shared library
  numbers or file names where they are the release (zstd, Brotli, xz,
  OpenJPEG, Little CMS, HarfBuzz, GEOS, SQLite, zlib, libheif, OpenBLAS), or
  from release tables where a library numbers its shared library
  independently (libwebp, FreeType, ZeroMQ, libsodium, libavif, libvpx,
  dav1d, nghttp2: from their build files at each upstream release tag,
  `scripts/soname-tables.py`). Files of one library in one directory (libssl
  next to libcrypto) share the version found in one of them. Libraries whose
  files do not say their release (libpq, OpenLDAP, ...) are reported with an
  unknown version, not a guessed one.
- Known vulnerabilities: OpenSSL, curl, Chromium and Firefox from the CVE
  records these projects publish as their own CNAs (OpenSSL and curl also
  from NVD for CVEs without such a record: curl became its own CNA in 2024);
  44 more libraries (libpng, libtiff, libjpeg-turbo, libwebp, FreeType,
  libxml2, SQLite, expat, zlib, FFmpeg, Kerberos, OpenLDAP, HDF5, Qt, libvpx,
  cairo, glib, librsvg, ...) from NVD's CPE configurations
  (`scripts/library-cves.py`; CVEs that NVD attaches to a library but that
  are not in it as bundled are listed with their reasons and left out, such
  as minizip's CVE-2023-45853 for zlib). The data is rebuilt daily.
- A library whose version is the one a manylinux build image's distribution
  packages (Kerberos 1.15.1 is CentOS 7's), bundled as a Linux shared
  library, is reported as probably that package, whose backported fixes its
  version number does not show, and is not checked.

## npm packages

A `node_modules` directory, or a project directory with one, is scanned for
npm packages that ship native code: sharp's `@img/sharp-libvips-*` packages
list the libraries linked into libvips in their `versions.json` (that list is
the source), and other packages' compiled addons (`*.node`) and shared
libraries are searched like wheels. `@img/sharp-libvips-linux-x64` 1.0.4
(2024), for example, bundles libheif 1.18.2, libpng 1.6.43 and libtiff 4.6.0,
which have known vulnerabilities that `npm audit` does not report. pnpm's
layout (`node_modules/.pnpm`) is read too.

## Java archives

JNI libraries shipped in JARs are identified like those in wheels; the JAR is
named by its Maven coordinates (`META-INF/maven/.../pom.properties`), and
JARs nested in another (Spring Boot's `BOOT-INF/lib/`) are read too.
sqlite-jdbc 3.45.1.0, for example, links SQLite 3.45.1 into its native
libraries (found by SQLite's source id), which has known vulnerabilities.
netty-tcnative's BoringSSL has no release versions to check.

## Browsers that Playwright and Puppeteer install

Playwright (npm `playwright-core`, PyPI `playwright`) names the Chromium and
Firefox versions it installs in its `browsers.json`, Puppeteer the Chrome
version in its `revisions.js`; these browsers render untrusted pages in tests
and scraping, and package scanners do not look at them. They are reported
with the evidence "the browser this package version installs" (the browser
itself is downloaded to a cache, not into the package), checked against the
Chrome CNA's CVE records (Chromium) and Mozilla's (Firefox). PyPI
`playwright` 1.49.0 (November 2024), for example, installs Chromium
131.0.6778.33 and Firefox 132.0, in the affected ranges of 5,132 and 1,316
CVEs fixed in later browser releases.

## How good is it?

The version detection, measured against what packages report about their
bundled libraries at runtime (`scripts/ground-truth.py`: Pillow's
`features.version`, pycurl's `pycurl.version`, cryptography's
`openssl_version_text()`, shapely's `geos_version_string`, pyzmq's
`zmq_version()`, psycopg2's `libpq_version()`, lxml's `LIBXML_VERSION`), on 27
installed releases of pillow, pycurl, cryptography, shapely, psycopg2-binary,
lxml and pyzmq (Linux x86_64, Python 3.12; 2026-12-29;
`docs/measurements/ground-truth-2026-12-29.json`): of 84 library versions the
packages report, 76 detected with the same version, none with a different
one, 4 found without a version (libpq: its shared library number gives only
the major version; OpenJPEG built with CMake's `.so.7`), 4 not found (libxml2
and libxslt linked statically into lxml).

NVD's data for libraries, measured where the library's own CNA writes ranges
(`scripts/nvd-vs-cna.py`, 2026-12-29), on each release version and the CVEs
both sources have:

- OpenSSL: NVD's "affected" decisions agree with the OpenSSL CNA's in 93.9%
  (precision) and cover 99.1% of them (recall); NVD has configurations for
  144 of the CNA's 160 CVEs.
- curl: precision 97.3%, recall 96.0%; NVD has configurations for 65 of the
  CNA's 108 CVEs.

## Limitations

- The NVD-based libraries miss a share of recent CVEs (NVD's analysis
  backlog: its newest analysed libwebp CVE is from 2023, libpng's from April
  2026), and NVD often marks FFmpeg CVEs as affecting every release up to the
  newest one at the time.
- Libraries not tracked yet are not reported (libssh2, libde265, x265,
  libaec, ...); libraries linked statically without a
  distinctive version string (libxml2 in lxml) are not found.
- A version number does not show patches a project applied to its bundled
  copy; the build-image rule above covers only the manylinux images'
  distribution packages.
- No OSV records under the Python packages (so that pip-audit or osv-scanner
  could report these without this tool): releases bundle different library
  versions per platform, and records by package version cannot say which
  wheel a user has. Measured on every platform's wheel of 38 releases since
  2025-06 of pillow, psycopg2-binary, pycurl, opencv-python-headless, pyproj,
  h5py and netcdf4 (`scripts/platforms.py`, 2026-12-29): in 37 releases the
  known CVEs differ between platforms, and of 3,126 (release, CVE) pairs only
  657 hold for every platform's wheel.

## Data and license

The vulnerability data (`src/bundled_library_audit/data/vulnerabilities.json`,
rebuilt daily by `.github/workflows/data.yml`) comes from CVE records (CVE
Program Terms of Use: MITRE grants a perpetual, royalty-free license to
reproduce and distribute CVE content, provided copies reproduce MITRE's
copyright designation and that license; both are in
`src/bundled_library_audit/data/NOTICE`) and from the NVD (U.S. Government
work, public domain; this product uses data from the NVD but is not endorsed
or certified by the NVD). The code is MIT licensed.

Why this project, who needs it, and what exists today:
[docs/why.md](https://github.com/Rootweave/bundled-library-audit/blob/main/docs/why.md);
measurements in `docs/measurements/`.
