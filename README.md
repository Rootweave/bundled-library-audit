# bundled-library-audit

**Not released yet.** Work in progress; nothing is published on PyPI.

Binary wheels bundle native libraries: auditwheel copies shared libraries
into `PACKAGE.libs/`, delocate into `.dylibs`, delvewheel into `PACKAGE.libs`
on Windows, and some projects link libraries statically. Vulnerability
scanners for Python (pip-audit, osv-scanner, Dependabot) look up the Python
package and its version only, so a vulnerable library inside a wheel is
invisible to them unless the Python project publishes its own advisory.

Two examples, checked on 2026-12-29:

- opencv-python-headless 5.1.0.95 (its newest release) bundles
  `libcrypto.so.1.1`, OpenSSL 1.1.1w of September 2023. The 1.1.1 line is
  past its end of life; vulnerabilities found since are not fixed in any
  public release.
- Pillow 10.0.0 bundles libwebp 1.3.1, affected by CVE-2023-4863 (Pillow
  published its own advisory for that one).

Syft 1.58.0 (`syft dir:`) on these unpacked wheels reports FFmpeg's
libavcodec but not the bundled OpenSSL, libwebp or libpq.

Planned:

1. Detect the libraries bundled in installed wheels (and wheel files) and
   their versions, per library (version strings, symbols, sonames).
2. Match them against the libraries' known vulnerabilities.
3. Publish OSV records under the Python package (for example, the Pillow
   versions whose binary wheels bundle a vulnerable libwebp), so that existing
   scanners see them without changes.

Why, who needs it, and what exists today:
[notes on the gap](https://github.com/Rootweave/bundled-library-audit/blob/main/docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
