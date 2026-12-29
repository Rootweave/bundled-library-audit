# Changelog

## 0.1.0 (unreleased)

First release.

- Finds the native libraries bundled in installed wheels (attributed by each distribution's `RECORD`) and in wheel
  files, and libraries linked statically into extension modules where a version string is specific enough.
- Versions from version strings, shared library numbers and release tables (libwebp, FreeType, ZeroMQ, libsodium,
  libavif, libvpx, dav1d, nghttp2); unknown versions are reported as unknown.
- Known vulnerabilities for 35 libraries: OpenSSL and curl from their CNAs' CVE records (and NVD where they have
  none), the others from NVD's CPE configurations; rebuilt daily.
- Command `bundled-library-audit` / `python -m bundled_library_audit` with `--json` and `--python`.
