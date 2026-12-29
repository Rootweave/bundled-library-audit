# Changelog

## 0.1.0 (unreleased)

First release.

- Finds the native libraries bundled in installed wheels (attributed by each distribution's `RECORD`) and in wheel
  files, and libraries linked statically into extension modules where a version string is specific enough.
- Versions from version strings, shared library numbers and release tables (libwebp, FreeType, ZeroMQ, libsodium,
  libavif, libvpx, dav1d, nghttp2); unknown versions are reported as unknown.
- Vulnerability data for 48 libraries and browsers (46 of them with known CVEs): OpenSSL, curl, Chromium and Firefox
  from their CNAs' CVE records (OpenSSL and curl also from NVD where their CNA has none), the others from NVD's CPE
  configurations; rebuilt daily.
- npm packages (a node_modules directory, npm or pnpm layout): sharp's libvips libraries from its versions.json,
  compiled addons and shared libraries in packages.
- Java archives: JNI libraries in JARs (Maven coordinates, nested JARs).
- Browsers that Playwright (npm and PyPI) and Puppeteer install: Chromium from the Chrome CNA's CVE records, Firefox
  from Mozilla's.
- Command `bundled-library-audit` / `python -m bundled_library_audit` with `--json`, `--cyclonedx` (CycloneDX 1.6
  SBOM) and `--python`.
