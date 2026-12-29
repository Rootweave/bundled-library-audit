from bundled_library_audit.vulns import affected, version_key


def test_openssl_order() -> None:
    assert version_key("openssl", "1.1.1w") < version_key("openssl", "1.1.1za") < version_key("openssl", "1.1.1zb")
    assert version_key("openssl", "1.1.1") < version_key("openssl", "1.1.1a") < version_key("openssl", "3.0.0")
    assert version_key("openssl", "3.5") is None and version_key("curl", "8.24.0") == (8, 24)


def test_affected_openssl() -> None:
    # From the OpenSSL CNA's records: CVE-2026-9076 is fixed in 3.5.7 and 1.1.1zh (a non-public 1.1.1 release).
    ids = lambda v: {x.id for x in affected("openssl", v)}  # noqa: E731
    assert "CVE-2026-9076" in ids("3.5.6") and "CVE-2026-9076" not in ids("3.5.7")
    assert "CVE-2026-9076" in ids("1.1.1w")
    assert len(ids("1.1.1w")) >= 34
    assert affected("openssl", "not-a-version") == [] and affected("nolib", "1.0") == []


def test_affected_curl() -> None:
    # CVE-2026-9546: 8.18.0 up to 8.20.1.
    ids = lambda v: {x.id for x in affected("curl", v)}  # noqa: E731
    assert "CVE-2026-9546" in ids("8.20.0") and "CVE-2026-9546" not in ids("8.20.1") and "CVE-2026-9546" not in ids("8.17.0")


def test_build_image_versions() -> None:
    from bundled_library_audit.vulns import build_image
    assert build_image("kerberos", "1.15.1") == "CentOS 7 (manylinux2014)"
    assert build_image("openssl", "1.1.1w") is None


def test_build_image_only_linux() -> None:
    from bundled_library_audit.vulns import build_image
    assert build_image("openssl", "3.0.7", "x.libs/libcrypto-12345678.so.3") is not None
    assert build_image("openssl", "3.0.7", "x/.dylibs/libcrypto.3.dylib") is None
    assert build_image("openssl", "3.0.7", "x.libs/libcrypto-3-x64-1234abcd.dll") is None
    # A statically linked copy, or an extension module (also .so on macOS), is a build from source.
    assert build_image("openssl", "1.1.1k", "x/_rust.abi3.so", static=True) is None
    assert build_image("openssl", "1.1.1k", "x/_m.cpython-312-darwin.so") is None


def test_range_semantics() -> None:
    from bundled_library_audit.vulns import _in, version_key
    k = lambda v: version_key("curl", v)  # noqa: E731
    assert _in("curl", k("1.0"), {"introduced": "0", "fixed": "2.0"})
    assert not _in("curl", k("2.0"), {"introduced": "0", "fixed": "2.0"})
    assert _in("curl", k("2.0"), {"introduced": "1.0", "last_affected": "2.0"})
    assert not _in("curl", k("1.0"), {"introduced": "1.0", "introduced_exclusive": True, "fixed": "2.0"})
    assert _in("curl", k("9.9"), {"introduced": "1.0"})
    assert _in("curl", k("1.5"), {"version": "1.5.0"})


def test_data_review_cases() -> None:
    ids = lambda lib, v: {x.id for x in affected(lib, v)}  # noqa: E731
    # curl's CVEs from before curl was its own CNA (from NVD).
    assert "CVE-2023-38545" in ids("curl", "8.3.0") and "CVE-2023-38545" not in ids("curl", "8.4.0")
    # OpenSSL's early records with versions as text ("Fixed in OpenSSL 1.1.1d (Affected 1.1.1-1.1.1c)", "(Affected 3.0.0,...)").
    assert "CVE-2019-1547" in ids("openssl", "1.1.1c") and "CVE-2019-1547" not in ids("openssl", "1.1.1d")
    assert "CVE-2022-3602" in ids("openssl", "3.0.6") and "CVE-2022-3602" not in ids("openssl", "3.0.7")
    # Kerberos: NVD's generic mit:kerberos (versions 4.0, 5.0) is not used.
    assert "CVE-2000-0546" not in ids("kerberos", "1.15.1")


def test_excluded() -> None:
    # minizip's CVE, attached by NVD to zlib, is not in libz.
    assert "CVE-2023-45853" not in {v.id for v in affected("zlib", "1.2.13")}
