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
