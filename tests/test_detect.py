"""Identification of bundled files. The byte strings are the version strings found in real bundled copies (2026-12-29):
opencv-python-headless 5.1.0.95, pillow 10.0.0 and psycopg2-binary 2.9.13 manylinux x86_64 wheels."""
import pytest

from bundled_library_audit.detect import identify, library_of


@pytest.mark.parametrize(("name", "data", "library", "version"), [
    ("opencv_python_headless.libs/libcrypto-5d91a9a8.so.1.1", b"\x00OpenSSL 1.1.1w  11 Sep 2023\x00", "openssl", "1.1.1w"),
    ("psycopg2_binary.libs/libcrypto-fb8d5b21.so.3", b"\x00OpenSSL 3.5.8 25 Aug 2026\x00", "openssl", "3.5.8"),
    ("Pillow.libs/libpng16-36a62686.so.16.40.0", b"\x00 libpng version 1.6.40 - June 21, 2023\x00", "libpng", "1.6.40"),
    ("Pillow.libs/libtiff-b953f5f2.so.6.0.1", b"\x00LIBTIFF, Version 4.5.1\x00", "libtiff", "4.5.1"),
    ("Pillow.libs/libjpeg-6d18ab84.so.62.3.0", b"\x00libjpeg-turbo version 2.1.5.1 (build 20230701)\x00", "libjpeg-turbo", "2.1.5.1"),
    ("psycopg2_binary.libs/libkrb5-fcafa220.so.3.3", b"\x00KRB5_BRAND: krb5-1.15.1-final 1.15.1 20170302\x00", "kerberos", "1.15.1"),
    ("opencv_python_headless.libs/libavcodec-f4f7a259.so.63.1.102", b"\x00FFmpeg version 9.0.2\x00", "ffmpeg", "9.0.2"),
    # pycurl 7.49.1 and 7.45.3 (AlmaLinux 8's OpenSSL, with "FIPS", and libcurl 7.61.1).
    ("pycurl.libs/libcurl-752d5767.so.4.8.0", b"\x00libcurl/8.24.0\x00", "curl", "8.24.0"),
    ("pycurl.libs/libcurl-0f8b79dc.so.4.5.0", b"\x00libcurl 7.61.1\r\n%s\r\x00", "curl", "7.61.1"),
    ("pycurl.libs/libcrypto-401bea5d.so.1.1.1k", b"\x00OpenSSL 1.1.1k  FIPS 25 Mar 2021\x00", "openssl", "1.1.1k"),
])
def test_version_strings(name: str, data: bytes, library: str, version: str) -> None:
    found = identify(name, data)
    assert found is not None and (found.library, found.version, found.evidence) == (library, version, "version string")


@pytest.mark.parametrize(("name", "library", "version"), [
    ("Pillow.libs/libpng16-36a62686.so.16.40.0", "libpng", "1.6.40"),
    ("Pillow.libs/liblcms2-faac3155.so.2.0.15", "lcms2", "2.15"),
    ("Pillow.libs/liblzma-b1622f49.so.5.4.3", "xz", "5.4.3"),
    ("Pillow.libs/libopenjp2-fca9bf24.so.2.5.0", "openjpeg", "2.5.0"),
    ("Pillow.libs/libbrotlicommon-cf2297e4.so.1.0.9", "brotli", "1.0.9"),
    # The library's own version string says 7.3.0.
    ("Pillow.libs/libharfbuzz-2aec4091.so.0.60730.0", "harfbuzz", "7.3.0"),
    ("pillow.libs/libharfbuzz-fb49c9fc.so.0.61450.0", "harfbuzz", "14.5.0"),
    ("shapely.libs/libgeos-d1e818bb.so.3.14.1", "geos", "3.14.1"),
    # pyproj 3.7.x: its version string says 3.53.4 too.
    ("pyproj.libs/libsqlite3-59ea7a87.so.3.53.4", "sqlite", "3.53.4"),
])
def test_shared_library_versions(name: str, library: str, version: str) -> None:
    found = identify(name, b"")
    assert found is not None and (found.library, found.version) == (library, version)


@pytest.mark.parametrize(("name", "library"), [
    # Sonames numbered independently of releases, not in the release table: not guessed.
    ("x.libs/libwebp-74f033ac.so.7.99.1", "libwebp"),
    ("x.libs/libwebpmux-45add3a6.so.3.0.12", "libwebp"),
    ("shapely.libs/libgeos_c-ac38a227.so.1.20.5", "geos"),
    ("psycopg2_binary.libs/libpq-a17e3caa.so.5.17", "libpq"),
    ("x.libs/libsqlite3-12345678.so.0.8.6", "sqlite"),
    # macOS (delocate) and Windows (delvewheel) names.
    ("PIL/.dylibs/libwebp.7.dylib", "libwebp"),
    ("pillow.libs/libwebp-7-5d91a9a8.dll", "libwebp"),
    ("cryptography.libs/libcrypto-3-x64-5d91a9a8.dll", "openssl"),
])
def test_names_only(name: str, library: str) -> None:
    found = identify(name, b"")
    assert found is not None and found.library == library and found.version is None


def test_not_libraries() -> None:
    for name in ["PIL/_imaging.cpython-312-x86_64-linux-gnu.so", "numpy/core/_multiarray_umath.so", "README", "libunknown-12345678.so.1"]:
        assert library_of(name) is None
    # A version string of another library in the file does not count for this one.
    found = identify("Pillow.libs/libtiff-b953f5f2.so.6.0.1", b"\x00deflate 1.2.8 Copyright\x00")
    assert found is not None and found.library == "libtiff" and found.version is None


def test_static() -> None:
    from bundled_library_audit.detect import is_extension_module, static_libraries
    # cryptography 51.0.1's _rust.abi3.so: OpenSSL linked in; other texts mentioning OpenSSL do not count.
    data = b"\x00OpenSSL 3's legacy provider failed\x00OpenSSL 4.1.1 1 Dec 2026\x00 inflate 1.3.1 Copyright 1995-2024 Mark Adler \x00"
    assert [(f.library, f.version) for f in static_libraries(data)] == [("openssl", "4.1.1"), ("zlib", "1.3.1")]
    assert static_libraries(b"\x00OpenSSL 3's legacy provider\x00") == []
    assert is_extension_module("cryptography/hazmat/bindings/_rust.abi3.so") and is_extension_module("x/_m.cp312-win_amd64.pyd")
    assert not is_extension_module("demo.libs/libcrypto-5d91a9a8.so.3") and not is_extension_module("x/__init__.py")


def test_release_tables() -> None:
    # Pillow 10.0.0 bundled libwebp 1.3.1 (CVE-2023-4863) and FreeType 2.13.1.
    webp = identify("Pillow.libs/libwebp-74f033ac.so.7.1.7", b"")
    ft = identify("Pillow.libs/libfreetype-aaad44f2.so.6.20.0", b"")
    assert webp is not None and (webp.library, webp.version) == ("libwebp", "1.3.1")
    assert ft is not None and (ft.library, ft.version) == ("freetype", "2.13.1")
    # The table is for the main file only.
    mux = identify("Pillow.libs/libwebpmux-45add3a6.so.3.0.12", b"")
    assert mux is not None and mux.version is None


def test_static_windows_pillow() -> None:
    from bundled_library_audit.detect import static_libraries
    # Pillow 13.0.0's _imaging.cp312-win_amd64.pyd (strings as found there; libpng's format from its own sources).
    data = b"\x00LIBTIFF, Version 4.7.2\x00libjpeg-turbo version 3.2.0 (build 20261015)\x00 libpng version 1.6.58 - October 3, 2026\x00"
    assert {(f.library, f.version) for f in static_libraries(data)} == {("libtiff", "4.7.2"), ("libjpeg-turbo", "3.2.0"), ("libpng", "1.6.58")}
    # Without their build dates, the jpeg-turbo and libpng strings are not specific enough.
    assert static_libraries(b"\x00libjpeg-turbo version 3.2.0\x00libpng version 1.6.58\x00") == []


def test_review_detections() -> None:
    # BoringSSL / AWS-LC are not OpenSSL; FIPS builds are.
    assert identify("x.libs/libcrypto-12345678.so", b"\x00OpenSSL 1.1.1 (compatible; BoringSSL)\x00").version is None
    assert identify("x.libs/libcrypto-12345678.so.3", b"\x00OpenSSL 3.0.7-fips 1 Nov 2022\x00").version == "3.0.7"
    # FFmpeg snapshots are not releases; "requires libcurl 7.19.4" is not the version.
    assert identify("x.libs/libavcodec-12345678.so.58", b"\x00FFmpeg version 4.4.git\x00").version is None
    assert identify("x.libs/libcurl-12345678.so.4", b"\x00requires libcurl 7.19.4\x00libcurl/8.5.0\x00").version == "8.5.0"
    # Names: zlib's soname is its release; z.dll / ssl.dll are too generic; GEOS on macOS.
    assert identify("x.libs/libz-12345678.so.1.3.1", b"").version == "1.3.1"
    assert library_of("x/z.dll") is None and library_of("x/ssl.dll") is None
    assert identify("x/.dylibs/libgeos.3.11.2.dylib", b"").version == "3.11.2"


def test_chunked_search_finds_late_strings() -> None:
    import io

    from bundled_library_audit.detect import CHUNK, identify_stream
    data = b"\x00" * (CHUNK * 3 - 10) + b"FFmpeg version 9.0.2\x00"
    assert identify_stream("x.libs/libavcodec-12345678.so.63", io.BytesIO(data)).version == "9.0.2"


def test_match_at_chunk_end_waits_for_the_next_window() -> None:
    import io

    from bundled_library_audit.detect import CHUNK, identify_stream
    # "libpng version 1.6.4" ends exactly at the chunk end and "0" follows: 1.6.40, not 1.6.4.
    data = b"\x00" * (CHUNK - len(b"libpng version 1.6.4")) + b"libpng version 1.6.4" + b"0 - June 21, 2023\x00"
    assert identify_stream("x.libs/libpng16-12345678.so.16.40.0", io.BytesIO(data)).version == "1.6.40"
    data = b"\x00" * (CHUNK - len(b"FFmpeg version 6.1")) + b"FFmpeg version 6.1" + b"-snapshot-git\x00"
    assert identify_stream("x.libs/libavcodec-12345678.so.60", io.BytesIO(data)).version is None


@pytest.mark.parametrize(("name", "data", "library", "version"), [
    # opencv-python 5.1.0.95, h5py, netCDF4, pillow-heif, pycurl (2026-12-29).
    ("opencv_python.libs/libQt5Core-8a6fe3b6.so.5.15.19", b"\x00Qt 5.15.19 (x86_64-little_endian-lp64 shared\x00", "qt", "5.15.19"),
    ("h5py.libs/libhdf5-9e18f0c6.so.320.0.0", b"\x00HDF5 library version: 2.0.0\x00", "hdf5", "2.0.0"),
    ("netCDF4.libs/libbz2-a1e77c99.so.1.0.6", b"\x001.0.6, 6-Sept-2010\x00", "bzip2", "1.0.6"),
    ("pillow_heif.libs/libheif-65decb9a.so.1.23.7", b"", "libheif", "1.23.7"),
    ("opencv_python.libs/libvpx-e2bf207e.so.11.0.1", b"", "libvpx", "1.15.2"),
    ("pycurl.libs/libnghttp2-b37cd5ab.so.14.30.0", b"", "nghttp2", "1.71.0"),
    ("opencv_python.libs/libopenblasp-r0-37b5f859.3.3.so", b"", "openblas", "0.3.3"),
])
def test_more_libraries(name: str, data: bytes, library: str, version: str) -> None:
    found = identify(name, data)
    assert found is not None and (found.library, found.version) == (library, version)


def test_ambiguous_release_table() -> None:
    # dav1d's soname 7.0.0 is that of several releases: no version, the candidates in the evidence.
    found = identify("opencv_python.libs/libdav1d-e132294f.so.7.0.0", b"")
    assert found is not None and found.version is None and "one of" in found.evidence


def test_sqlite_source_id() -> None:
    from bundled_library_audit.detect import static_libraries
    # sqlite-jdbc 3.45.1.0's libsqlitejdbc.so and pyproj's libsqlite3 (2026-12-29).
    sid = b"2024-01-30 16:01:20 e876e51a0ed5c5b3126f52e532044363a014bc594cfefa87ffb5b82257cc467a"
    assert [(f.library, f.version) for f in static_libraries(b"\x00" + sid + b"\x00")] == [("sqlite", "3.45.1")]
    found = identify("pyproj.libs/libsqlite3-59ea7a87.so.0.8.6", b"\x002026-07-24 19:02:57 bf7c7f30031888f4e796e429ab3978879485813aaca6f641c7b33e4e09459bcc\x00")
    assert found is not None and (found.version, found.evidence) == ("3.53.4", "source id")
    # A date and hash that is no release's check-in: nothing.
    assert static_libraries(b"\x002024-01-30 16:01:20 " + b"0" * 64 + b"\x00") == []
