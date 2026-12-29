import zipfile
from pathlib import Path

from bundled_library_audit.scan import scan_environment, scan_wheel

FILES = {
    "demo/__init__.py": b"",
    "demo/_ext.cpython-312-x86_64-linux-gnu.so": b"\x7fELF OpenSSL 3.0.0 is not a version string with a date",
    "demo.libs/libcrypto-5d91a9a8.so.1.1": b"\x7fELF\x00OpenSSL 1.1.1w  11 Sep 2023\x00",
    "demo.libs/libwebp-74f033ac.so.7.1.7": b"\x7fELF\x00",
    "demo-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n\nbody Name: other\n",
}


def test_scan_wheel(tmp_path: Path) -> None:
    wheel = tmp_path / "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in FILES.items():
            z.writestr(name, data)
    found = {(b.distribution, b.distribution_version, b.path, b.found.library, b.found.version) for b in scan_wheel(wheel)}
    assert found == {
        ("demo", "1.0", "demo.libs/libcrypto-5d91a9a8.so.1.1", "openssl", "1.1.1w"),
        ("demo", "1.0", "demo.libs/libwebp-74f033ac.so.7.1.7", "libwebp", "1.3.1"),
    }


def test_scan_environment(tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    for name, data in FILES.items():
        (site / name).parent.mkdir(parents=True, exist_ok=True)
        (site / name).write_bytes(data)
    (site / "demo-1.0.dist-info/RECORD").write_text("\n".join(f"{n},," for n in FILES) + "\n")
    # A library file that no distribution's RECORD lists is not attributed (and not reported).
    (site / "stray.libs").mkdir()
    (site / "stray.libs/libssl-12345678.so.3").write_bytes(b"OpenSSL 3.0.1 x")
    result = scan_environment([str(site), str(site)])
    found = sorted((b.distribution, b.found.library, b.found.version) for b in result.bundled)
    assert result.distributions == 1
    assert found == [("demo", "libwebp", "1.3.1"), ("demo", "openssl", "1.1.1w")]


def test_siblings_share_a_version(tmp_path: Path) -> None:
    wheel = tmp_path / "demo-1.0-py3-none-manylinux_2_17_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("demo-1.0.dist-info/METADATA", "Name: demo\nVersion: 1.0\n")
        z.writestr("demo.libs/libcrypto-5d91a9a8.so.3", b"\x00OpenSSL 3.5.8 25 Aug 2026\x00")
        z.writestr("demo.libs/libssl-8bd944e8.so.3", b"\x00")
        z.writestr("other.libs/libssl-11111111.so.3", b"\x00")
    got = {b.path: (b.found.version, b.found.evidence) for b in scan_wheel(wheel)}
    assert got["demo.libs/libssl-8bd944e8.so.3"] == ("3.5.8", "another file of the same library and directory")
    # Another directory: not inferred.
    assert got["other.libs/libssl-11111111.so.3"] == (None, "file name")


def test_zip_bomb_member_skipped(tmp_path: Path) -> None:
    wheel = tmp_path / "bomb-1.0-py3-none-manylinux_2_17_x86_64.whl"
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("bomb-1.0.dist-info/METADATA", "Name: bomb\nVersion: 1.0\n")
        z.writestr("bomb.libs/libcrypto-5d91a9a8.so.3", b"\x00" * (50 * 1024 * 1024) + b"OpenSSL 3.0.0 7 sep 2021")
    assert scan_wheel(wheel) == []
