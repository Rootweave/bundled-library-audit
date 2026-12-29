import io
import zipfile
from pathlib import Path

from bundled_library_audit.jar import scan_jar

SID = b"2024-01-30 16:01:20 e876e51a0ed5c5b3126f52e532044363a014bc594cfefa87ffb5b82257cc467a"


def _jar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_sqlite_jdbc_like(tmp_path: Path) -> None:
    jar = tmp_path / "sqlite-jdbc-3.45.1.0.jar"
    jar.write_bytes(_jar({
        "META-INF/maven/org.xerial/sqlite-jdbc/pom.properties": b"groupId=org.xerial\nartifactId=sqlite-jdbc\nversion=3.45.1.0\n",
        "org/sqlite/native/Linux/x86_64/libsqlitejdbc.so": b"\x00" + SID + b"\x00",
        "org/sqlite/JDBC.class": b"\xca\xfe\xba\xbe",
    }))
    got = [(b.distribution, b.distribution_version, b.found.library, b.found.version) for b in scan_jar(jar)]
    assert got == [("org.xerial:sqlite-jdbc", "3.45.1.0", "sqlite", "3.45.1")]


def test_nested_jar_and_file_name(tmp_path: Path) -> None:
    inner = _jar({"META-INF/native/libnetty_tcnative_linux_x86_64.so": b"\x00OpenSSL 1.1.1w  11 Sep 2023\x00"})
    outer = tmp_path / "app-1.0.jar"
    outer.write_bytes(_jar({"BOOT-INF/lib/netty-tcnative-openssl-2.0.1.jar": inner}))
    got = [(b.distribution, b.distribution_version, b.found.library, b.found.version) for b in scan_jar(outer)]
    assert got == [("netty-tcnative-openssl", "2.0.1", "openssl", "1.1.1w")]


def test_jar_name_without_platform(tmp_path: Path) -> None:
    jar = tmp_path / "netty-tcnative-boringssl-static-2.0.65.Final-linux-x86_64.jar"
    jar.write_bytes(_jar({"META-INF/native/libnetty_tcnative_linux_x86_64.so": b"\x00OpenSSL 3.0.1 14 Dec 2021\x00", "README": b"x" * 10_000_000}))
    warnings: list[str] = []
    (b,) = scan_jar(jar, warnings=warnings)
    assert (b.distribution, b.distribution_version) == ("netty-tcnative-boringssl-static", "2.0.65.Final") and warnings == []
