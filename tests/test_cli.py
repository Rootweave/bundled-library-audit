import json
import zipfile
from pathlib import Path

import pytest

from bundled_library_audit.__main__ import main


def test_cli_wheel(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel = tmp_path / "demo-1.0-py3-none-manylinux_2_17_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("demo-1.0.dist-info/METADATA", "Name: demo\nVersion: 1.0\n")
        z.writestr("demo.libs/libcrypto-5d91a9a8.so.1.1", b"\x00OpenSSL 1.1.1w  11 Sep 2023\x00")
        z.writestr("demo.libs/libwebp-74f033ac.so.7.1.7", b"\x00")
    assert main([str(wheel)]) == 1
    out = capsys.readouterr().out
    assert "demo 1.0: openssl 1.1.1w (libcrypto-5d91a9a8.so.1.1) - 3" in out and "libwebp 1.3.1 (libwebp-74f033ac.so.7.1.7) - 1 known vulnerabilities: CVE-2023-4863" in out
    assert main(["--json", str(wheel)]) == 1
    rows = json.loads(capsys.readouterr().out)
    assert {r["library"] for r in rows} == {"openssl", "libwebp"}
    assert main([str(tmp_path / "missing")]) == 2


def test_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Not a zip; a directory without installed distributions; an unknown option: errors, not "vulnerable".
    bad = tmp_path / "bad-1.0-py3-none-any.whl"
    bad.write_bytes(b"not a zip")
    assert main([str(bad)]) == 2
    assert "not a readable wheel" in capsys.readouterr().err
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 2
    assert "nothing was scanned" in capsys.readouterr().err
    assert main(["--bogus"]) == 2
    assert main(["--python"]) == 2
    assert main(["--python", "python3", str(empty)]) == 2


def test_cli_zip_bomb_metadata(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # METADATA that decompresses to 100 MB: only its first part is read.
    wheel = tmp_path / "bomb-1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("bomb-1.0.dist-info/METADATA", b"Name: bomb\nVersion: 1.0\n\n" + b"x" * (100 * 1024 * 1024))
    assert main([str(wheel)]) == 0
    assert "0 bundled library files" in capsys.readouterr().out


def test_cli_cyclonedx(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel = tmp_path / "demo-1.0-py3-none-manylinux_2_17_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("demo-1.0.dist-info/METADATA", "Name: Demo_Pkg\nVersion: 1.0\n")
        z.writestr("demo.libs/libcrypto-5d91a9a8.so.1.1", b"\x00OpenSSL 1.1.1w  11 Sep 2023\x00")
        z.writestr("demo.libs/libssl-28bef1ac.so.1.1", b"\x00")
    assert main(["--cyclonedx", str(wheel)]) == 1
    bom = json.loads(capsys.readouterr().out)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    (parent,) = bom["components"]
    assert parent["purl"] == "pkg:pypi/demo-pkg@1.0"
    (child,) = parent["components"]  # both files of one OpenSSL
    assert child["name"] == "openssl" and child["version"] == "1.1.1w" and child["cpe"] == "cpe:2.3:a:openssl:openssl:1.1.1w:*:*:*:*:*:*:*"
    assert len(child["evidence"]["occurrences"]) == 2
    assert all(v["affects"] == [{"ref": child["bom-ref"]}] for v in bom["vulnerabilities"]) and len(bom["vulnerabilities"]) >= 34
