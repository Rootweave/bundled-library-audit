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
