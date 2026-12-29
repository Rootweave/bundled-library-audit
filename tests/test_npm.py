import json
from pathlib import Path

import pytest

from bundled_library_audit.__main__ import main
from bundled_library_audit.npm import scan_node_modules


def _pkg(root: Path, name: str, version: str) -> Path:
    d = root / name
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": name, "version": version}))
    return d


def test_sharp_libvips_versions_json(tmp_path: Path) -> None:
    nm = tmp_path / "node_modules"
    d = _pkg(nm, "@img/sharp-libvips-linux-x64", "1.0.4")
    # From @img/sharp-libvips-linux-x64 1.0.4's versions.json (shortened).
    (d / "versions.json").write_text(json.dumps({"png": "1.6.43", "webp": "1.4.0", "expat": "2.6.2", "mozjpeg": "0826579"}))
    result = scan_node_modules(nm)
    got = sorted((b.distribution, b.found.library, b.found.version) for b in result.bundled)
    assert got == [("@img/sharp-libvips-linux-x64", "expat", "2.6.2"), ("@img/sharp-libvips-linux-x64", "libpng", "1.6.43"), ("@img/sharp-libvips-linux-x64", "libwebp", "1.4.0")]


def test_addons_and_nested(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    nm = tmp_path / "node_modules"
    d = _pkg(nm, "native-thing", "2.0.0")
    (d / "build").mkdir()
    (d / "build/addon.node").write_bytes(b"\x00OpenSSL 1.1.1w  11 Sep 2023\x00")
    nested = _pkg(d / "node_modules", "inner", "0.1.0")
    (nested / "libcurl.so.4").write_bytes(b"\x00libcurl/8.3.0\x00")
    got = sorted((b.distribution, b.found.library, b.found.version) for b in scan_node_modules(nm).bundled)
    assert got == [("inner", "curl", "8.3.0"), ("native-thing", "openssl", "1.1.1w")]
    # The CLI takes a project directory with node_modules.
    assert main([str(tmp_path)]) == 1
    assert "native-thing 2.0.0: openssl 1.1.1w (addon.node)" in capsys.readouterr().out
