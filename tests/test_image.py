import hashlib

import pytest

from nx30flash.image import analyze_image, image_lines, load_image

from .conftest import build_image


def test_load_image_extracts_product_and_header(image_path):
    img = load_image(str(image_path))
    data = image_path.read_bytes()
    assert img["product"] == "NX30-LITE"
    assert img["version"] == "V100R001"
    assert img["skip"] == 64
    assert img["size"] == len(data)
    assert img["sha256"] == hashlib.sha256(data).hexdigest()


def test_load_image_without_vendor_header(tmp_path):
    p = build_image(tmp_path / "raw.bin", vendor_header=False)
    assert load_image(str(p))["skip"] == 0


def test_load_image_rejects_non_fit(tmp_path):
    p = tmp_path / "junk.bin"
    p.write_bytes(b"\x00" * 8192)
    with pytest.raises(SystemExit):
        load_image(str(p))


def test_load_image_rejects_foreign_header(tmp_path):
    p = tmp_path / "foreign.bin"
    p.write_bytes(b"ABCD" + b"\0" * 60 + b"\xd0\x0d\xfe\xed" + b"\0" * 100)
    with pytest.raises(SystemExit):
        load_image(str(p))


def test_analyze_image_reports_fit_and_hashes(image_path):
    info = analyze_image(str(image_path))
    data = image_path.read_bytes()
    assert info["sha256"] == hashlib.sha256(data).hexdigest()
    assert info["md5"] == hashlib.md5(data).hexdigest()
    assert info["fit_offsets"] == [64]
    assert "MATCH" in info["fit_check"]
    assert any("NX30-LITE" in s for s in info["strings"])
    assert any("sha256" in ln for ln in image_lines(info))
