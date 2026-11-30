import pathlib
import urllib.error
import urllib.request

import pytest

from nx30flash import config
from nx30flash.interactive.settings import default_settings
from nx30flash.server import make_server


def test_server_serves_only_the_firmware_file(image_path):
    srv = make_server(str(image_path), 0)
    port = srv.server_address[1]
    try:
        body = urllib.request.urlopen(f"http://127.0.0.1:{port}/{image_path.name}", timeout=3).read()
        assert body == image_path.read_bytes()
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/other.bin", timeout=3)
        assert e.value.code == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_load_env_does_not_override_existing(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text('# c\nA_NEW="x y"\nA_OLD=from_file\n')
    monkeypatch.setenv("A_OLD", "from_shell")
    monkeypatch.delenv("A_NEW", raising=False)
    config.load_env(str(env))
    import os

    assert os.environ["A_NEW"] == "x y"
    assert os.environ["A_OLD"] == "from_shell"


def test_defaults_contain_no_credentials(monkeypatch):
    for k in ("H3C_SSH_USER", "H3C_SSH_PASS", "H3C_IMAGE", "H3C_URL"):
        monkeypatch.delenv(k, raising=False)
    s = default_settings()
    assert s["user"] is None and s["password"] is None and s["image"] is None and s["url"] is None


def test_no_embedded_secrets_in_source():
    root = pathlib.Path(__file__).resolve().parents[1]
    banned = ["admin@123", "103.144.89.254"]
    for path in list((root / "src").rglob("*.py")) + [root / "README.md", root / ".env.example"]:
        text = path.read_text(encoding="utf-8")
        for b in banned:
            assert b not in text, f"{b!r} found in {path}"
