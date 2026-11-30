import argparse
import hashlib
import re
import struct
import threading

import pytest

from nx30flash import flasher
from nx30flash.image import load_image


def build_image(path, product="NX30-LITE", version="V100R001", vendor_header=True):
    fit_body = b"\xd0\x0d\xfe\xed" + b"\0\0\0\0" + (product + version).encode() + b"\0" * 200
    fit = fit_body[:4] + struct.pack(">I", len(fit_body)) + fit_body[8:]
    data = (b"H3C_" + b"\0" * 60 if vendor_header else b"") + fit
    path.write_bytes(data)
    return path


@pytest.fixture
def image_path(tmp_path):
    return build_image(tmp_path / "NX30-test.bin")


@pytest.fixture
def img(image_path):
    return load_image(str(image_path))


class FakeRouter:
    def __init__(self, img, product="NX30-LITE", boot="0", up="5000"):
        self.img = img
        self.state = {
            "model": "Qualcomm IPQ5018 test board",
            "product": product,
            "boot": boot,
            "other": "rootfs1",
            "up": up,
            "mem_kb": 500_000,
            "tmp_free_kb": 400_000,
            "url_ok": True,
            "sha": img["sha256"],
            "dl_size": img["size"],
            "magic": "d00dfeed",
            "tools_missing": [],
        }
        self.log = []

    def close(self):
        pass

    def run(self, cmd, timeout=20):
        self.log.append(cmd)
        s = self.state
        if "device-tree/model" in cmd:
            return 0, s["model"]
        if "fw_printenv productname" in cmd:
            return 0, f"productname={s['product']}"
        if "for t in curl wget sha256sum" in cmd:
            names = "curl wget sha256sum dumpimage hexdump dd sysupgrade".split() + ["upgrade.sh"]
            return 0, "\n".join(f"{n}={'NO' if n in s['tools_missing'] else 'yes'}" for n in names)
        if "primaryboot" in cmd:
            return 0, s["boot"]
        if "upgradepartition" in cmd:
            return 0, s["other"]
        if "uname -v" in cmd:
            return 0, "#1 SMP build-a"
        if "openwrt_version" in cmd:
            return 0, "r1234"
        if "/proc/uptime" in cmd:
            return 0, s["up"]
        if "MemAvailable" in cmd:
            return 0, f"MemAvailable:    {s['mem_kb']} kB"
        if "df -k /tmp" in cmd:
            return 0, f"tmpfs 500000 1000 {s['tmp_free_kb']} 1% /tmp"
        if "curl -sS -I" in cmd or "wget --spider" in cmd:
            return 0, "HTTP/1.1 200 OK" if s["url_ok"] else "curl: (7) Failed to connect"
        if "mkdir -p" in cmd:
            return 0, "started"
        if "wc -c < /tmp/ftproot" in cmd and "RC=" in cmd:
            return 0, f"{s['dl_size']}\nRC=0"
        if "sha256sum" in cmd and "dd if=" in cmd:
            return 0, f"{s['sha']}  /tmp/ftproot/version/fw_h3c.bin\n{s['dl_size']}\n{s['magic']}"
        if "/bin/upgrade.sh" in cmd:
            return 0, "1"
        if cmd.startswith("rm -f") or "killall" in cmd or "tail -n" in cmd or "cat /tmp/dl.log" in cmd:
            return 0, ""
        raise AssertionError(f"FakeRouter got an unexpected command: {cmd!r}")


@pytest.fixture
def fake_router(img):
    return FakeRouter(img)


@pytest.fixture
def args():
    return argparse.Namespace(
        port=99,
        protocol="auto",
        timeout=1,
        go=False,
        yes=True,
        workers=1,
        boot_timeout=5,
        download_timeout=5,
        keep_going=False,
        no_reboot_on_fail=False,
        force_model=False,
        ram_margin=12,
        redo=False,
        out=".",
    )


@pytest.fixture
def engine(monkeypatch):
    events = []
    monkeypatch.setattr(flasher, "say", lambda host, msg: events.append((host, msg)))
    monkeypatch.setattr(
        flasher, "stat", lambda host, idx, text, frac=0.0: flasher.STAT.__setitem__(host, (idx, text, frac, 0))
    )
    monkeypatch.setattr(flasher.time, "sleep", lambda s: None)
    flasher.STAT.clear()
    return events


def new_ctl():
    return {"abort": threading.Event(), "state": {}}


def sha(data):
    return hashlib.sha256(data).hexdigest()


__all__ = ["FakeRouter", "build_image", "new_ctl", "sha", "re"]
