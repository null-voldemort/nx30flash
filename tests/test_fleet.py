import csv
import glob
import os

from nx30flash import flasher
from nx30flash.interactive import fleet
from nx30flash.interactive.settings import default_settings

from .conftest import FakeRouter


def test_quick_check_runs_through_tracing_and_writes_results(monkeypatch, tmp_path, img):
    routers = {"10.0.0.1": FakeRouter(img), "10.0.0.2": FakeRouter(img, product="NX30-PRO")}
    monkeypatch.setattr(flasher, "connect", lambda host, *a, **k: routers[host])
    monkeypatch.setattr("builtins.input", lambda *_: "")
    monkeypatch.setattr(fleet.transport, "VERBOSE", True)

    originals = (flasher.connect, flasher.wait_port, flasher.relogin, flasher.say, flasher.stat)

    s = default_settings()
    s.update(out=str(tmp_path), serve_port=0, serve_ip="127.0.0.1", workers=2)
    fleet.run_fleet(s, img, list(routers), ("u", "p"), go=False)

    assert (flasher.connect, flasher.wait_port, flasher.relogin) == originals[:3]
    assert flasher.post_check is None
    assert fleet.transport.VERBOSE is True

    (csv_path,) = glob.glob(str(tmp_path / "check_results_*.csv"))
    rows = {r["host"]: r for r in csv.DictReader(open(csv_path, encoding="utf-8"))}
    assert rows["10.0.0.1"]["status"] == "READY"
    assert rows["10.0.0.2"]["status"] == "BLOCKED"
    assert "image is NX30-LITE, router is NX30-PRO" in rows["10.0.0.2"]["detail"]

    (log_path,) = glob.glob(str(tmp_path / "logs" / "nx30flash_*.log"))
    log = open(log_path, encoding="utf-8").read()
    assert "run start: mode=check" in log and "10.0.0.1" in log
    assert os.stat(log_path).st_mode & 0o077 == 0 or os.name == "nt"
    assert not any("upgrade.sh nx" in c for r in routers.values() for c in r.log)
