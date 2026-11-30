import pytest

from nx30flash import flasher

from .conftest import new_ctl

URL = "http://fw.example/NX30-test.bin"


def run_one(monkeypatch, router, args, img, after=None, wait_ok=True):
    monkeypatch.setattr(flasher, "connect", lambda *a, **k: router)
    monkeypatch.setattr(flasher, "wait_port", lambda *a, **k: wait_ok)
    monkeypatch.setattr(flasher, "relogin", lambda *a, **k: (after, None if after else "refused"))
    return flasher.upgrade_one("10.0.0.1", args, img, lambda h: URL, ("u", "p"), new_ctl())


def test_preflight_only_reports_ready(engine, monkeypatch, fake_router, args, img):
    rec = run_one(monkeypatch, fake_router, args, img)
    assert rec["status"] == "READY"
    assert not any("upgrade.sh fw_h3c.bin" in c for c in fake_router.log), "must never flash in check mode"


@pytest.mark.parametrize(
    "tweak, expect",
    [
        ({"product": "NX30-PRO"}, "image is NX30-LITE, router is NX30-PRO"),
        ({"model": "some other SoC"}, "not an IPQ5018 board"),
        ({"mem_kb": 5_000}, "low RAM"),
        ({"tmp_free_kb": 100}, "/tmp too small"),
        ({"up": "30"}, "booted 30s ago"),
        ({"url_ok": False}, "cannot fetch firmware url"),
        ({"tools_missing": ["sysupgrade"]}, "missing on router: sysupgrade"),
    ],
)
def test_preflight_blocks_unsafe_routers(engine, monkeypatch, fake_router, args, img, tweak, expect):
    fake_router.state.update(tweak)
    rec = run_one(monkeypatch, fake_router, args, img)
    assert rec["status"] == "BLOCKED"
    assert expect in rec["detail"]
    assert not any("upgrade.sh fw_h3c.bin" in c for c in fake_router.log)


def test_full_flash_reports_upgraded_when_slot_changes(engine, monkeypatch, fake_router, args, img):
    from .conftest import FakeRouter

    args.go = True
    after = FakeRouter(img, boot="1")
    rec = run_one(monkeypatch, fake_router, args, img, after=after)
    assert rec["status"] == "UPGRADED"
    assert rec["before_boot"] == "0" and rec["after_boot"] == "1"
    assert any("upgrade.sh fw_h3c.bin" in c for c in fake_router.log)


def test_full_flash_reports_not_upgraded_when_slot_unchanged(engine, monkeypatch, fake_router, args, img):
    from .conftest import FakeRouter

    args.go = True
    rec = run_one(monkeypatch, fake_router, args, img, after=FakeRouter(img, boot="0"))
    assert rec["status"] == "NOT_UPGRADED"


def test_checksum_mismatch_aborts_before_flashing(engine, monkeypatch, fake_router, args, img):
    args.go = True
    fake_router.state["sha"] = "0" * 64
    rec = run_one(monkeypatch, fake_router, args, img)
    assert rec["status"] == "DOWNLOAD_FAILED"
    assert not any("upgrade.sh fw_h3c.bin" in c for c in fake_router.log)


def test_router_that_never_goes_down_is_marked_failed(engine, monkeypatch, fake_router, args, img):
    from .conftest import FakeRouter

    args.go = True
    rec = run_one(monkeypatch, fake_router, args, img, after=FakeRouter(img), wait_ok=False)
    assert rec["status"] == "FAILED_NO_REBOOT"


def test_unreachable_router(engine, monkeypatch, args, img):
    def boom(*a, **k):
        raise OSError("no route")

    monkeypatch.setattr(flasher, "connect", boom)
    rec = flasher.upgrade_one("10.0.0.9", args, img, lambda h: URL, ("u", "p"), new_ctl())
    assert rec["status"] == "UNREACHABLE"


def test_halting_failure_stops_later_routers(engine, monkeypatch, fake_router, args, img):
    fake_router.state["product"] = "NX30-PRO"
    ctl = new_ctl()
    monkeypatch.setattr(flasher, "connect", lambda *a, **k: fake_router)
    first = flasher.upgrade_one("10.0.0.1", args, img, lambda h: URL, ("u", "p"), ctl)
    assert first["status"] == "BLOCKED"
    assert not ctl["abort"].is_set()
    assert "LOST" in flasher.HALT and "BLOCKED" not in flasher.HALT


def test_already_upgraded_host_is_skipped(engine, monkeypatch, fake_router, args, img):
    ctl = new_ctl()
    ctl["state"]["10.0.0.1"] = "UPGRADED"
    monkeypatch.setattr(flasher, "connect", lambda *a, **k: fake_router)
    rec = flasher.upgrade_one("10.0.0.1", args, img, lambda h: URL, ("u", "p"), ctl)
    assert rec["status"] == "SKIPPED"
    assert fake_router.log == []
