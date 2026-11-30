import time

import pytest

from nx30flash.cli import main
from nx30flash.ui import prompts
from nx30flash.ui.ansi import C_OK, RESET, box, fit, vlen
from nx30flash.ui.live import LiveUI, describe_cmd


def test_vlen_ignores_escape_codes():
    assert vlen(f"{C_OK}abc{RESET}") == 3


@pytest.mark.parametrize("text", ["short", f"{C_OK}coloured{RESET}", "x" * 200])
def test_fit_returns_exact_visible_width(text):
    assert vlen(fit(text, 20)) == 20


def test_box_lines_have_equal_width():
    lines = box("title", ["a", f"{C_OK}bb{RESET}", "c" * 300], width=40).splitlines()
    assert {vlen(ln) for ln in lines} == {42}


def test_confirm_defaults_and_answers(monkeypatch):
    answers = iter(["", "y", "n", "maybe", "yes"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert prompts.confirm("q", default=True) is True
    assert prompts.confirm("q") is True
    assert prompts.confirm("q", default=True) is False
    assert prompts.confirm("q") is True


def test_ask_validates(monkeypatch):
    answers = iter(["bad", "good"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    got = prompts.ask("x", validate=lambda v: (v == "good", "nope"))
    assert got == "good"


def test_ask_returns_none_on_eof(monkeypatch):
    def eof(_):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert prompts.ask("x") is None


def test_describe_cmd_translates_known_commands():
    assert describe_cmd("cat /proc/device-tree/model")[0] == "reading board model"
    assert describe_cmd("wc -c < /tmp/x; echo RC=")[1] is True


def test_live_ui_renders_a_frame_for_every_state():
    ui = LiveUI(
        "t",
        image={"name": "a.bin", "size": 31_000_000, "sha256": "ab" * 32, "product": "NX30-LITE", "version": "V100R001"},
        hosts=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        stages=8,
    )
    ui.stat("10.0.0.1", 0, "waiting")
    ui.stat("10.0.0.2", 2, "downloading 40%", 0.4)
    ui.stat("10.0.0.3", 8, "UPGRADED", 0)
    ui.say("10.0.0.3", "UPGRADED: slot 0 -> 1")
    for cols, rows in [(160, 50), (100, 30), (60, 24), (20, 10)]:
        frame = ui._frame(cols, rows)
        assert len(frame) == rows
        assert all(vlen(ln) <= cols for ln in frame)
    ui.show_log = True
    assert len(ui._frame(100, 30)) == 30
    assert ui.status_of("10.0.0.3") == "done"


def test_live_ui_failure_state():
    ui = LiveUI("t", hosts=["h"], stages=8)
    ui.stat("h", 5, "STOPPED: LOST")
    assert ui.status_of("h") == "failed"
    ui.add_host("h2")
    assert ui.status_of("h2") == "waiting"
    time.sleep(0)


def test_cli_version_and_help(capsys):
    assert main(["--version"]) == 0
    assert "nx30flash" in capsys.readouterr().out
    assert main(["--help"]) == 0
    assert main(["bogus"]) == 2


def test_probe_cli_analyses_an_image_without_a_router(image_path, capsys):
    assert main(["probe", "--image", str(image_path)]) == 0
    out = capsys.readouterr().out
    assert "sha256" in out and "NX30-LITE" in out


def test_upgrade_cli_requires_hosts(image_path):
    with pytest.raises(SystemExit) as e:
        main(["upgrade", "--image", str(image_path)])
    assert e.value.code == 2
