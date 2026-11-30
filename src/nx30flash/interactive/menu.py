import os
import sys

from nx30flash import __author__
from nx30flash.config import load_env
from nx30flash.interactive.actions import do_analyze, do_deep_probe, do_upgrade
from nx30flash.interactive.settings import default_settings, settings_menu
from nx30flash.ui.ansi import (
    C_DIM,
    CLEAR,
    RESET,
    box,
)
from nx30flash.ui.prompts import choose

ITEMS = [
    ("Analyze image", "inspect a .bin locally"),
    ("Deep probe", "read-only device inspection (saves report)"),
    ("Quick check", "preflight only, no flashing"),
    ("Upgrade", "preflight + flash, live progress"),
    ("Settings", ""),
    ("Quit", ""),
]


def main():
    load_env()
    if os.name == "nt":
        os.system("")
    if sys.stdout.isatty():
        sys.stdout.write(CLEAR)
        sys.stdout.flush()
    s = default_settings()

    banner = box("nx30flash", ["  H3C NX30 firmware probe & upgrade", f"  Developed by {__author__}"], width=70)
    while True:
        print()
        print(banner)
        print(f"\n  {C_DIM}tip: probe a lab unit first; the tool will refuse to flash a mismatched image{RESET}")
        choice = choose("Menu", ITEMS)
        if choice is None or choice == 5:
            return 0
        if choice == 0:
            do_analyze(s)
        elif choice == 1:
            do_deep_probe(s)
        elif choice == 2:
            do_upgrade(s, go=False)
        elif choice == 3:
            do_upgrade(s, go=True)
        elif choice == 4:
            settings_menu(s)
