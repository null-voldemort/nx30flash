import os

from nx30flash.config import FIRMWARE_DIR
from nx30flash.ui.ansi import (
    C_ACCENT,
    C_BAD,
    C_OK,
    RESET,
)
from nx30flash.ui.prompts import choose


def default_settings():
    return {
        "port": int(os.environ.get("H3C_SSH_PORT", "99")),
        "protocol": os.environ.get("H3C_SSH_PROTO", "auto"),
        "timeout": 8,
        "workers": 1,
        "boot_timeout": 600,
        "shell_wait": 150,
        "ram_margin": 12,
        "download_timeout": 900,
        "keep_going": False,
        "no_reboot_on_fail": False,
        "force_model": False,
        "redo": False,
        "image": os.environ.get("H3C_IMAGE") or None,
        "user": os.environ.get("H3C_SSH_USER") or None,
        "password": os.environ.get("H3C_SSH_PASS") or None,
        "download_dir": os.path.join(FIRMWARE_DIR, "downloads"),
        "url": os.environ.get("H3C_URL") or None,
        "serve_port": 8080,
        "serve_ip": None,
        "out": ".",
    }


def shown_value(k, v):
    if k == "password" and v:
        return "********"
    return "-" if v is None else str(v)


def settings_menu(s):
    while True:
        keys = sorted(s)
        options = [(k, shown_value(k, s[k])) for k in keys]
        options += [("Reset to defaults", ""), ("Back", "")]
        i = choose("Settings", options)
        if i is None or i == len(options) - 1:
            return
        if i == len(options) - 2:
            s.update(default_settings())
            continue
        k = keys[i]
        orig = s[k]
        if isinstance(orig, bool):
            s[k] = not orig
        else:
            try:
                raw = input(f"{C_ACCENT}?{RESET} {k} [{shown_value(k, orig)}] (Enter keeps, - clears): ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                continue
            if not raw:
                continue
            try:
                if raw == "-":
                    s[k] = None if not isinstance(orig, int) else orig
                elif isinstance(orig, int):
                    s[k] = int(raw)
                else:
                    s[k] = raw
            except ValueError:
                print(f"  {C_BAD}✗ not a valid value for {k}{RESET}")
                continue
        print(f"  {C_OK}✓ {k} = {shown_value(k, s[k])}{RESET}")
