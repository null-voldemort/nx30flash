import os
import shutil
import sys

from nx30flash.ui.ansi import (
    BOLD,
    C_ACCENT,
    C_BAD,
    C_DIM,
    C_HEAD,
    C_WARN,
    CSI,
    CUR_HIDE,
    CUR_SHOW,
    EOL,
    RESET,
    fit,
    vlen,
)


def ask(prompt, default=None, validate=None):
    while True:
        tail = f" [{default}]" if default is not None else ""
        try:
            raw = input(f"{C_ACCENT}?{RESET} {prompt}{tail}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if not raw and default is not None:
            return default
        if not raw:
            continue
        if validate:
            ok, err = validate(raw)
            if not ok:
                print(f"  {C_BAD}✗ {err}{RESET}")
                continue
        return raw


def confirm(prompt, default=False):
    suffix = " [Y/n]" if default else " [y/N]"
    while True:
        try:
            raw = input(f"{C_WARN}?{RESET} {prompt}{suffix}: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if not raw:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False


def pause(msg="Press Enter to continue"):
    try:
        input(f"\n{C_DIM}{msg} …{RESET}")
    except (EOFError, KeyboardInterrupt):
        print()


def read_key():
    if os.name == "nt":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            return {"H": "UP", "P": "DOWN"}.get(msvcrt.getwch(), "")
        if ch == "\x03":
            raise KeyboardInterrupt
        return {"\r": "ENTER", "\n": "ENTER", "\x1b": "ESC"}.get(ch, ch)
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        data = os.read(fd, 8).decode("utf-8", "ignore")
        if data.startswith("\x1b") and len(data) == 1:
            return "ESC"
        if data.startswith("\x1b"):
            return {"\x1b[A": "UP", "\x1b[B": "DOWN"}.get(data[:3], "")
        if data == "\x03":
            raise KeyboardInterrupt
        return "ENTER" if data in ("\r", "\n") else data[:1]
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def choose(title, options, default=0):
    n = len(options)
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if interactive and os.name != "nt":
        try:
            import termios
        except ImportError:
            interactive = False
    width = shutil.get_terminal_size((100, 30)).columns - 4
    lw = min(max(vlen(o[0]) for o in options), max(20, width // 2))

    def line(i, cur):
        label, detail = options[i]
        mark = f"{C_ACCENT}❯{RESET}" if i == cur else " "
        body = f"{fit(label, lw)}  {C_DIM}{detail}{RESET}"
        return f"  {mark} " + (BOLD + body if i == cur else body) + RESET

    print(f"\n{C_HEAD}{title}{RESET}")
    if not interactive:
        for i in range(n):
            print(f"  {C_ACCENT}[{i + 1}]{RESET} {options[i][0]}  {C_DIM}{options[i][1]}{RESET}")
        while True:
            raw = ask("number", default=str(default + 1))
            if raw is None:
                return None
            if raw.isdigit() and 1 <= int(raw) <= n:
                return int(raw) - 1
            print(f"  {C_BAD}✗ pick 1-{n}{RESET}")
    print(f"  {C_DIM}↑/↓ move · Enter select · 1-9 quick pick · Esc cancel{RESET}")
    cur = min(max(default, 0), n - 1)
    sys.stdout.write(CUR_HIDE)
    try:
        sys.stdout.write("\n".join(line(i, cur) + EOL for i in range(n)) + "\n")
        while True:
            sys.stdout.flush()
            k = read_key()
            if k in ("UP", "k"):
                cur = (cur - 1) % n
            elif k in ("DOWN", "j"):
                cur = (cur + 1) % n
            elif k == "ENTER":
                return cur
            elif k == "ESC" or k == "q":
                return None
            elif k.isdigit() and 1 <= int(k) <= min(n, 9):
                return int(k) - 1
            else:
                continue
            sys.stdout.write(f"{CSI}{n}A" + "\n".join(line(i, cur) + EOL for i in range(n)) + "\n")
    finally:
        sys.stdout.write(CUR_SHOW)
        sys.stdout.flush()
