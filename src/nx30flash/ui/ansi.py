import re
import shutil

CSI = "\033["
RESET = f"{CSI}0m"
BOLD = f"{CSI}1m"
DIM = f"{CSI}2m"
C_TITLE = BOLD + f"{CSI}96m"
C_HEAD = BOLD + f"{CSI}96m"
C_LABEL = f"{CSI}90m"
C_OK = f"{CSI}92m"
C_WARN = f"{CSI}93m"
C_BAD = f"{CSI}91m"
C_RUN = f"{CSI}93m"
C_DIM = f"{CSI}90m"
C_ACCENT = f"{CSI}94m"
C_BORDER = f"{CSI}90m"

ALT_ON = f"{CSI}?1049h"
ALT_OFF = f"{CSI}?1049l"
CUR_HIDE = f"{CSI}?25l"
CUR_SHOW = f"{CSI}?25h"
CLEAR = f"{CSI}2J{CSI}H"
HOME = f"{CSI}H"
EOL = f"{CSI}K"
BELOW = f"{CSI}J"

ANSI_RE = re.compile(r"\033\[[0-9;?]*[A-Za-z]")


def vlen(s):
    return len(ANSI_RE.sub("", s))


def fit(s, width):
    v = vlen(s)
    if v <= width:
        return s + " " * (width - v)
    out, vis, i = [], 0, 0
    while i < len(s) and vis < width - 1:
        if s[i] == "\033":
            m = ANSI_RE.match(s, i)
            if m:
                out.append(m.group())
                i = m.end()
                continue
        out.append(s[i])
        vis += 1
        i += 1
    return "".join(out) + "…" + RESET


def box(title, lines, width=None):
    if width is None:
        width = min(shutil.get_terminal_size((100, 30)).columns - 4, 100)
    pad = max(0, width - vlen(title) - 3)
    out = [f"{C_BORDER}╭─ {C_TITLE}{title}{C_BORDER} {'─' * pad}╮{RESET}"]
    for ln in lines:
        out.append(f"{C_BORDER}│{RESET} {fit(ln, width - 2)} {C_BORDER}│{RESET}")
    out.append(f"{C_BORDER}╰{'─' * width}╯{RESET}")
    return "\n".join(out)
