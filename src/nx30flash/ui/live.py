import datetime
import os
import re
import shutil
import sys
import threading
import time
from collections import deque

from nx30flash.flasher import HALT
from nx30flash.redact import redact
from nx30flash.ui.ansi import (
    ALT_OFF,
    ALT_ON,
    ANSI_RE,
    BELOW,
    BOLD,
    C_ACCENT,
    C_BAD,
    C_BORDER,
    C_DIM,
    C_HEAD,
    C_LABEL,
    C_OK,
    C_RUN,
    C_TITLE,
    C_WARN,
    CLEAR,
    CUR_HIDE,
    CUR_SHOW,
    EOL,
    HOME,
    RESET,
    fit,
    vlen,
)

STAGE_NAMES = ["connect", "preflight", "download", "verify", "start flash", "go down", "flash+boot", "check slot"]
STAGE_HELP = {
    0: "opening a telnet/SSH session to the router and logging in",
    1: "read-only checks: board, product match, tools, boot slot, RAM, /tmp, URL reachable",
    3: "sha256 + size + FIT magic of the downloaded file, compared with the local copy",
    4: "starting /bin/upgrade.sh in the background; the router should drop offline soon",
    5: "router is flashing; it must stop answering within 180s (else it is rebooted and marked FAILED_NO_REBOOT)",
    6: "router is rebooting into the new image; waiting for its ports to answer",
    7: "logging back in and comparing the boot slot before/after",
}
CMD_LABELS = [
    (r"device-tree/model", "reading board model", False),
    (r"fw_printenv productname", "reading product name", False),
    (r"for t in curl wget", "checking tools on the router", False),
    (r"primaryboot", "reading active boot slot", False),
    (r"upgradepartition", "reading target boot slot", False),
    (r"uname -v", "reading kernel build", False),
    (r"openwrt_version", "reading firmware version", False),
    (r"/proc/uptime", "reading uptime", False),
    (r"MemAvailable", "checking free RAM", False),
    (r"df -k /tmp", "checking /tmp space", False),
    (r"curl -sS -I|wget --spider", "checking the router can reach the firmware URL", False),
    (r"mkdir -p", "starting the download on the router", False),
    (r"wc -c <", "polling download size", True),
    (r"cat /tmp/dl\.log", "reading the download log", False),
    (r"killall curl", "cleaning up a failed download", False),
    (r"sha256sum", "verifying the image on the router (sha256)", False),
    (r"/bin/upgrade\.sh", "launching the flash (upgrade.sh)", False),
    (r"upgrade_run\.log", "reading the upgrade log", False),
    (r"reboot", "rebooting the router", False),
    (r"^true$", "shell check", True),
]
BAD_WORDS = (
    "BLOCKED",
    "UNREACHABLE",
    "NOT_STARTED",
    "FAILED_NO_REBOOT",
    "NOT_UPGRADED",
    "LOST",
    "UNVERIFIED",
    "DOWNLOAD_FAILED",
    "ERROR",
)


def describe_cmd(cmd):
    c = cmd.strip()
    for rx, label, silent in CMD_LABELS:
        if re.search(rx, c):
            return label, silent
    return c[:48].replace("\n", " "), False


def out_summary(out):
    for ln in redact(out or "").splitlines():
        ln = ln.strip()
        if ln:
            return ln[:70]
    return ""


def mmss(sec):
    sec = max(0, int(sec))
    return f"{sec // 60}:{sec % 60:02d}"


class LiveUI:
    BAR_W = 20
    SPIN = "|/-\\"
    ESTIMATED = ("waiting for router to go down", "flashing and booting")
    GENERIC = ("connecting", "preflight", "verifying image", "starting upgrade", "logging in, checking slot")
    DONE_OK = ("UPGRADED", "UPGRADED_WEB", "READY", "SKIPPED")
    PROBE_DONE = "done"

    def __init__(self, title, image=None, hosts=None, mode="upgrade", stages=8, workers=1):
        self.title = title
        self.image = image
        self.hosts = list(hosts or [])
        self.mode = mode
        self.stages = max(1, stages)
        self.workers = workers
        self.boot_timeout = 600
        self.port_hint = 99
        self.lock = threading.RLock()
        self.stat_dict = {}
        self.host_t0, self.host_end = {}, {}
        self.stage_t = {}
        self.last_sig = {}
        self.act = {}
        self.dl = {}
        self.probe = {}
        self.went_down = {}
        self.facts, self.link, self.last_say = {}, {}, {}
        self.web_before, self.relogin = {}, {}
        self.events = {}
        self.log = deque(maxlen=200)
        self.logfile = None
        self.start_ts = time.time()
        self.tty = sys.stdout.isatty()
        self.keys_wanted = False
        self.interactive = False
        self.stop_evt = threading.Event()
        self.thread = self.key_thread = None
        self.on_add = None
        self.input_mode = False
        self.buf = ""
        self.msg, self.msg_until = "", 0.0
        self.idle = False
        self.focus = None
        self.show_log = False
        self.zoom = False
        self._grid_cols = 1
        self.finish_evt = threading.Event()
        self.interrupted = threading.Event()

    def open_log(self, path):
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            self.logfile = open(path, "a", encoding="utf-8", buffering=1)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        except OSError:
            self.logfile = None

    def close_log(self):
        if self.logfile:
            try:
                self.logfile.close()
            except OSError:
                pass
            self.logfile = None

    def _filelog(self, host, level, text):
        if self.logfile:
            try:
                self.logfile.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {host:<15} {level:<5} {text}\n")
            except (OSError, ValueError):
                pass

    def event(self, host, text, level="info"):
        with self.lock:
            self.events.setdefault(host, deque(maxlen=300)).append((time.time(), level, text))
            self.last_sig[host] = time.time()
            self._filelog(host, level, text)

    def stat(self, host, idx, text, frac=0.0):
        with self.lock:
            now = time.time()
            prev = self.stat_dict.get(host)
            t0 = prev[3] if prev and prev[0] == idx else now
            self.stat_dict[host] = (idx, text, frac, t0)
            if not prev or prev[:3] != (idx, text, frac):
                self.last_sig[host] = now
            if prev is None or prev[0] != idx or prev[1] != text:
                if text.startswith("STOPPED:") or text in self.DONE_OK:
                    self._filelog(host, "state", text)
            if text != "waiting":
                self.host_t0.setdefault(host, now)
                self.stage_t.setdefault(host, {}).setdefault(idx, now)
            if text in self.DONE_OK or text.startswith("STOPPED:") or text in HALT:
                self.host_end.setdefault(host, now)
            if idx == 2 and text.startswith("downloading") and self.image:
                samples = self.dl.setdefault(host, [])
                samples.append((now, frac * self.image["size"]))
                del samples[:-30]
            if not self.tty and (not prev or prev[0] != idx or prev[1] != text):
                pct = int(min(1.0, (idx + frac) / self.stages) * 100)
                print(f"[{datetime.datetime.now():%H:%M:%S}] {host:<15} {pct:3d}%  {text}")

    def say(self, host, msg):
        with self.lock:
            stamp = f"{datetime.datetime.now():%H:%M:%S}"
            head = msg.split(":", 1)[0].strip()
            level = "bad" if head in BAD_WORDS else "ok" if head in self.DONE_OK else "info"
            if msg == "router went down":
                self.went_down[host] = time.time()
            m = re.match(r"preflight ok \((.*)\)$", msg)
            if m:
                self.facts[host] = m.group(1)
            elif head in self.DONE_OK and ":" in msg:
                self.facts.setdefault(host, msg.split(":", 1)[1].strip())
            if level != "info" or msg.startswith("interrupted"):
                self.last_say[host] = (level, msg)
            self.event(host, msg, level)
            if self.tty:
                self.log.append((stamp, host, msg, level))
            else:
                print(f"[{stamp}] {host:<15} {msg}")

    def add_host(self, host):
        with self.lock:
            if host not in self.hosts:
                self.hosts.append(host)
            self.stat_dict[host] = (0, "waiting", 0.0, time.time())
            for d in (
                self.host_t0,
                self.host_end,
                self.stage_t,
                self.act,
                self.dl,
                self.probe,
                self.went_down,
                self.facts,
                self.link,
                self.last_say,
                self.web_before,
                self.relogin,
            ):
                d.pop(host, None)

    def status_of(self, host):
        with self.lock:
            return self._status(host)[0] if host in self.stat_dict else None

    def set_msg(self, text, secs=8):
        with self.lock:
            self.msg, self.msg_until = text, time.time() + secs

    def act_start(self, host, label, silent):
        with self.lock:
            now = time.time()
            self.act[host] = {"label": label, "t0": now, "run": True}
            self.last_sig[host] = now

    def act_end(self, host, label, silent, dur, code, out):
        with self.lock:
            a = self.act.setdefault(host, {"label": label, "t0": time.time() - dur})
            a.update(run=False, end=time.time())
            self.last_sig[host] = time.time()
            if silent and code == 0:
                return
            summ = out_summary(out)
            text = f"{label}  {dur:.1f}s"
            if code == 124:
                text += "  TIMED OUT"
            elif code:
                text += f"  (exit {code})"
            if summ:
                text += f"  → {summ}"
            self.event(host, text, "ok" if code == 0 else ("warn" if code == 124 else "bad"))

    def probe_begin(self, host, ports, want_open, timeout, need):
        with self.lock:
            self.probe[host] = {
                "ports": {p: None for p in ports},
                "want_open": want_open,
                "t0": time.time(),
                "timeout": timeout,
                "need": need,
                "streak": 0,
                "next": time.time(),
            }

    def probe_result(self, host, states, streak, nxt):
        with self.lock:
            p = self.probe.get(host)
            if not p:
                return
            for port, st in states.items():
                if p["ports"].get(port) is not None and p["ports"][port] != st:
                    self.event(
                        host, f"port {port} {'opened' if st else 'closed'}", "ok" if st == p["want_open"] else "info"
                    )
                p["ports"][port] = st
            p["streak"], p["next"] = streak, nxt
            if p["want_open"] and streak >= p["need"] and "back" not in p:
                p["back"] = time.time()
            self.last_sig[host] = time.time()

    def _status(self, host):
        s = self.stat_dict.get(host)
        if not s:
            return "waiting", 0.0, 0, None
        idx, text, frac, t0 = s
        pct = min(1.0, (idx + frac) / self.stages)
        failed = text.startswith("STOPPED:") or text in HALT
        done = pct >= 1.0 and (text in self.DONE_OK or (self.mode == "probe" and text == self.PROBE_DONE))
        if failed:
            return "failed", pct, idx, text
        if done:
            return "done", pct, idx, text
        return "running" if idx > 0 else "waiting", pct, idx, text

    def _row_el(self, host, now):
        t0 = self.host_t0.get(host)
        return mmss(self.host_end.get(host, now) - t0) if t0 else "-"

    def _warning(self, host, now):
        st, pct, idx, text = self._status(host)
        if st != "running":
            return ""
        a = self.act.get(host)
        if a and a.get("run") and now - a["t0"] > 20 and not (text or "").startswith(self.ESTIMATED):
            return f"command running {int(now - a['t0'])}s - router slow or hung?"
        if idx == 2:
            s = self.dl.get(host) or []
            if len(s) >= 2:
                same = [t for t, b in s if b == s[-1][1]]
                if same and now - same[0] > 10:
                    return f"download stalled {int(now - same[0])}s"
        elif not (text or "").startswith(self.ESTIMATED) and "settling" not in (text or ""):
            quiet = now - self.last_sig.get(host, now)
            if quiet > 25 and not (a and a.get("run")):
                return f"no activity for {int(quiet)}s"
        return ""

    def _focus_host(self):
        if not self.hosts:
            return None
        return self.focus if self.focus in self.hosts else self.hosts[0]

    def _pipeline(self, host, st, idx, text):
        now = time.time()
        times = self.stage_t.get(host, {})
        items = []
        for i, name in enumerate(STAGE_NAMES):
            dur = ""
            if i in times:
                nxt = times.get(i + 1) or (self.host_end.get(host, now) if i == idx else None)
                if nxt:
                    dur = mmss(nxt - times[i])
                elif i == idx:
                    dur = mmss(now - times[i])
            if st == "done":
                skipped = (text == "READY" and i >= 2) or text == "SKIPPED"
                it = f"{C_DIM}– {name}{RESET}" if skipped else f"{C_OK}✓{RESET} {name} {C_DIM}{dur}{RESET}"
            elif st == "waiting":
                it = f"{C_DIM}○ {name}{RESET}"
            elif i < idx:
                it = f"{C_OK}✓{RESET} {name} {C_DIM}{dur}{RESET}"
            elif i == idx:
                if st == "failed":
                    it = f"{C_BAD}✗ {name}{RESET} {C_DIM}{dur}{RESET}"
                else:
                    it = f"{C_RUN}{self.SPIN[int(now * 8) % 4]} {name}{RESET} {C_DIM}{dur}{RESET}"
            else:
                it = f"{C_DIM}○ {name}{RESET}"
            items.append(fit(it, 21))
        return "".join(items[:4]), "".join(items[4:])

    def _live_line(self, host, st, idx, text, frac):
        now = time.time()
        if st == "waiting":
            return f"{C_DIM}queued - starts when a worker slot frees up (workers = {self.workers}){RESET}"
        if st in ("failed", "done"):
            lvl, m = self.last_say.get(host, ("info", text or ""))
            return f"{C_BAD if st == 'failed' else C_OK}result  {m}{RESET}"
        if idx == 2 and self.image:
            size = self.image["size"]
            got = frac * size
            s = self.dl.get(host) or []
            speed = None
            if len(s) >= 2:
                t1, b1 = s[0]
                t2, b2 = s[-1]
                if t2 > t1:
                    speed = (b2 - b1) / (t2 - t1)
            sp = f"{speed / 1048576:.2f} MiB/s" if speed is not None else "… MiB/s"
            eta = mmss((size - got) / speed) if speed and speed > 0 else "?"
            return (
                f"{C_LABEL}download{RESET}  {got / 1048576:.1f}/{size / 1048576:.1f} MiB  "
                f"{int(frac * 100)}%  {sp}  ETA {eta}   {C_DIM}(router pulls it from the URL itself){RESET}"
            )
        if idx == 7 and self.relogin.get(host):
            i, tries, err, give_up = self.relogin[host]
            p = self.probe.get(host) or {}
            web = [pt for pt, v in (p.get("ports") or {}).items() if v and pt != self.port_hint]
            why = ""
            if "refused" in (err or "").lower():
                why = f"port {self.port_hint} refuses connections - the shell (telnet/SSH) service is not running" + (
                    f", but web port {','.join(map(str, web))} is up" if web else ""
                )
            elif err:
                why = err
            left = max(0, int(give_up - now))
            return (
                f"{C_LABEL}login{RESET}  attempt {i}/{tries} · {why} · "
                f"{C_DIM}shell retries end in {left}s, then the web UI is checked instead{RESET}"
            )
        if idx in (5, 6, 7) and self.probe.get(host):
            p = self.probe[host]
            ports = " ".join(f"{pt}{'✓' if v else '✗' if v is False else '?'}" for pt, v in p["ports"].items())
            down = self.went_down.get(host)
            if idx == 5:
                state = "still answering - waiting for it to go offline"
                left = f"{max(0, int(p['t0'] + p['timeout'] - now))}s left"
            elif p.get("back"):
                state = f"back online after {mmss(p['back'] - down) if down else '?'}"
                left = "settling"
            else:
                state = f"offline {mmss(now - down)}" if down else "rebooting"
                left = f"{max(0, int(p['t0'] + p['timeout'] - now))}s until timeout"
            return f"{C_LABEL}link{RESET}  {state} · ports {ports} · streak {p['streak']}/{p['need']} · {left}"
        return f"{C_LABEL}doing{RESET}  {STAGE_HELP.get(idx, '')}"

    def _action_bar(self):
        if self.input_mode:
            return (
                f"{C_ACCENT}add router(s){RESET} {C_DIM}(IPs, space/comma separated){RESET}"
                f" › {self.buf}█   {C_DIM}Enter = start · Esc = cancel{RESET}"
            )
        if not self.keys_wanted:
            return ""
        if not self.interactive:
            return f"{C_DIM}(live keys unavailable in this terminal){RESET}"
        keys = (
            f"{C_ACCENT}[arrows/Tab]{RESET} select  {C_ACCENT}[z]{RESET} zoom  "
            f"{C_ACCENT}[f]{RESET} next failed  {C_ACCENT}[l]{RESET} "
            f"{'panes' if self.show_log else 'all-log'}  {C_ACCENT}[a]{RESET} add router"
        )
        if self.idle:
            hint = f"{C_OK}all finished{RESET}  {keys}  {C_ACCENT}[q]{RESET}/Enter finish"
        else:
            hint = f"{keys}  {C_DIM}[q] finish when done{RESET}"
        if self.msg and time.time() < self.msg_until:
            hint += f"   {C_WARN}{self.msg}{RESET}"
        return hint

    MIN_PANE_W = 46
    MIN_PANE_H = 10

    @staticmethod
    def _wrap(s, width, maxlines):
        lines, cur, curv, active = [], "", 0, ""
        for wd in s.split(" "):
            wv = vlen(wd)
            if cur and curv + 1 + wv > width:
                lines.append(cur + RESET)
                cur, curv = active + wd, wv
            else:
                cur = f"{cur} {wd}" if cur else wd
                curv += (1 if curv else 0) + wv
            for m in ANSI_RE.finditer(wd):
                active = "" if m.group() == RESET else active + m.group()
        if cur:
            lines.append(cur)
        if len(lines) > maxlines:
            lines = lines[:maxlines]
            lines[-1] = fit(lines[-1] + " …", width) if vlen(lines[-1]) < width else fit(lines[-1], width)
        return lines

    def _boxed(self, title, body, w, h, bc, heavy=False):
        tl, tr, bl, br, hz, vt = ("┏", "┓", "┗", "┛", "━", "┃") if heavy else ("╭", "╮", "╰", "╯", "─", "│")
        iw, ih = w - 4, h - 2
        title = fit(title, max(4, w - 6)) if vlen(title) > w - 6 else title
        pad = max(0, w - 3 - vlen(title))
        out = [f"{bc}{tl}{hz}{RESET}{title}{bc}{hz * pad}{tr}{RESET}"]
        body = list(body[:ih]) + [""] * max(0, ih - len(body))
        for ln in body:
            out.append(f"{bc}{vt}{RESET} {fit(ln, iw)} {bc}{vt}{RESET}")
        out.append(f"{bc}{bl}{hz * (w - 2)}{br}{RESET}")
        return out

    def _stage_marks(self, st, idx, text):
        now = time.time()
        marks = []
        for i in range(len(STAGE_NAMES)):
            if st == "done":
                skipped = (text == "READY" and i >= 2) or text == "SKIPPED"
                marks.append(f"{C_DIM}–{RESET}" if skipped else f"{C_OK}✓{RESET}")
            elif st == "waiting" or i > idx:
                marks.append(f"{C_DIM}○{RESET}")
            elif i < idx:
                marks.append(f"{C_OK}✓{RESET}")
            elif st == "failed":
                marks.append(f"{C_BAD}✗{RESET}")
            else:
                marks.append(f"{C_RUN}{self.SPIN[int(now * 8) % 4]}{RESET}")
        return "".join(marks)

    def _pane(self, host, w, h, selected):
        now = time.time()
        st, pct, idx, text = self._status(host)
        s = self.stat_dict.get(host)
        frac = s[2] if s else 0.0
        color = {"failed": C_BAD, "done": C_OK, "running": C_RUN, "waiting": C_DIM}[st]
        sym = {"failed": "✗", "done": "✓", "waiting": "·"}.get(st) or self.SPIN[int(now * 8) % len(self.SPIN)]
        iw, ih = w - 4, h - 2
        probe = self.mode == "probe"
        a = self.act.get(host)

        phase = text or "waiting"
        if st == "running" and phase in self.GENERIC and a and a.get("run"):
            phase += f" › {a['label']}"
        core = [f"{color}{fit(phase, iw - 6)}{RESET} {C_DIM}{self._row_el(host, now):>5}{RESET}"]

        est = st == "running" and (text or "").startswith(self.ESTIMATED)
        pcts = f"{'~' if est else ''}{int(pct * 100)}%"
        bw = max(6, iw - 6)
        n = int(pct * bw)
        core.append(f"{color}{'█' * n}{C_DIM}{'░' * (bw - n)}{RESET} {color}{pcts:>5}{RESET}")

        if not probe:
            if iw >= 88:
                core += list(self._pipeline(host, st, idx, text))
            else:
                label = ""
                if st in ("running", "failed") and 0 <= idx < len(STAGE_NAMES):
                    label = f"  {C_DIM}{idx + 1}/{len(STAGE_NAMES)}{RESET} {STAGE_NAMES[idx]}"
                core.append(self._stage_marks(st, idx, text) + label)
            core += self._wrap(self._live_line(host, st, idx, text, frac), iw, 3 if ih >= 11 else 2)
        warn = self._warning(host, now)
        if warn:
            core.append(f"{C_WARN}⚠ {warn}{RESET}")

        extras = []
        facts, link = self.facts.get(host), self.link.get(host)
        if facts or link:
            extras.append(f"{C_LABEL}router{RESET}  {facts or ''}" + (f"  {C_DIM}· {link}{RESET}" if link else ""))

        rest = ih - len(core) - 1
        if rest >= 4 and extras:
            core += extras
            rest -= len(extras)
        core.append(f"{C_BORDER}{'┄' * iw}{RESET}")
        rest = max(0, ih - len(core))

        trace = []
        for ts, lvl, t in list(self.events.get(host, []))[-rest:] if rest else []:
            tsym = {"ok": f"{C_OK}✓", "bad": f"{C_BAD}✗", "warn": f"{C_WARN}⚠"}.get(lvl, f"{C_DIM}·")
            trace.append(f"{C_DIM}{datetime.datetime.fromtimestamp(ts):%H:%M:%S}{RESET} {tsym}{RESET} {t}")

        bc = (BOLD if selected else "") + (C_BORDER if st == "waiting" else color)
        title = f" {color}{sym}{RESET}{BOLD if selected else ''} {host} {RESET}"
        return self._boxed(title, (core + trace)[:ih], w, h, bc, heavy=selected)

    def _log_view(self, cols, avail):
        body = []
        for stamp, host, msg, lvl in list(self.log)[-(avail - 2) :]:
            col = {"bad": C_BAD, "ok": C_OK}.get(lvl, "")
            body.append(f"{C_DIM}{stamp}{RESET}  {C_ACCENT}{host:<15}{RESET}  {col}{msg}{RESET}")
        return self._boxed(f" {C_HEAD}all routers - log{RESET} ", body, cols, avail, C_BORDER)

    def _frame(self, cols, rows):
        out = []
        counts = {"running": 0, "waiting": 0, "failed": 0, "done": 0}
        for h in self.hosts:
            counts[self._status(h)[0]] += 1
        el = mmss(time.time() - self.start_ts)
        left = f"{C_TITLE}{self.title}{RESET}"
        right = (
            f"{C_LABEL}routers{RESET} {len(self.hosts)}  {C_RUN}running {counts['running']}{RESET}  "
            f"{C_DIM}queued {counts['waiting']}{RESET}  {C_OK}done {counts['done']}{RESET}  "
            f"{(C_BAD if counts['failed'] else C_DIM)}failed {counts['failed']}{RESET}  "
            f"{C_LABEL}workers{RESET} {self.workers}  {C_LABEL}elapsed{RESET} {el}"
        )
        gap = max(2, cols - vlen(left) - vlen(right))
        out.append(fit(left + " " * gap + right, cols))
        if self.image:
            img = self.image
            out.append(
                fit(
                    f"{C_LABEL}image{RESET} {img['name']}  {img['size'] / 1048576:.1f} MiB  "
                    f"{img.get('product') or '?'} {img.get('version', '?')}  "
                    f"sha256 {img['sha256'][:12]}",
                    cols,
                )
            )
        else:
            out.append(f"{C_DIM}(no image selected){RESET}")

        avail = rows - 4
        hosts = list(self.hosts)
        page_note = ""
        if avail < self.MIN_PANE_H or cols < 30:
            out += [
                fit(
                    f"{C_WARN}terminal too small - enlarge the window (need at least 30x{self.MIN_PANE_H + 4}){RESET}",
                    cols,
                )
            ]
            out += [""] * max(0, rows - len(out) - 2)
        elif self.show_log:
            self._grid_cols = 1
            out += self._log_view(cols, avail)
        elif not hosts:
            out += [""] * avail
        else:
            fh = self._focus_host()
            if self.zoom:
                page, c, r_act = [fh], 1, 1
            else:
                n = len(hosts)
                c = max(1, min(n, cols // self.MIN_PANE_W))
                r = max(1, min(-(-n // c), avail // self.MIN_PANE_H))
                per = c * r
                pages = -(-n // per)
                pg = hosts.index(fh) // per
                page = hosts[pg * per : (pg + 1) * per]
                r_act = -(-len(page) // c)
                if pages > 1:
                    page_note = f"page {pg + 1}/{pages}  "
            self._grid_cols = c
            base, extra = divmod(avail, r_act)
            for ri in range(r_act):
                row_hosts = page[ri * c : (ri + 1) * c]
                ph = base + (1 if ri < extra else 0)
                k = len(row_hosts)
                wbase, wextra = divmod(cols - (k - 1), k)
                panes = [
                    self._pane(hn, wbase + (1 if i < wextra else 0), ph, hn == fh) for i, hn in enumerate(row_hosts)
                ]
                for lines in zip(*panes):
                    out.append(" ".join(lines))

        out += [""] * max(0, rows - 2 - len(out))
        out = out[: rows - 2]
        out.append(fit(self._action_bar(), cols))
        out.append(fit(f"{C_DIM}{page_note}~ = estimated  ·  Ctrl-C interrupts{RESET}", cols))
        return out

    def _render(self):
        cols, rows = shutil.get_terminal_size((100, 30))
        with self.lock:
            frame = self._frame(cols, rows)[:rows]
            sys.stdout.write(HOME + (EOL + "\n").join(frame) + EOL + BELOW)
            sys.stdout.flush()

    def _loop(self):
        while not self.stop_evt.wait(0.1):
            try:
                self._render()
            except Exception:
                pass

    def _move(self, step):
        with self.lock:
            if not self.hosts:
                return
            cur = self._focus_host()
            i = self.hosts.index(cur) if cur in self.hosts else 0
            self.focus = self.hosts[(i + step) % len(self.hosts)]

    def _move_row(self, direction):
        with self.lock:
            if not self.hosts:
                return
            cur = self._focus_host()
            i = self.hosts.index(cur) + direction * max(1, self._grid_cols)
            if 0 <= i < len(self.hosts):
                self.focus = self.hosts[i]

    def _jump_failed(self):
        with self.lock:
            bad = [h for h in self.hosts if self._status(h)[0] == "failed"]
            if not bad:
                self.set_msg("no failed routers")
                return
            cur = self._focus_host()
            after = [h for h in bad if self.hosts.index(h) > self.hosts.index(cur)]
            self.focus = (after or bad)[0]

    def _key(self, ch):
        if ch == "\x03":
            self.interrupted.set()
            return
        if ch in ("UP", "DOWN", "LEFT", "RIGHT", "BTAB"):
            if not self.input_mode:
                if ch in ("UP", "DOWN"):
                    self._move_row(1 if ch == "DOWN" else -1)
                else:
                    self._move(1 if ch == "RIGHT" else -1)
            return
        with self.lock:
            if self.input_mode:
                if ch in ("\r", "\n"):
                    raw, self.buf, self.input_mode = self.buf.strip(), "", False
                    hosts = [h for h in re.split(r"[\s,;]+", raw) if h]
                    if hosts and self.on_add:
                        self.set_msg(self.on_add(hosts))
                elif ch == "\x1b":
                    self.buf, self.input_mode = "", False
                elif ch in ("\x7f", "\b"):
                    self.buf = self.buf[:-1]
                elif ch.isprintable():
                    self.buf += ch
                return
            low = ch.lower()
            if low in ("a", "+", "n"):
                self.input_mode, self.buf = True, ""
            elif ch == "\t" or low == "j":
                self._move(1)
            elif low == "k":
                self._move(-1)
            elif low == "f":
                self._jump_failed()
            elif low == "z":
                self.zoom = not self.zoom
            elif low == "l":
                self.show_log = not self.show_log
            elif low == "q" or ch in ("\r", "\n"):
                if self.idle:
                    self.finish_evt.set()
                elif low == "q":
                    self.set_msg("routers still running - wait, or Ctrl-C to interrupt")

    def _key_loop(self):
        if os.name == "nt":
            import msvcrt

            while not self.stop_evt.is_set():
                if msvcrt.kbhit():
                    ch = msvcrt.getwch()
                    if ch in ("\x00", "\xe0"):
                        code = msvcrt.getwch()
                        key = {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT"}.get(code)
                        if key:
                            self._key(key)
                        continue
                    self._key(ch)
                else:
                    time.sleep(0.03)
            while msvcrt.kbhit():
                msvcrt.getwch()
            return
        import select
        import termios
        import tty

        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            while not self.stop_evt.is_set():
                r, _, _ = select.select([fd], [], [], 0.1)
                if not r:
                    continue
                data = os.read(fd, 1024).decode("utf-8", "ignore")
                if data.startswith("\x1b") and len(data) > 1:
                    seq = {"\x1b[A": "UP", "\x1b[B": "DOWN", "\x1b[C": "RIGHT", "\x1b[D": "LEFT", "\x1b[Z": "BTAB"}.get(
                        data[:3]
                    )
                    if seq:
                        self._key(seq)
                    continue
                for ch in data:
                    self._key(ch)
        finally:
            termios.tcflush(fd, termios.TCIFLUSH)
            termios.tcsetattr(fd, termios.TCSADRAIN, old)

    def start(self, keys=False):
        self.keys_wanted = keys
        if not self.tty:
            return
        sys.stdout.write(ALT_ON + CUR_HIDE + CLEAR)
        sys.stdout.flush()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        if keys and sys.stdin.isatty():
            try:
                if os.name != "nt":
                    import termios
                self.interactive = True
                self.key_thread = threading.Thread(target=self._key_loop, daemon=True)
                self.key_thread.start()
            except ImportError:
                self.interactive = False

    def stop_ui(self):
        if not self.tty:
            return
        self.stop_evt.set()
        for t in (self.thread, self.key_thread):
            if t:
                t.join(timeout=2)
        sys.stdout.write(CUR_SHOW + ALT_OFF)
        sys.stdout.flush()
