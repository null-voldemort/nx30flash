import datetime
import re
import shlex
import shutil
import socket
import sys
import threading
import time

from nx30flash.redact import redact
from nx30flash.transport import connect as _connect

RDIR = "/tmp/ftproot/version"
RNAME = "fw_h3c.bin"
HALT = {"FAILED_NO_REBOOT", "NOT_UPGRADED", "LOST", "UNVERIFIED", "DOWNLOAD_FAILED", "ERROR"}
HEX = "hexdump -v -e '1/1 \"%02x\"'"
BEG = re.compile(r"__B1__\s*\n?")
PLOCK = threading.RLock()
STAT, ORDER, UI = {}, [], {"on": False, "drawn": 0}
STAGES, BAR = 8, 24
post_check = None


def connect(*args, **kw):
    conn = _connect(*args, **kw)
    raw = conn.run

    def run(cmd, timeout=20):
        code, out = raw(f"printf '__B%s__\\n' 1; {cmd}", timeout=timeout)
        parts = BEG.split(out)
        return code, (parts[-1] if len(parts) > 1 else out).strip()

    conn.run = run
    return conn


def _line(h):
    idx, text, frac, t0 = STAT[h]
    p = min(1.0, (idx + frac) / STAGES)
    n = int(p * BAR)
    el = int(time.time() - t0)
    return f"{h:<15} [{'#' * n}{'-' * (BAR - n)}] {int(p * 100):3d}%  {text}  ({el // 60}:{el % 60:02d})"


def draw():
    if not UI["on"]:
        return
    w = shutil.get_terminal_size((100, 20)).columns - 1
    if UI["drawn"]:
        sys.stdout.write(f"\033[{UI['drawn']}A")
    for h in ORDER:
        sys.stdout.write("\r\033[K" + _line(h)[:w] + "\n")
    UI["drawn"] = len(ORDER)
    sys.stdout.flush()


def say(host, msg):
    with PLOCK:
        if UI["on"] and UI["drawn"]:
            sys.stdout.write(f"\033[{UI['drawn']}A\033[J")
            UI["drawn"] = 0
        print(f"[{datetime.datetime.now():%H:%M:%S}] {host:<15} {msg}", flush=True)
        draw()


def stat(host, idx, text, frac=0.0):
    with PLOCK:
        prev = STAT.get(host)
        STAT[host] = (idx, text, frac, prev[3] if prev and prev[0] == idx else time.time())


def num(pattern, text):
    m = re.search(pattern, text or "")
    return int(m.group(1)) if m else None


def snapshot(conn):
    def g(c):
        return conn.run(c, timeout=15)[1].strip()

    def first(pat, text):
        m = re.search(pat, text)
        return m.group(0) if m else text[:30]

    return {
        "boot": first(r"^[01]$", g("cat /proc/boot_info/rootfs/primaryboot 2>&1")),
        "other": first(r"rootfs\w*", g("cat /proc/boot_info/rootfs/upgradepartition 2>&1")),
        "uname": g("uname -v"),
        "ver": g("cat /etc/openwrt_version 2>&1"),
        "up": g("cut -d. -f1 /proc/uptime"),
    }


def preflight(conn, img, a, url):
    prob = []

    def rd(cmd, t=15):
        return conn.run(cmd, timeout=t)[1]

    model = rd("cat /proc/device-tree/model 2>/dev/null | tr -d '\\0'")
    if "IPQ5018" not in model:
        prob.append(f"not an IPQ5018 board ({model[:50]!r})")

    m = re.search(r"productname=(\S+)", rd("fw_printenv productname 2>/dev/null"))
    prod = m.group(1) if m else None
    if not prod:
        prob.append("cannot read productname")
    elif img["product"]:
        if prod != img["product"]:
            prob.append(f"image is {img['product']}, router is {prod}")
    elif not a.force_model:
        prob.append("no product string in image, use --force-model")

    tools = dict(
        re.findall(
            r"(\S+)=(yes|NO)",
            rd(
                'for t in curl wget sha256sum dumpimage hexdump dd sysupgrade; do command -v $t >/dev/null 2>&1 && echo "$t=yes" || echo "$t=NO"; done; '
                "[ -x /bin/upgrade.sh ] && echo upgrade.sh=yes || echo upgrade.sh=NO"
            ),
        )
    )
    missing = [
        t for t in ("sha256sum", "dumpimage", "hexdump", "dd", "sysupgrade", "upgrade.sh") if tools.get(t) != "yes"
    ]
    if missing:
        prob.append("missing on router: " + ", ".join(missing))
    if tools.get("curl") != "yes" and tools.get("wget") != "yes":
        prob.append("no curl or wget on router")

    snap = snapshot(conn)
    if snap["boot"] not in ("0", "1") or not snap["other"].startswith("rootfs"):
        prob.append(f"cannot read boot slot (primaryboot={snap['boot'][:20]!r}, other={snap['other'][:20]!r})")
    up = num(r"^(\d+)$", snap["up"])
    if up is not None and up < 180:
        prob.append(f"booted {up}s ago")

    need_kb = img["size"] // 1024
    avail = num(r"MemAvailable:\s+(\d+)", rd("grep MemAvailable /proc/meminfo"))
    t = re.search(r"(\d+)\s+(\d+)\s+(\d+)\s+\d+%", rd("df -k /tmp | tail -n 1"))
    tmp_free = int(t.group(3)) if t else None
    margin = int(getattr(a, "ram_margin", 12))
    if avail is None or avail < need_kb + margin * 1024:
        prob.append(
            f"low RAM ({(avail or 0) / 1024:.1f} MiB free, need {(need_kb + margin * 1024) / 1024:.1f}"
            f" = image {need_kb / 1024:.1f} + {margin} margin). Reboot the router to free RAM"
        )
    if tmp_free is None or tmp_free < need_kb + 2048:
        prob.append(f"/tmp too small ({(tmp_free or 0) // 1024} MiB free)")

    if url:
        u = shlex.quote(url)
        out = rd(
            f"if command -v curl >/dev/null 2>&1; then curl -sS -I -m 10 {u} 2>&1 | head -n 3; "
            f"else wget --spider -S -T 10 {u} 2>&1 | head -n 6; fi",
            25,
        )
        if not re.search(r"HTTP/\S+\s+200", out):
            prob.append(f"cannot fetch firmware url ({redact(out)[:80]!r})")

    notes = (
        f"{prod} slot={snap['boot']} RAM={(avail or 0) // 1024}MiB tmp={(tmp_free or 0) // 1024}MiB up={snap['up']}s"
    )
    return snap, prob, notes


def wait_port(host, port, want_open, timeout, need=2, cb=None):
    start = time.time()
    end, streak = start + timeout, 0
    while time.time() < end:
        if cb:
            cb(time.time() - start)
        is_open = False
        for pt in port if isinstance(port, (list, tuple)) else [port]:
            try:
                socket.create_connection((host, pt), 3).close()
                is_open = True
                break
            except OSError:
                pass
        streak = streak + 1 if is_open == want_open else 0
        if streak >= need:
            return True
        time.sleep(3)
    return False


def relogin(host, a, creds, tries=12):
    err = None
    for _ in range(tries):
        try:
            return connect(host, a.port, creds[0], creds[1], a.protocol, a.timeout), None
        except PermissionError as e:
            return None, f"login rejected ({e})"
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            time.sleep(10)
    return None, err


def upgrade_one(host, a, img, url_for, creds, ctl):
    t0 = time.time()
    rec = {"host": host, "status": "", "detail": "", "before_boot": "", "after_boot": "", "seconds": 0}

    def finish(status, detail=""):
        rec.update(status=status, detail=detail, seconds=int(time.time() - t0))
        prev = STAT.get(host)
        ok = status in ("UPGRADED", "UPGRADED_WEB", "READY", "SKIPPED")
        stat(host, STAGES if ok else (prev[0] if prev else 0), status if ok else "STOPPED: " + status, 0)
        say(host, status + (": " + detail if detail else ""))
        if status in HALT and not a.keep_going:
            ctl["abort"].set()
        return rec

    if ctl["abort"].is_set():
        return finish("NOT_STARTED", "earlier router failed")
    if not a.redo and ctl["state"].get(host) == "UPGRADED":
        return finish("SKIPPED", "already upgraded")

    url = url_for(host)
    stat(host, 0, "connecting")
    try:
        conn = connect(host, a.port, creds[0], creds[1], a.protocol, a.timeout)
    except Exception as e:
        return finish("UNREACHABLE", f"{type(e).__name__}: {e}")

    try:
        stat(host, 1, "preflight")
        before, prob, notes = preflight(conn, img, a, url)
        rec["before_boot"] = before["boot"]
        if prob:
            return finish("BLOCKED", "; ".join(prob))
        if not a.go:
            return finish("READY", notes)
        say(host, f"preflight ok ({notes})")

        f = f"{RDIR}/{RNAME}"
        u = shlex.quote(url)
        dl = (
            f"if command -v curl >/dev/null 2>&1; then curl -sS -f -m {a.download_timeout} -o {f} {u}; "
            f"else wget -q -T 30 -O {f} {u}; fi"
        )
        stat(host, 2, "downloading 0%", 0)
        conn.run(
            f"mkdir -p {RDIR}; rm -f {f} /tmp/{RNAME} /tmp/upgradefile.img /tmp/upgrade_run.log /tmp/dl.rc /tmp/dl.log; "
            f"( trap '' HUP; ( {dl}; echo $? > /tmp/dl.rc ) >/tmp/dl.log 2>&1 </dev/null & ); echo started",
            timeout=20,
        )
        rc, dl_end = None, time.time() + a.download_timeout + 30
        while time.time() < dl_end:
            time.sleep(1)
            _, o = conn.run(f"wc -c < {f} 2>/dev/null; echo RC=$(cat /tmp/dl.rc 2>/dev/null)", timeout=20)
            m = re.match(r"\s*(\d+)", o)
            size = int(m.group(1)) if m else 0
            frac = min(1.0, size / img["size"])
            stat(host, 2, f"downloading {int(frac * 100)}%  {size / 1048576:.1f}/{img['size'] / 1048576:.1f} MiB", frac)
            r = re.search(r"RC=(\d+)", o)
            if r:
                rc = int(r.group(1))
                break
        if rc != 0:
            _, lg = conn.run("cat /tmp/dl.log 2>&1 | tail -n 3", timeout=15)
            conn.run(f"killall curl wget 2>/dev/null; rm -f {f}", timeout=15)
            return finish("DOWNLOAD_FAILED", f"{'timed out' if rc is None else 'exit ' + str(rc)}: {redact(lg)[-120:]}")

        stat(host, 3, "verifying image")
        _, out = conn.run(
            f"sha256sum {f}; wc -c < {f}; dd if={f} bs=1 skip={img['skip']} count=4 2>/dev/null | {HEX}", timeout=120
        )
        sha = re.search(r"\b([0-9a-f]{64})\b", out)
        sizes = [int(x) for x in re.findall(r"^\s*(\d+)\s*$", out, re.M)]
        if not sha or sha.group(1) != img["sha256"] or img["size"] not in sizes:
            conn.run(f"rm -f {f}", timeout=15)
            return finish("DOWNLOAD_FAILED", "sha256 or size mismatch, file removed")
        if "d00dfeed" not in out:
            conn.run(f"rm -f {f}", timeout=15)
            return finish("DOWNLOAD_FAILED", f"no FIT magic at byte {img['skip']}, file removed")
        say(host, "image verified, starting upgrade")
        stat(host, 4, "starting upgrade")

        try:
            _, lo = conn.run(
                f"( trap '' HUP; /bin/upgrade.sh {RNAME} {img['skip']} >/tmp/upgrade_run.log 2>&1 </dev/null & ); "
                f"sleep 2; ps w | grep -c '[u]pgrade.sh'",
                timeout=20,
            )
            say(host, f"upgrade.sh processes: {lo.strip()[-3:].strip() or '?'}")
        except Exception:
            pass
    except Exception as e:
        return finish("ERROR", f"{type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass

    stat(host, 5, "waiting for router to go down")
    if not wait_port(
        host, a.port, False, 180, cb=lambda s: stat(host, 5, "waiting for router to go down", min(s / 150, 0.95))
    ):
        c2, err = relogin(host, a, creds, tries=3)
        tail = ""
        if c2:
            try:
                tail = redact(c2.run("tail -n 12 /tmp/upgrade_run.log 2>&1", timeout=15)[1])
                if not a.no_reboot_on_fail:
                    c2.run("(sleep 2; reboot) >/dev/null 2>&1 &", timeout=10)
                    tail += " | reboot issued"
                c2.close()
            except Exception:
                pass
        return finish(
            "FAILED_NO_REBOOT", f"router did not start flashing, old firmware still active. {tail[-300:] or err or ''}"
        )
    say(host, "router went down")
    stat(host, 6, "flashing and booting")
    if not wait_port(
        host,
        [a.port, 80, 23, 443],
        True,
        a.boot_timeout,
        cb=lambda s: stat(host, 6, "flashing and booting", min(s / 240, 0.95)),
    ):
        return finish("LOST", f"no answer on ports {a.port}/80/23/443 after {a.boot_timeout}s")
    for left in range(25, 0, -1):
        stat(host, 7, f"router is up, settling {left}s before login")
        time.sleep(1)
    stat(host, 7, "logging in, checking slot")
    c3, err = relogin(host, a, creds, tries=18)
    if not c3:
        if post_check:
            res = post_check(host, err)
            if res:
                return finish(*res)
        return finish(
            "UNVERIFIED", f"router is online but login on port {a.port} failed ({err}), check the version in the web UI"
        )
    try:
        after = snapshot(c3)
        c3.close()
    except Exception as e:
        return finish("LOST", f"online but could not read state: {e}")
    rec["after_boot"] = after["boot"]
    changed = ", kernel build changed" if after["uname"] != before["uname"] else ""
    if after["boot"] != before["boot"]:
        return finish("UPGRADED", f"slot {before['boot']} -> {after['boot']}{changed}, uptime {after['up']}s")
    return finish("NOT_UPGRADED", f"still on slot {after['boot']}{changed}")
