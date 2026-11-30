import hashlib
import re
import threading
import time
import urllib.parse
import urllib.request

from nx30flash import flasher
from nx30flash.ui.live import describe_cmd


def web_fingerprint(host, timeout=6):
    import ssl

    ctx = ssl._create_unverified_context()

    def get(url, limit):
        req = urllib.request.Request(url, headers={"User-Agent": "nx30flash/1.0"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.geturl(), r.read(limit)

    try:
        base, body = get(f"http://{host}/", 400_000)
    except Exception:
        return None
    html = body.decode("utf-8", "ignore")
    assets = list(
        dict.fromkeys(re.findall(r"""(?:src|href)=["']([^"']+?\.(?:js|css)(?:\?[^"']*)?)["']""", html, re.I))
    )[:6]
    if not assets:
        return None
    items = []
    for a in assets:
        try:
            _, data = get(urllib.parse.urljoin(base, a), 4_000_000)
            items.append((a.split("?")[0], hashlib.sha256(data).hexdigest()[:16], len(data)))
        except Exception:
            items.append((a.split("?")[0], "?", 0))
    if all(h == "?" for _, h, _ in items):
        return None
    title = re.search(r"<title>(.*?)</title>", html, re.I | re.S)
    return {
        "title": (title.group(1).strip() if title else ""),
        "assets": items,
        "id": hashlib.sha256(repr(items).encode()).hexdigest()[:16],
    }


RELOGIN_WAIT = 10


def install_tracing(ui, s):
    import socket

    orig = (flasher.connect, flasher.wait_port, flasher.relogin)
    o_connect = orig[0]

    quiet = threading.local()

    def traced_connect(host, port, user, pw, protocol, timeout):
        loud = not getattr(quiet, "on", False)
        if loud:
            ui.event(host, f"connecting to {host}:{port} ({protocol})")
        try:
            conn = o_connect(host, port, user, pw, protocol, timeout)
        except Exception as e:
            if loud:
                ui.event(host, f"connect/login failed: {type(e).__name__}: {e}", "bad")
            raise
        kind = type(conn).__name__.upper()
        ui.link[host] = f"{kind} port {port} as {user}"
        ui.event(host, f"logged in over {kind} as {user}", "ok")
        ui.port_hint = port
        if host not in ui.web_before:
            fp = web_fingerprint(host)
            ui.web_before[host] = fp
            ui.event(
                host,
                (f"web UI fingerprint {fp['id']} ({len(fp['assets'])} files) saved for after-flash comparison")
                if fp
                else "web UI fingerprint not available (can't compare after the flash)",
                "info" if fp else "warn",
            )
        raw = conn.run

        def run(cmd, timeout=20):
            label, silent = describe_cmd(cmd)
            ui.act_start(host, label, silent)
            t = time.time()
            try:
                code, out = raw(cmd, timeout=timeout)
            except Exception as e:
                ui.act_end(host, label, False, time.time() - t, 1, f"{type(e).__name__}: {e}")
                raise
            ui.act_end(host, label, silent, time.time() - t, code, out)
            ui._filelog(host, "cmd", cmd.strip().replace("\n", " ")[:300])
            return code, out

        conn.run = run
        return conn

    def traced_wait_port(host, port, want_open, timeout, need=2, cb=None):
        ports = list(port) if isinstance(port, (list, tuple)) else [port]
        start, streak = time.time(), 0
        ui.probe_begin(host, ports, want_open, timeout, need)
        while time.time() < start + timeout:
            if cb:
                cb(time.time() - start)
            states = {}
            for pt in ports:
                try:
                    socket.create_connection((host, pt), 3).close()
                    states[pt] = True
                except OSError:
                    states[pt] = False
            streak = streak + 1 if any(states.values()) == want_open else 0
            ui.probe_result(host, states, streak, time.time() + 3)
            if streak >= need:
                return True
            time.sleep(3)
        return False

    def traced_relogin(host, a, creds, tries=12):
        err = None
        window = s["shell_wait"] if tries >= 12 else None
        give_up = time.time() + (window or tries * (RELOGIN_WAIT + 3))
        quiet.on = True
        try:
            for i in range(tries):
                if window and time.time() > give_up:
                    break
                ui.relogin[host] = (i + 1, tries, err, give_up)
                ui.event(host, f"shell login attempt {i + 1}/{tries}")
                try:
                    return flasher.connect(host, a.port, creds[0], creds[1], a.protocol, a.timeout), None
                except PermissionError as e:
                    ui.event(host, f"login rejected: {e}", "bad")
                    return None, f"login rejected ({e})"
                except Exception as e:
                    err = f"{type(e).__name__}: {e}"
                    short = (
                        "connection refused - nothing listening on port %s" % a.port
                        if "refused" in err.lower() or "10061" in err
                        else err
                    )
                    ui.event(host, f"attempt {i + 1} failed: {short}", "warn")
                    ui.relogin[host] = (i + 1, tries, err, give_up)
                    time.sleep(RELOGIN_WAIT)
            return None, err
        finally:
            quiet.on = False

    def post_check(host, err):
        before = ui.web_before.get(host)
        ui.event(host, "shell login not possible - checking the web UI instead", "warn")
        after = None
        for _ in range(3):
            after = web_fingerprint(host)
            if after:
                break
            time.sleep(3)
        if not after:
            return (
                "UNVERIFIED",
                f"shell login failed ({(err or '')[:60]}) and the web UI gave nothing "
                "comparable. Check the version in the web UI",
            )
        ui.event(host, f"web UI fingerprint after: {after['id']} ({len(after['assets'])} files)")
        if not before:
            return (
                "UNVERIFIED",
                "router is back and the web UI answers, but there was no 'before' "
                "fingerprint to compare. Check the version in the web UI",
            )
        diff = [a[0] for a, b in zip(after["assets"], before["assets"]) if a[1] != b[1]]
        diff += [] if len(after["assets"]) == len(before["assets"]) else ["(file list differs)"]
        if before["id"] != after["id"]:
            ui.event(host, f"web UI changed: {len(diff)} file(s) differ", "ok")
            return (
                "UPGRADED_WEB",
                f"reboot confirmed and the web UI files changed ({len(diff)} differ); "
                f"shell port {s['port']} stays closed so the boot slot was not read. "
                "Confirm the version in the web UI",
            )
        return (
            "UNVERIFIED",
            "router rebooted but its web UI is identical to before: the flash may not "
            "have taken, or the new firmware has the same web UI. Check the version in the web UI",
        )

    flasher.connect, flasher.wait_port, flasher.relogin = traced_connect, traced_wait_port, traced_relogin
    flasher.post_check = post_check

    def restore():
        flasher.connect, flasher.wait_port, flasher.relogin = orig
        flasher.post_check = None

    return restore
