import argparse
import csv
import datetime
import json
import os
import re
import threading
import time
import urllib.parse

from nx30flash import flasher, transport
from nx30flash.interactive.pickers import effective_url
from nx30flash.server import local_ip_for, make_server
from nx30flash.ui.ansi import (
    C_BAD,
    C_DIM,
    C_HEAD,
    C_OK,
    C_WARN,
    RESET,
)
from nx30flash.ui.live import LiveUI
from nx30flash.ui.prompts import pause
from nx30flash.ui.tracing import install_tracing

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


def run_fleet(s, img, hosts, creds, go):
    srv = None
    fixed_url = effective_url(s, img)
    if fixed_url:

        def url_for(_h):
            return fixed_url
    else:
        srv = make_server(img["path"], s["serve_port"])
        quoted = urllib.parse.quote(img["name"])

        def url_for(h):
            ip = s["serve_ip"] or local_ip_for(h, s["port"])
            return f"http://{ip}:{s['serve_port']}/{quoted}"

    state_path = os.path.join(s["out"], "upgrade_state.json")
    try:
        with open(state_path, encoding="utf-8") as f:
            all_state = json.load(f)
    except (OSError, ValueError):
        all_state = {}
    ctl = {"abort": threading.Event(), "state": all_state.setdefault(img["sha256"], {})}
    ctls = [ctl]

    a = argparse.Namespace(
        port=s["port"],
        user=creds[0],
        password=creds[1],
        protocol=s["protocol"],
        timeout=s["timeout"],
        go=go,
        yes=True,
        workers=s["workers"],
        boot_timeout=s["boot_timeout"],
        download_timeout=s["download_timeout"],
        keep_going=s["keep_going"],
        no_reboot_on_fail=s["no_reboot_on_fail"],
        force_model=s["force_model"],
        ram_margin=s["ram_margin"],
        redo=s["redo"],
        out=s["out"],
    )

    ui = LiveUI(
        title=f"nx30flash · {'upgrade' if go else 'quick check'}",
        image=img,
        hosts=hosts,
        mode="upgrade" if go else "check",
        stages=flasher.STAGES,
        workers=s["workers"],
    )

    flasher.STAT = ui.stat_dict
    flasher.stat = ui.stat
    flasher.say = ui.say
    ui.boot_timeout = s["boot_timeout"]
    log_path = os.path.join(s["out"], "logs", f"nx30flash_{datetime.datetime.now():%Y%m%d_%H%M%S}.log")
    ui.open_log(log_path)
    ui._filelog(
        "-",
        "info",
        f"run start: mode={'upgrade' if go else 'check'} image={img['name']} "
        f"sha256={img['sha256']} url={fixed_url or 'served by this PC'} "
        f"user={creds[0]} workers={s['workers']}",
    )
    restore_tracing = install_tracing(ui, s)
    transport.VERBOSE = False

    for h in hosts:
        ui.stat(h, 0, "waiting")

    results, rlock = [], threading.Lock()
    pending = [len(hosts)]
    plock = threading.Lock()
    gate = threading.Semaphore(max(1, s["workers"]))

    def run(h, c):
        try:
            r = flasher.upgrade_one(h, a, img, url_for, creds, c)
        except Exception as e:
            r = {
                "host": h,
                "status": "ERROR",
                "detail": f"{type(e).__name__}: {e}",
                "before_boot": "",
                "after_boot": "",
                "seconds": 0,
            }
            ui.say(h, f"ERROR: {e}")
        with rlock:
            results.append(r)
            if r["status"] in ("UPGRADED", "UPGRADED_WEB"):
                c["state"][h] = "UPGRADED"
                try:
                    with open(state_path, "w", encoding="utf-8") as f:
                        json.dump(all_state, f, indent=1)
                except OSError:
                    pass
        return r

    def launch(h, c, gated):
        def job():
            try:
                if gated:
                    with gate:
                        run(h, c)
                else:
                    run(h, c)
            finally:
                with plock:
                    pending[0] -= 1

        t = threading.Thread(target=job, daemon=True)
        t.start()
        return t

    def add_live(new_hosts):
        added, skipped = [], []
        for h in dict.fromkeys(new_hosts):
            if not HOST_RE.match(h):
                skipped.append(f"{h} (not an IP/host)")
            elif ui.status_of(h) in ("running", "waiting"):
                skipped.append(f"{h} (already in progress)")
            else:
                c = {"abort": threading.Event(), "state": ctl["state"]}
                ctls.append(c)
                ui.add_host(h)
                with plock:
                    pending[0] += 1
                ui.idle = False
                ui.say(h, "added while running")
                launch(h, c, gated=False)
                added.append(h)
        msg = []
        if added:
            msg.append("started " + ", ".join(added))
        if skipped:
            msg.append("skipped " + ", ".join(skipped))
        return "; ".join(msg)

    ui.on_add = add_live
    ui.start(keys=True)

    def batch():
        rest = hosts
        if go and len(hosts) > 1:
            launch(hosts[0], ctl, gated=False).join()
            rest = hosts[1:]
        for h in rest:
            launch(h, ctl, gated=True)

    threading.Thread(target=batch, daemon=True).start()

    ints, last_int = 0, 0.0
    try:
        while True:
            try:
                if ui.interrupted.is_set():
                    ui.interrupted.clear()
                    raise KeyboardInterrupt
                with plock:
                    left = pending[0]
                if left <= 0:
                    if not ui.interactive or ints:
                        break
                    ui.idle = True
                    if ui.finish_evt.is_set():
                        break
                time.sleep(0.1)
            except KeyboardInterrupt:
                if time.time() - last_int < 0.5:
                    continue
                last_int, ints = time.time(), ints + 1
                if ints >= 2:
                    ui.say("-", "leaving now; routers already flashing carry on by themselves")
                    break
                for c in ctls:
                    c["abort"].set()
                ui.say(
                    "-", "interrupted: no new routers will start, waiting for in-flight work (Ctrl-C again to leave)"
                )
                if not ui.tty:
                    print(f"\n{C_WARN}interrupted — waiting for in-flight operations{RESET}")
    finally:
        ui.stop_ui()
        restore_tracing()
        transport.VERBOSE = True
        ui.close_log()
        if srv:
            try:
                srv.shutdown()
            except Exception:
                pass

    try:
        os.makedirs(s["out"], exist_ok=True)
    except OSError:
        pass
    path = os.path.join(
        s["out"],
        f"{'upgrade' if go else 'check'}_results_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv",
    )
    with rlock:
        rows = list(results)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["host", "status", "detail", "before_boot", "after_boot", "seconds"])
        w.writeheader()
        w.writerows(rows)

    bad_set = flasher.HALT | {"BLOCKED", "UNREACHABLE", "NOT_STARTED"}
    print(f"\n{C_HEAD}Summary{RESET}")
    for r in rows:
        st = r["status"]
        if st in ("UPGRADED", "UPGRADED_WEB", "READY", "SKIPPED"):
            color = C_OK
        elif st in bad_set:
            color = C_BAD
        else:
            color = C_WARN
        print(f"  {color}{st:<18}{RESET} {r['host']:<15} {r['detail'][:80]}")
    print(f"\n  {C_DIM}saved:{RESET} {path}")
    print(f"  {C_DIM}full trace:{RESET} {log_path}")
    pause()
