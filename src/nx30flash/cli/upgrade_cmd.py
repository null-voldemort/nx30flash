import argparse
import csv
import datetime
import getpass
import json
import os
import sys
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from nx30flash.config import load_env
from nx30flash.flasher import HALT, ORDER, PLOCK, UI, draw, stat, upgrade_one
from nx30flash.image import load_image
from nx30flash.server import local_ip_for, make_server


def main(argv=None):
    load_env()
    p = argparse.ArgumentParser(prog="nx30flash upgrade", description="H3C NX30 firmware upgrade")
    p.add_argument("--image", required=True)
    p.add_argument("--host", action="append", default=[])
    p.add_argument("--hosts-file")
    p.add_argument("--url")
    p.add_argument("--serve-port", type=int, default=8080)
    p.add_argument("--serve-ip")
    p.add_argument("--port", type=int, default=99)
    p.add_argument("--user", default=os.environ.get("H3C_SSH_USER"))
    p.add_argument("--password", default=os.environ.get("H3C_SSH_PASS"))
    p.add_argument("--protocol", choices=["auto", "ssh", "telnet"], default="auto")
    p.add_argument("--timeout", type=int, default=8)
    p.add_argument("--go", action="store_true")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--boot-timeout", type=int, default=600)
    p.add_argument("--download-timeout", type=int, default=900)
    p.add_argument("--keep-going", action="store_true")
    p.add_argument("--no-reboot-on-fail", action="store_true")
    p.add_argument("--force-model", action="store_true")
    p.add_argument("--redo", action="store_true")
    p.add_argument("--out", default=".")
    a = p.parse_args(argv)

    hosts = list(a.host)
    if a.hosts_file:
        with open(a.hosts_file, encoding="utf-8-sig") as f:
            hosts += [ln.split("#")[0].strip() for ln in f if ln.split("#")[0].strip()]
    hosts = list(dict.fromkeys(hosts))
    if not hosts:
        p.error("give --host or --hosts-file")

    img = load_image(a.image)
    print(f"image   : {img['name']}  {img['size']:,} bytes  sha256 {img['sha256'][:16]}")
    print(f"          product {img['product']}  version {img['version']}  header {img['skip']} bytes")
    print(f"routers : {len(hosts)}  mode: {'flash' if a.go else 'preflight'}")

    user = a.user or input("router username: ").strip()
    pw = a.password if a.password is not None else getpass.getpass(f"router password for {user}: ")

    srv = None
    if a.url:

        def url_for(h):
            return a.url
    else:
        srv = make_server(a.image, a.serve_port)
        quoted = urllib.parse.quote(img["name"])

        def url_for(h):
            return f"http://{a.serve_ip or local_ip_for(h, a.port)}:{a.serve_port}/{quoted}"

        print(f"serving : {img['name']} on port {a.serve_port}")

    if a.go and not a.yes:
        if input(f"\nFlash {len(hosts)} router(s)? Type UPGRADE: ").strip() != "UPGRADE":
            print("cancelled")
            return 1

    state_path = os.path.join(a.out, "upgrade_state.json")
    try:
        with open(state_path, encoding="utf-8") as f:
            all_state = json.load(f)
    except (OSError, ValueError):
        all_state = {}
    ctl = {"abort": threading.Event(), "state": all_state.setdefault(img["sha256"], {})}
    results, rlock = [], threading.Lock()

    def run(h):
        r = upgrade_one(h, a, img, url_for, (user, pw), ctl)
        with rlock:
            results.append(r)
            if r["status"] in ("UPGRADED", "UPGRADED_WEB"):
                ctl["state"][h] = "UPGRADED"
                with open(state_path, "w", encoding="utf-8") as f:
                    json.dump(all_state, f, indent=1)
        return r

    ORDER[:] = hosts
    for h in hosts:
        stat(h, 0, "waiting")
    ui_stop = threading.Event()
    if sys.stdout.isatty():
        if os.name == "nt":
            os.system("")
        UI["on"] = True

        def refresher():
            while not ui_stop.wait(0.5):
                with PLOCK:
                    draw()

        threading.Thread(target=refresher, daemon=True).start()
        with PLOCK:
            draw()
    try:
        rest = hosts
        if a.go and len(hosts) > 1:
            run(hosts[0])
            rest = hosts[1:]
        with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
            list(ex.map(run, rest))
    except KeyboardInterrupt:
        print("\ninterrupted")
    finally:
        ui_stop.set()
        with PLOCK:
            draw()
            UI["on"] = False
        if srv:
            srv.shutdown()

    path = os.path.join(a.out, f"upgrade_results_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["host", "status", "detail", "before_boot", "after_boot", "seconds"])
        w.writeheader()
        w.writerows(results)
    print("\nsummary")
    for r in results:
        print(f"  {r['host']:<15} {r['status']:<18} {r['detail'][:90]}")
    print(f"saved: {path}")
    bad = [r for r in results if r["status"] in HALT or r["status"] == "NOT_STARTED"]
    return 1 if bad else 0
