import datetime
import io
import json
import os
import sys

from nx30flash.image import analyze_image, image_lines
from nx30flash.interactive.fleet import run_fleet
from nx30flash.interactive.pickers import (
    effective_url,
    pick_creds,
    pick_hosts,
    pick_image,
    pick_source,
    resolve_image,
)
from nx30flash.probe import SECTIONS, findings
from nx30flash.redact import redact
from nx30flash.transport import connect as probe_connect
from nx30flash.ui.ansi import (
    C_BAD,
    C_DIM,
    C_HEAD,
    C_LABEL,
    C_OK,
    C_WARN,
    RESET,
    box,
)
from nx30flash.ui.live import LiveUI
from nx30flash.ui.prompts import confirm, pause


def do_analyze(s):
    src = pick_source(s)
    if not src:
        return
    got = resolve_image(src, s)
    if not got:
        pause()
        return
    try:
        info = analyze_image(got[0])
    except Exception as e:
        print(f"  {C_BAD}✗ {type(e).__name__}: {e}{RESET}")
        pause()
        return
    print()
    print(box("image", image_lines(info)))
    pause()


def do_deep_probe(s):
    image = pick_image(s)
    if not image:
        return
    hosts = pick_hosts()
    if not hosts:
        return
    creds = pick_creds(s)
    if not creds:
        return
    user, pw = creds
    for h in hosts:
        probe_one(h, s, user, pw, image)


def probe_one(host, s, user, pw, image):
    print(f"\n  connecting to {host}:{s['port']} …")
    buf = io.StringIO()
    real = sys.stdout
    sys.stdout = buf
    try:
        conn = probe_connect(host, s["port"], user, pw, s["protocol"], s["timeout"])
    except Exception as e:
        sys.stdout = real
        print(f"  {C_BAD}✗ cannot log in: {type(e).__name__}: {e}{RESET}")
        return
    finally:
        sys.stdout = real
    speak = buf.getvalue().strip()
    if speak:
        print(f"  {speak}")

    sections = list(SECTIONS)
    probe_url = effective_url(s, image)
    if probe_url:
        import shlex

        u = shlex.quote(probe_url)
        sections.append(
            (
                "reach-url",
                f"if command -v curl >/dev/null 2>&1; then curl -sS -I -m 10 {u} 2>&1 | head -15; "
                f"else wget --spider -S -T 10 {u} 2>&1 | head -15; fi",
            )
        )

    ui = LiveUI(
        title="nx30flash · deep probe", image=image, hosts=[host], mode="probe", stages=len(sections), workers=1
    )
    ui.start()
    results = {}
    report = [f"nx30flash deep probe  {datetime.datetime.now():%Y-%m-%d %H:%M:%S}  host={host}  (read-only)"]
    if image:
        report += ["", "=== firmware image (local) ==="] + image_lines(
            image.get("info") or analyze_image(image["path"])
        )
    try:
        ui.say(host, f"connected ({s['protocol']})")
        for i, (name, cmd) in enumerate(sections):
            ui.stat(host, i, name)
            code, out = conn.run(cmd, timeout=25)
            results[name] = redact(out)
            report += ["", f"=== {name} ===", results[name] or "(empty)"]
            ui.stat(host, i + 1, name)
            ui.say(host, f"{name} {'timed out' if code == 124 else 'ok'}")
        ui.stat(host, len(sections), "done")
    except Exception as e:
        ui.say(host, f"error: {type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass
        ui.stop_ui()

    try:
        fl = findings(results, image)
    except Exception:
        fl = []
    if fl:
        print(f"\n{C_HEAD}Findings{RESET}")
        for ln in fl:
            print("  " + ln)
        report = report[:1] + ["", "=== findings ==="] + fl + report[1:]

    try:
        os.makedirs(s["out"], exist_ok=True)
    except OSError:
        pass
    path = os.path.join(s["out"], f"probe_{host}_{datetime.datetime.now():%Y%m%d_%H%M%S}.txt")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(report) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print(f"\n  {C_OK}✓ report saved{RESET} {path}")
    except OSError as e:
        print(f"\n  {C_BAD}✗ could not save report: {e}{RESET}")

    pause()


def do_upgrade(s, go):
    image = pick_image(s)
    if not image:
        return
    hosts = pick_hosts()
    if not hosts:
        return
    creds = pick_creds(s)
    if not creds:
        return
    user, pw = creds

    s = dict(s)

    print()
    print(
        box(
            "plan",
            [
                f"{C_LABEL}image{RESET}    {image['name']}  {image['size'] / 1048576:.1f} MiB  "
                f"{image['product'] or '?'} {image['version']}",
                f"{C_LABEL}sha256{RESET}   {image['sha256']}",
                f"{C_LABEL}source{RESET}   "
                + (
                    f"{effective_url(s, image)}  (routers download directly)"
                    if effective_url(s, image)
                    else "this PC serves it over HTTP"
                ),
                f"{C_LABEL}routers{RESET}  {len(hosts)}  ({', '.join(hosts[:4])}{' …' if len(hosts) > 4 else ''})",
                f"{C_LABEL}workers{RESET}  {s['workers']}",
                f"{C_LABEL}login{RESET}    {user} / " + ("********" if pw else "(asked)"),
                f"{C_LABEL}mode{RESET}     {'UPGRADE (flashes routers)' if go else 'QUICK CHECK (read-only)'}",
            ],
        )
    )

    if not image.get("product"):
        if confirm("image has no product string — force anyway?", default=False):
            s["force_model"] = True

    try:
        with open(os.path.join(s["out"], "upgrade_state.json"), encoding="utf-8") as f:
            prev = json.load(f).get(image["sha256"], {})
    except (OSError, ValueError):
        prev = {}
    already = [h for h in hosts if prev.get(h) == "UPGRADED"]
    if already and not s["redo"]:
        if confirm(f"{len(already)} host(s) already upgraded — redo?", default=False):
            s["redo"] = True

    if go:
        print()
        print(f"  {C_WARN}This will FLASH {len(hosts)} router(s). Do not power off.{RESET}")
        try:
            raw = input(f"  {C_WARN}Type UPGRADE to confirm, or anything else to cancel: {RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            raw = ""
        if raw != "UPGRADE":
            print(f"  {C_DIM}cancelled{RESET}")
            return
    else:
        if not confirm(f"Run quick check on {len(hosts)} host(s)?", default=True):
            return

    run_fleet(s, image, hosts, (user, pw), go)
