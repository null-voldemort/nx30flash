import argparse
import datetime
import getpass
import os
import shlex

from nx30flash.config import load_env
from nx30flash.image import analyze_image, image_lines
from nx30flash.probe import SECTIONS, findings
from nx30flash.redact import redact
from nx30flash.transport import connect


def main(argv=None):
    load_env()
    p = argparse.ArgumentParser(
        prog="nx30flash probe", description="Read-only firmware-upgrade capability probe for one router."
    )
    p.add_argument("--host", help="router IP (omit to only analyse --image)")
    p.add_argument("--port", type=int, default=99, help="telnet/SSH port (default 99)")
    p.add_argument("--user", default=os.environ.get("H3C_SSH_USER"))
    p.add_argument("--password", default=os.environ.get("H3C_SSH_PASS"))
    p.add_argument("--protocol", choices=["auto", "ssh", "telnet"], default="auto")
    p.add_argument("--image", help="local firmware .bin to analyse (size, sha256, format, board strings)")
    p.add_argument("--url", help="URL the router should download the image from; checked with a HEAD request only")
    p.add_argument("--timeout", type=int, default=8)
    p.add_argument("--out", default=".", help="folder for the saved report")
    a = p.parse_args(argv)
    if not a.host and not a.image:
        p.error("give --host and/or --image")

    report = [
        f"h3c_probe report  {datetime.datetime.now():%Y-%m-%d %H:%M:%S}  host={a.host or '-'}  (read-only, secrets masked)"
    ]
    image = None
    if a.image:
        print(f"Analysing {a.image} ...")
        image = analyze_image(a.image)
        report += ["", "=== firmware image (local) ==="] + image_lines(image)
        print("\n".join("  " + l for l in image_lines(image)))

    results = {}
    if a.host:
        user = a.user or input("router username: ").strip()
        pw = a.password if a.password is not None else getpass.getpass(f"password for {user}@{a.host}: ")
        print(f"\nConnecting to {a.host} (READ-ONLY probe) ...")
        try:
            conn = connect(a.host, a.port, user, pw, a.protocol, a.timeout)
        except Exception as e:
            print(f"  cannot log in: {type(e).__name__}: {e}")
            return 2
        sections = list(SECTIONS)
        if a.url:
            u = shlex.quote(a.url)
            sections.append(
                (
                    "reach-url",
                    f"if command -v curl >/dev/null 2>&1; then curl -sS -I -m 10 {u} 2>&1 | head -15; "
                    f"else wget --spider -S -T 10 {u} 2>&1 | head -15; fi",
                )
            )
        try:
            for name, cmd in sections:
                print(f"  reading {name} ...", end="", flush=True)
                code, out = conn.run(cmd, timeout=25)
                results[name] = redact(out)
                print(" timed out" if code == 124 else " ok")
                report += ["", f"=== {name} ===", results[name] or "(empty)"]
        finally:
            conn.close()

        print("\nWhat this tells us:")
        fl = findings(results, image)
        print("\n".join(fl))
        report = report[:1] + ["", "=== findings ==="] + fl + report[1:]

        path = os.path.join(a.out, f"probe_{a.host}_{datetime.datetime.now():%Y%m%d_%H%M%S}.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(report) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print(f"\nFull report saved: {path}")
        print("Secrets are masked, but the report still has the MAC/serial and firmware details - share it with care.")
    return 0
