import datetime
import getpass
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from nx30flash.config import FIRMWARE_DIR, WORK_DIR
from nx30flash.image import analyze_image, image_lines, load_image
from nx30flash.ui.ansi import (
    C_BAD,
    C_DIM,
    C_HEAD,
    C_OK,
    RESET,
)
from nx30flash.ui.prompts import ask, choose, confirm


def scan_images(s):
    seen, found = set(), []
    for d in (FIRMWARE_DIR, s["download_dir"], WORK_DIR):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for nme in names:
            full = os.path.join(d, nme)
            real = os.path.realpath(full)
            if nme.lower().endswith(".bin") and os.path.isfile(full) and real not in seen:
                seen.add(real)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                found.append((st.st_mtime, st.st_size, full))
    found.sort(reverse=True)
    return found


def pick_source(s):
    files = scan_images(s)
    opts, vals = [], []
    for mt, size, full in files:
        rel = os.path.relpath(full, WORK_DIR)
        rel = full if rel.startswith("..") else rel
        opts.append((rel, f"{size / 1048576:6.1f} MiB   {datetime.datetime.fromtimestamp(mt):%Y-%m-%d %H:%M}   local"))
        vals.append(full)
    if s["image"] and is_url(s["image"]):
        opts.append(
            (
                "↓ remote: " + (os.path.basename(urllib.parse.urlparse(s["image"]).path) or s["image"]),
                f"downloads on use   {s['image']}",
            )
        )
        vals.append(s["image"])
    opts.append(("Custom…", "type a local path or an http(s):// address"))
    vals.append(None)
    if not files:
        print(f"\n  {C_DIM}no .bin files found in {FIRMWARE_DIR}{RESET}")
    i = choose("Firmware image", opts, default=0)
    if i is None:
        return None
    if vals[i] is not None:
        return vals[i]
    return ask("firmware path or http(s) URL")


def is_url(text):
    return text.lower().startswith(("http://", "https://"))


def clean_path(text):
    text = text.strip().strip('"').strip("'").strip()
    return os.path.expandvars(os.path.expanduser(text))


def download_image(url, dest_dir):
    name = os.path.basename(urllib.parse.unquote(urllib.parse.urlparse(url).path))
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "firmware.bin"
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, name)
    part = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "nx30flash/1.0"})
    got, t0 = 0, time.time()
    try:
        with urllib.request.urlopen(req, timeout=20) as r, open(part, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
                got += len(chunk)
                pct = f"{got * 100 // total:3d}%" if total else "   ?"
                sys.stdout.write(
                    f"\r  downloading {got / 1048576:6.1f}{f'/{total / 1048576:.1f}' if total else ''} MiB  {pct}"
                )
                sys.stdout.flush()
        sys.stdout.write("\n")
        if total and got != total:
            raise OSError(f"incomplete download ({got} of {total} bytes)")
        if got == 0:
            raise OSError("server returned an empty file")
        os.replace(part, dest)
    except BaseException:
        sys.stdout.write("\n")
        try:
            os.remove(part)
        except OSError:
            pass
        raise
    print(f"  {C_OK}✓{RESET} saved {dest}  ({got / 1048576:.1f} MiB in {time.time() - t0:.0f}s)")
    return dest


def resolve_image(src, s):
    if is_url(src):
        try:
            return download_image(src, s["download_dir"]), src
        except urllib.error.HTTPError as e:
            print(f"  {C_BAD}✗ server answered HTTP {e.code} {e.reason} for {src}{RESET}")
        except (urllib.error.URLError, OSError, ValueError) as e:
            reason = getattr(e, "reason", e)
            print(f"  {C_BAD}✗ cannot download: {reason}{RESET}")
        return None
    path = clean_path(src)
    if not os.path.isabs(path) and not os.path.exists(path):
        alt = os.path.join(FIRMWARE_DIR, path)
        if os.path.exists(alt):
            path = alt
    if os.path.isdir(path):
        print(f"  {C_BAD}✗ {path}: is a folder, give the .bin file{RESET}")
        return None
    if not os.path.isfile(path):
        print(f"  {C_BAD}✗ {path}: file not found{RESET}")
        return None
    return path, None


def pick_image(s):
    while True:
        src = pick_source(s)
        if not src:
            return None
        got = resolve_image(src, s)
        if not got:
            continue
        path, url = got
        try:
            info = analyze_image(path)
        except Exception as e:
            print(f"  {C_BAD}✗ {type(e).__name__}: {e}{RESET}")
            continue
        if not info["fit_offsets"]:
            print(f"  {C_BAD}✗ no FIT image in the first 8 MiB — wrong file?{RESET}")
            continue
        try:
            img = load_image(path)
        except SystemExit as e:
            print(f"  {C_BAD}✗ {e.code}{RESET}")
            continue
        except Exception as e:
            print(f"  {C_BAD}✗ {type(e).__name__}: {e}{RESET}")
            continue
        img["url"] = url
        img["info"] = info
        print()
        for ln in image_lines(info):
            print("  " + ln)
        if url:
            print(f"  url      : {url}  (routers will download from here)")
        print()
        if confirm("use this image?", default=True):
            return img


def effective_url(s, img):
    return (img or {}).get("url") or s["url"]


def pick_hosts():
    print(f"\n{C_HEAD}Routers{RESET}")
    print("  One or more IPs (space or comma separated), or a path to a hosts file.")
    while True:
        raw = ask("host(s)")
        if not raw:
            return []
        if os.path.isfile(raw):
            try:
                with open(raw, encoding="utf-8-sig") as f:
                    hosts = [ln.split("#")[0].strip() for ln in f if ln.split("#")[0].strip()]
            except OSError as e:
                print(f"  {C_BAD}✗ {e}{RESET}")
                continue
        else:
            hosts = [h.strip() for h in raw.replace(",", " ").split() if h.strip()]
        hosts = list(dict.fromkeys(hosts))
        if not hosts:
            print(f"  {C_BAD}✗ no hosts entered{RESET}")
            continue
        preview = ", ".join(hosts[:5]) + (" …" if len(hosts) > 5 else "")
        print(f"  {C_OK}✓{RESET} {len(hosts)} host(s): {preview}")
        if confirm("use these hosts?", default=True):
            return hosts


def pick_creds(s):
    user = s["user"] or ask("router username")
    if not user:
        return None
    pw = s["password"]
    if pw is None:
        try:
            pw = getpass.getpass(f"  password for {user}: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return None
    return user, pw
