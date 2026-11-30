import re

TOOLS = (
    "sysupgrade curl wget fw_printenv fw_setenv mtd nandwrite ubiattach ubiformat flash_erase "
    "md5sum sha256sum sha1sum tar gzip zcat nc tftp ftpget opkg uhttpd busybox"
)

SECTIONS = [
    ("identity", "id; uname -a; cat /proc/cmdline; uptime"),
    ("release", "cat /etc/openwrt_release /etc/os-release /etc/banner 2>&1 | head -40"),
    (
        "version-files",
        'for f in /etc/*version* /etc/*release*; do [ -f "$f" ] && { echo "== $f"; head -n 5 "$f"; }; done 2>&1 | head -40',
    ),
    (
        "board",
        "ubus call system board 2>&1 | head -30; cat /tmp/sysinfo/model /tmp/sysinfo/board_name 2>&1; "
        "cat /proc/device-tree/model 2>/dev/null; echo; cat /proc/device-tree/compatible 2>/dev/null | tr '\\0' ' '",
    ),
    ("cpu", "grep -m4 -iE 'model|system type|machine|hardware|cpu' /proc/cpuinfo"),
    (
        "mtd",
        "cat /proc/mtd 2>&1; echo ---; cat /proc/partitions 2>&1; echo ---; ls -l /dev/mtd* /dev/ubi* 2>&1 | head -40",
    ),
    ("memory", "grep -E 'MemTotal|MemFree|MemAvailable' /proc/meminfo"),
    ("tmp-space", "df -k /tmp 2>&1 | tail -n 1"),
    ("disk", "df -h 2>&1 | head -20; mount | grep -E 'overlay|ubi|jffs|squashfs|/tmp' | head -10"),
    ("tools", f'for t in {TOOLS}; do p=$(command -v $t 2>/dev/null); echo "$t: ${{p:-MISSING}}"; done'),
    (
        "download",
        'curl -V 2>&1 | head -3; echo "CA certs: $(ls /etc/ssl/certs 2>/dev/null | wc -l)"; wget --help 2>&1 | head -2',
    ),
    (
        "upgrade-files",
        "ls -l /sbin/sysupgrade /usr/sbin/sysupgrade 2>&1; ls -l /lib/upgrade 2>&1 | head -30; "
        "ls /sbin /usr/sbin /bin /usr/bin /etc /lib /usr/lib 2>/dev/null | grep -iE 'upgrade|firmware|flash|fwup|ota|cwmp|tr069' | sort -u | head -40",
    ),
    (
        "sysupgrade-script",
        'for f in /sbin/sysupgrade /usr/sbin/sysupgrade; do [ -f $f ] && { if head -c 4 $f | grep -q ELF; then echo "($f is a binary)"; '
        'else echo "== $f (first 80 lines)"; head -n 80 $f; fi; }; done; true',
    ),
    ("platform.sh", "[ -f /lib/upgrade/platform.sh ] && head -n 150 /lib/upgrade/platform.sh; true"),
    ("sysupgrade.conf", "cat /etc/sysupgrade.conf 2>&1 | head -30"),
    ("bootloader-env", "fw_printenv 2>&1 | head -60; echo ---; cat /etc/fw_env.config 2>&1 | head -10"),
    ("sysupgrade-rest", "sed -n '81,220p' /sbin/sysupgrade 2>&1"),
    ("platform.sh-rest", "[ -f /lib/upgrade/platform.sh ] && sed -n '151,600p' /lib/upgrade/platform.sh; true"),
    ("nand.sh", "head -n 300 /lib/upgrade/nand.sh 2>&1"),
    (
        "vendor-upgrade-scripts",
        "for f in $(find /sbin /usr/sbin /bin /usr/bin /etc /lib -maxdepth 2 -type f \\( -name firmwarecheck -o -name upgrade.sh -o -name upgrade -o -name upgraded -o -name firmware \\) 2>/dev/null); do "
        'if head -c 4 $f | grep -q ELF; then echo "== $f (binary)"; else echo "== $f"; head -n 60 $f; fi; done 2>&1 | head -300',
    ),
    (
        "boot-slots",
        'ls -R /proc/boot_info 2>&1 | head -40; for f in /proc/boot_info/rootfs/*; do [ -f "$f" ] && echo "$f: $(head -c 100 $f)"; done 2>&1 | head -20',
    ),
    ("onlineupdate", "cat /etc/config/onlineupdate 2>&1 | head -30"),
    (
        "config-persist",
        "ls -la /mnt/config /mnt/backup 2>&1 | head -40; ls /lib/upgrade/keep.d 2>&1; cat /lib/upgrade/keep.d/* 2>&1 | head -30",
    ),
    (
        "mnt-config-names",
        "echo /mnt/config:; ls /mnt/config 2>&1 | tr '\\n' ' '; echo; echo /mnt/backup/config:; ls /mnt/backup/config 2>&1 | tr '\\n' ' '",
    ),
    ("upgrade.sh-rest", "sed -n '61,220p' /bin/upgrade.sh 2>&1"),
    ("firmwarecheck-strings", "strings /usr/bin/firmwarecheck 2>&1 | head -80"),
    ("upgraded-strings", "strings /sbin/upgraded 2>&1 | head -80"),
    ("onlineupdate-init", "head -n 120 /etc/init.d/onlineupdate 2>&1"),
    (
        "tr069",
        "ps w 2>/dev/null | grep -iE 'cwmp|tr069' | grep -v grep; ls /etc/config 2>&1; "
        'for c in cwmp easycwmp icwmp cwmpd tr069; do [ -f /etc/config/$c ] && { echo "== /etc/config/$c"; cat /etc/config/$c; }; done; true',
    ),
]


def tools_found(results):
    found = {}
    for ln in results.get("tools", "").splitlines():
        m = re.match(r"(\S+): (\S+)$", ln.strip())
        if m:
            found[m.group(1)] = None if m.group(2) == "MISSING" else m.group(2)
    return found


def kb(pattern, text):
    m = re.search(pattern, text or "")
    return int(m.group(1)) if m else None


def findings(results, image):
    tools = tools_found(results)
    lines = []

    def add(flag, text):
        lines.append(f"  [{flag}] {text}")

    rel = results.get("release", "") + "\n" + results.get("board", "")
    ver = re.search(r"DISTRIB_DESCRIPTION='?([^'\n]+)", rel) or re.search(
        r'"release":\s*\{[^}]*"description":\s*"([^"]+)"', rel, re.S
    )
    model = re.search(r'"model":\s*"([^"]+)"', rel) or re.search(r"DISTRIB_TARGET='?([^'\n]+)", rel)
    add(
        "..", f"firmware: {ver.group(1).strip() if ver else 'not recognised - read the release/version-files sections'}"
    )
    add("..", f"board/model: {model.group(1).strip() if model else 'not recognised - read the board section'}")

    su = tools.get("sysupgrade")
    add(
        "OK" if su else "NO",
        f"sysupgrade: {su or 'not found - need the vendor tool or raw mtd/ubi writes (read upgrade-files)'}",
    )
    dl = [t for t in ("curl", "wget") if tools.get(t)]
    add(
        "OK" if dl else "NO",
        f"can download on the router: {', '.join(dl) if dl else 'neither curl nor wget - would have to push the file in'}",
    )
    sums = [t for t in ("sha256sum", "md5sum") if tools.get(t)]
    add(
        "OK" if sums else "NO",
        f"checksum tool: {', '.join(sums) if sums else 'none - cannot verify the image on the router'}",
    )

    dl_out = results.get("download", "")
    tls = bool(re.search(r"OpenSSL|mbed ?TLS|wolfSSL|GnuTLS", dl_out, re.I)) and "https" in dl_out.lower()
    certs = kb(r"CA certs: (\d+)", dl_out) or 0
    add(
        "OK" if tls and certs else "??",
        f"HTTPS from the router: {'curl has TLS' if tls else 'no TLS in curl'}, {certs} CA certs "
        f"-> {'ok' if tls and certs else 'use plain http on your management network instead'}",
    )

    layout = (results.get("mtd", "") + "\n" + results.get("bootloader-env", "")).lower()
    dual = re.search(
        r"kernel[_-]?[0-9]|rootfs[_-]?[0-9]|firmware[12]|image[_-]?[ab]\b|bootbank|bootnum|boot_part|flag_boot|bootside|upgrade_available|active_slot|slot[_-]?[ab]",
        layout,
    )
    add(
        "OK" if dual else "??",
        f"dual-partition (A/B) hint: {'yes - matched ' + repr(dual.group()) if dual else 'not obvious. A single-image device has no fallback if a flash fails'}",
    )
    add(
        "OK" if tools.get("fw_printenv") else "??",
        f"bootloader env readable: {'yes' if tools.get('fw_printenv') else 'fw_printenv missing'}",
    )

    avail = kb(r"MemAvailable:\s+(\d+)", results.get("memory", "")) or kb(
        r"MemFree:\s+(\d+)", results.get("memory", "")
    )
    total = kb(r"MemTotal:\s+(\d+)", results.get("memory", ""))
    tmpm = re.search(r"(\d+)\s+(\d+)\s+(\d+)\s+\d+%", results.get("tmp-space", ""))
    tmp_free = int(tmpm.group(3)) if tmpm else None
    add(
        "..",
        f"RAM: {total // 1024 if total else '?'} MiB total, {avail // 1024 if avail else '?'} MiB available; "
        f"/tmp free: {tmp_free // 1024 if tmp_free else '?'} MiB",
    )
    if image:
        need = image["size"] / 1024
        margin = 8 * 1024
        ok_ram = avail is not None and avail >= need * 2 + margin
        fits_once = avail is not None and avail >= need + margin
        ok_tmp = tmp_free is not None and tmp_free >= need + 1024
        flag = "OK" if ok_ram and ok_tmp else ("??" if fits_once and ok_tmp else "NO")
        add(
            flag,
            f"image {image['size'] / 1048576:.1f} MiB vs router: holds it once={'yes' if fits_once else 'NO'}, "
            f"/tmp {'fits' if ok_tmp else 'TOO SMALL/unknown'}; comfortable (2x image + 8 MiB) = {'yes' if ok_ram else 'NO'}. "
            f"Flashing can need extra RAM copies of the image (read the platform.sh sections) - confirm with a bench test",
        )

    cw = results.get("tr069", "")
    add(
        "..",
        f"your easycwmpd shim running: {'yes (a firmware upgrade or reboot will stop it)' if 'easycwmpd' in cw else 'no'}",
    )
    native = re.search(r"== /etc/config/(cwmp|easycwmp|icwmp|cwmpd|tr069)\b", cw)
    add(
        "..",
        f"native TR-069 client config in /etc/config: {'present (' + native.group(1) + ') - see tr069 section' if native else 'none found'}",
    )

    url = results.get("reach-url")
    if url is not None:
        ok = bool(re.search(r"HTTP/\S+\s+(200|206|301|302)", url))
        add(
            "OK" if ok else "NO", f"router can reach your firmware URL: {'yes' if ok else 'no - see reach-url section'}"
        )
    return lines
