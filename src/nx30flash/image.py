import hashlib
import os
import re
import sys
import tarfile


def load_image(path):
    with open(path, "rb") as f:
        data = f.read()
    fit = data.find(b"\xd0\x0d\xfe\xed", 0, 4096)
    if fit < 0:
        sys.exit("no FIT image in the first 4 KiB, wrong file format")
    if fit > 0 and data[:4] != b"H3C_":
        sys.exit("header before the FIT image is not an H3C header")
    m = re.search(rb"(NX30-[A-Z]+)(V\d+R\d+)", data[: 8 << 20])
    return {
        "path": path,
        "name": os.path.basename(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "skip": fit,
        "product": m.group(1).decode() if m else None,
        "version": m.group(2).decode() if m else "?",
    }


MAGICS = [
    (b"\x27\x05\x19\x56", 0, "U-Boot legacy uImage"),
    (b"\xd0\x0d\xfe\xed", 0, "device-tree / FIT image (kernel+dtb)"),
    (b"hsqs", 0, "SquashFS (root filesystem)"),
    (b"UBI#", 0, "UBI image (raw NAND volume)"),
    (b"UBI!", 0, "UBI volume table"),
    (b"HDR0", 0, "TRX firmware container"),
    (b"\x1f\x8b", 0, "gzip-compressed"),
    (b"\xfd7zXZ\x00", 0, "xz-compressed"),
    (b"BZh", 0, "bzip2-compressed"),
    (b"PK\x03\x04", 0, "ZIP archive (needs unpacking first)"),
    (b"\x7fELF", 0, "ELF executable"),
    (b"ustar", 257, "tar archive (OpenWrt sysupgrade-style image)"),
]
KEYWORDS = re.compile(rb"NX30|H3C|supported_devices|board_name|DISTRIB_|OpenWrt|sysupgrade|cwmp|tr069|version", re.I)


def analyze_image(path):
    info = {"path": path}
    st = os.stat(path)
    info["size"] = st.st_size
    sha, md5 = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as f:
        head = f.read(8 * 1024 * 1024)
        sha.update(head)
        md5.update(head)
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
    info["sha256"], info["md5"] = sha.hexdigest(), md5.hexdigest()
    info["head_hex"] = head[:16].hex(" ")
    info["magic"] = next(
        (name for sig, off, name in MAGICS if head[off : off + len(sig)] == sig),
        "unknown (raw/vendor format - check the vendor's upgrade notes)",
    )
    seen, hits = set(), []
    for m in re.finditer(rb"[\x20-\x7e]{6,120}", head):
        if KEYWORDS.search(m.group()):
            s = m.group().decode("ascii", "replace")
            if s not in seen:
                seen.add(s)
                hits.append(s)
        if len(hits) >= 15:
            break
    info["strings"] = hits

    info["fit_offsets"] = [m.start() for m in re.finditer(re.escape(b"\xd0\x0d\xfe\xed"), head)][:4]
    info["fit_check"] = ""
    if info["fit_offsets"]:
        off = info["fit_offsets"][0]
        if len(head) >= off + 8:
            total = int.from_bytes(head[off + 4 : off + 8], "big")
            rest = info["size"] - off
            info["fit_check"] = (
                f"FIT header at byte {off} says its size is {total:,}; bytes left in the file from there: {rest:,} "
                f"-> {'MATCH (looks like vendor header + one FIT image)' if total == rest else 'differ (FIT may use external data or have a trailer)'}"
            )
    info["tar_members"] = []
    try:
        with tarfile.open(path) as t:
            info["tar_members"] = [m.name for m in t.getmembers()[:12]]
    except Exception:
        pass
    return info


def image_lines(info):
    L = [
        f"file     : {info['path']}",
        f"size     : {info['size']:,} bytes ({info['size'] / 1048576:.1f} MiB)",
        f"sha256   : {info['sha256']}",
        f"md5      : {info['md5']}",
        f"first 16 : {info['head_hex']}",
        f"format   : {info['magic']}",
    ]
    if info.get("fit_offsets"):
        L.append("FIT magic at byte offset(s): " + ", ".join(str(o) for o in info["fit_offsets"]))
        if info.get("fit_check"):
            L.append("   " + info["fit_check"])
    if info["tar_members"]:
        L.append("tar holds: " + ", ".join(info["tar_members"]))
    if info["strings"]:
        L.append("strings that mention board/version (first 8 MiB):")
        L += [f"   {s}" for s in info["strings"]]
    return L
