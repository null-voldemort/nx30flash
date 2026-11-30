import re

from nx30flash.probe import SECTIONS, findings, tools_found
from nx30flash.redact import redact


def test_redact_masks_credentials():
    text = "wifi psk=hunter2\nusername admin\ncurl -u bob:pw http://x\nuptime 5 days"
    out = redact(text)
    assert "hunter2" not in out and "admin" not in out and "bob:pw" not in out
    assert "uptime 5 days" in out


def test_sections_are_unique_and_read_only():
    names = [n for n, _ in SECTIONS]
    assert len(names) == len(set(names))
    writer = re.compile(
        r"(?:^|[;&|({]\s*|\bdo\s+|\bthen\s+|\belse\s+)"
        r"(?:reboot|poweroff|rm|mv|dd|fw_setenv|sysupgrade|nandwrite|flash_erase|ubiformat|ubiattach|mtd)\b"
    )
    for name, cmd in SECTIONS:
        assert not writer.search(cmd), f"section {name!r} may write to the router: {cmd}"
        assert ">" not in re.sub(r"2>&1|2>/dev/null|>/dev/null", "", cmd), f"section {name!r} redirects output: {cmd}"


def test_tools_found_parses_missing_and_present():
    found = tools_found({"tools": "curl: /usr/bin/curl\nwget: MISSING\nsysupgrade: /sbin/sysupgrade"})
    assert found == {"curl": "/usr/bin/curl", "wget": None, "sysupgrade": "/sbin/sysupgrade"}


def test_findings_flags_missing_sysupgrade_and_ok_download():
    results = {
        "tools": "curl: /usr/bin/curl\nsysupgrade: MISSING\nsha256sum: /usr/bin/sha256sum",
        "memory": "MemTotal: 500000 kB\nMemAvailable: 400000 kB",
        "tmp-space": "tmpfs 400000 1000 399000 1% /tmp",
        "mtd": "rootfs_1 rootfs_2",
    }
    text = "\n".join(findings(results, {"size": 31_000_000}))
    assert "[NO] sysupgrade" in text
    assert "[OK] can download on the router: curl" in text
    assert "dual-partition" in text
