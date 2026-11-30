import re


def redact(text):
    out = []
    for ln in text.splitlines():
        ln = re.sub(r"(-u\s+)\S+", r"\1<redacted>", ln)
        ln = re.sub(
            r"(?i)(\b\w*(?:pass|psk|secret|token|username|key)\w*\b['\"]?\s*[=:]?\s*['\"]?)[^\s'\"]+",
            r"\1<redacted>",
            ln,
        )
        out.append(ln)
    return "\n".join(out)
