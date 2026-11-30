import re
import socket
import time

try:
    import paramiko
except ImportError:
    paramiko = None

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MARK = re.compile(r"__END_(\d+)_MARK")
REJECTED = re.compile(r"login\s+(incorrect|failed)|authentication\s+fail|(incorrect|invalid|wrong|bad)\s+password")


class Ssh:
    def __init__(self, host, port, user, pw, timeout):
        if paramiko is None:
            raise RuntimeError("router speaks SSH but paramiko is not installed (pip install paramiko)")
        self.c = paramiko.SSHClient()
        self.c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.c.connect(
            host,
            port=port,
            username=user,
            password=pw,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )

    def run(self, cmd, timeout=20):
        _, o, e = self.c.exec_command(cmd, timeout=timeout)
        out = o.read().decode(errors="replace") + e.read().decode(errors="replace")
        return o.channel.recv_exit_status(), out.strip()

    def close(self):
        self.c.close()


class Telnet:
    def __init__(self, host, port, user, pw, timeout, sock=None):
        self.user, self.pw, self.timeout, self._pend = user, pw, timeout, b""
        self.s = sock or socket.create_connection((host, port), timeout)
        try:
            self._login()

            self.run("stty -echo 2>/dev/null; true", timeout=8)
        except BaseException:
            self.s.close()
            raise

    def close(self):
        try:
            self._line("exit")
        except OSError:
            pass
        self.s.close()

    def _line(self, text):
        self.s.sendall(text.encode() + b"\r\n")

    def _read(self, wait):
        self.s.settimeout(wait)
        try:
            data = self.s.recv(4096)
        except socket.timeout:
            return ""
        if not data:
            raise ConnectionError("connection closed by the router")
        return self._strip_iac(data)

    def _drain(self, wait=0.3):
        while self._read(wait):
            pass

    def _strip_iac(self, data):
        data, self._pend = self._pend + data, b""
        out, i, n = bytearray(), 0, len(data)
        while i < n:
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
            elif i + 1 >= n:
                self._pend = data[i:]
                break
            elif data[i + 1] == IAC:
                out.append(IAC)
                i += 2
            elif data[i + 1] in (DO, DONT, WILL, WONT):
                if i + 2 >= n:
                    self._pend = data[i:]
                    break
                cmd, opt = data[i + 1], data[i + 2]
                if cmd == DO:
                    self.s.sendall(bytes([IAC, WONT, opt]))
                elif cmd == WILL:
                    self.s.sendall(bytes([IAC, DO if opt in (1, 3) else DONT, opt]))
                i += 3
            elif data[i + 1] == SB:
                end = data.find(bytes([IAC, SE]), i + 2)
                if end < 0:
                    self._pend = data[i:]
                    break
                i = end + 2
            else:
                i += 2
        return ANSI.sub("", out.decode("utf-8", "replace"))

    def _login(self):
        buf, sent_user, sent_pass = "", False, False
        deadline = time.time() + self.timeout * 2
        while time.time() < deadline:
            buf += self._read(0.5)
            low = buf.lower().replace("\r", "")
            if not sent_user and re.search(r"(login|user ?name)\s*:\s*$", low):
                self._line(self.user)
                sent_user, buf = True, ""
            elif not sent_pass and re.search(r"pass(word|code)?\s*:\s*$", low):
                self._line(self.pw)
                sent_pass, buf = True, ""
            elif sent_pass and (REJECTED.search(low) or re.search(r"(login|user ?name)\s*:\s*$", low)):
                raise PermissionError("telnet login rejected (wrong username/password)")
            elif (sent_pass or not sent_user) and re.search(r"[#$>]\s*$", low):
                break
        self._drain(0.5)
        code, _ = self.run("true", timeout=8)
        if code != 0:
            raise RuntimeError("logged in over Telnet, but no Linux shell answered (restricted CLI?)")

    def run(self, cmd, timeout=20):
        self._drain(0.2)
        self._line(f'{cmd}; echo "__END_$?_MARK"')
        buf, end = "", time.time() + timeout
        while time.time() < end:
            buf += self._read(0.5)
            m = MARK.search(buf)
            if m:
                out = buf[: m.start()]
                echo = out.find("__END_$?_MARK")
                if echo >= 0:
                    nl = out.find("\n", echo)
                    out = out[nl + 1 :] if nl >= 0 else ""
                return int(m.group(1)), out.replace("\r", "").strip()
        return 124, buf.replace("\r", "").strip()


VERBOSE = True


def connect(host, port, user, pw, protocol, timeout):
    sock = None
    if protocol == "auto":
        sock = socket.create_connection((host, port), timeout)
        sock.settimeout(3)
        try:
            first = sock.recv(8, socket.MSG_PEEK)
        except socket.timeout:
            first = b""
        if first.startswith(b"SSH-"):
            protocol = "ssh"
            sock.close()
            sock = None
        else:
            protocol = "telnet"
    if VERBOSE:
        print(f"  {host}:{port} speaks {protocol.upper()}")
    if protocol == "ssh":
        return Ssh(host, port, user, pw, timeout)
    return Telnet(host, port, user, pw, timeout, sock)
