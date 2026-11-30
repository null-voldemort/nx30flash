import socket
import threading

import pytest

from nx30flash import transport

IAC, DO, ECHO = 255, 253, 1


class FakeTelnetd(threading.Thread):
    def __init__(self, user="u", pw="p", commands=None):
        super().__init__(daemon=True)
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.user, self.pw = user, pw
        self.commands = commands or {}
        self.start()

    def _readline(self, c):
        buf = b""
        while not buf.endswith(b"\n"):
            d = c.recv(1)
            if not d:
                raise ConnectionError
            buf += d
            if buf[:1] == bytes([IAC]) and len(buf) == 3:
                buf = b""
        return buf.decode().strip()

    def run(self):
        c, _ = self.srv.accept()
        try:
            c.sendall(bytes([IAC, DO, ECHO]) + b"router login: ")
            user = self._readline(c)
            c.sendall(b"Password: ")
            pw = self._readline(c)
            if (user, pw) != (self.user, self.pw):
                c.sendall(b"Login incorrect\r\nrouter login: ")
                return
            c.sendall(b"\r\n~ # ")
            while True:
                line = self._readline(c)
                if line == "exit":
                    return
                cmd = line.split("; echo")[0]
                out = self.commands.get(cmd, "")
                c.sendall(f"{out}\r\n__END_0_MARK\r\n~ # ".encode())
        except (ConnectionError, OSError):
            pass
        finally:
            c.close()
            self.srv.close()


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.setattr(transport, "VERBOSE", False)


def test_telnet_login_and_run():
    d = FakeTelnetd(commands={"echo hi": "hi"})
    conn = transport.connect("127.0.0.1", d.port, "u", "p", "auto", 3)
    assert isinstance(conn, transport.Telnet)
    code, out = conn.run("echo hi")
    assert (code, out) == (0, "hi")
    conn.close()


def test_telnet_wrong_password_raises_permission_error():
    d = FakeTelnetd()
    with pytest.raises(PermissionError):
        transport.connect("127.0.0.1", d.port, "u", "WRONG", "telnet", 3)


def test_unreachable_port_raises():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(OSError):
        transport.connect("127.0.0.1", port, "u", "p", "telnet", 1)
