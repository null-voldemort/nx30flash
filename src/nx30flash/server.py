import http.server
import os
import socket
import threading
import urllib.parse


def make_server(path, port):
    name = os.path.basename(path)

    class H(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, p):
            return path

        def _ok(self):
            return urllib.parse.unquote(self.path.split("?", 1)[0]) == "/" + name

        def do_GET(self):
            super().do_GET() if self._ok() else self.send_error(404)

        def do_HEAD(self):
            super().do_HEAD() if self._ok() else self.send_error(404)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def local_ip_for(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, port))
        return s.getsockname()[0]
    finally:
        s.close()
