#!/usr/bin/env python3
"""kyua_srv.py PORT STAGE_DIR OUT_DIR: GET serves STAGE_DIR, PUT /up/NAME saves into OUT_DIR."""
import http.server, os, sys
PORT, STAGE, OUT = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=STAGE, **k)
    def log_message(self, *a):
        pass
    def do_GET(self):
        # /slow/N: N MiB of zeros at about 1 MiB/s (for kill tests during a download)
        if self.path.startswith("/slow/"):
            import time
            mb = int(self.path.split("/")[2])
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(mb << 20))
            self.end_headers()
            chunk = b"\0" * 65536
            try:
                for _ in range(mb * 16):
                    self.wfile.write(chunk)
                    time.sleep(1 / 16)
            except OSError:
                pass
            return
        super().do_GET()
    def do_PUT(self):
        name = os.path.basename(self.path)
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n) if n else b""
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(data)
        self.send_response(201); self.send_header("Content-Length", "0"); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
