import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PRODUCTS = {1: "Trail shoes", 2: "Rain jacket", 3: "Day pack", 4: "Wool socks"}
HOME = """<!doctype html><html><head><meta charset="utf-8"><title>Acme Shop</title>
<style>body{font-family:system-ui;margin:48px;background:#f6f7f9;color:#111}h1{margin:0 0 8px}a{color:#0a58ca}</style></head>
<body><h1>Acme Shop</h1><p>A small shop application answering on its own port.</p>
<ul><li><a href="/search?q=shoes">/search?q=shoes</a></li><li><a href="/products/1">/products/1</a></li><li><a href="/health">/health</a></li></ul></body></html>"""


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, status, body, kind="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def route(self):
        target = urlparse(self.path)
        query = parse_qs(target.query)
        if target.path == "/":
            return self.send(200, HOME, "text/html")
        if target.path == "/health":
            return self.send(200, {"status": "ok"})
        if target.path == "/search":
            word = (query.get("q") or [""])[0]
            found = [{"id": key, "name": name} for key, name in PRODUCTS.items() if word.lower() in name.lower()]
            return self.send(200, {"query": word, "results": found})
        match = re.fullmatch(r"/products/(\d+)", target.path)
        if match:
            key = int(match.group(1))
            if key in PRODUCTS:
                return self.send(200, {"id": key, "name": PRODUCTS[key]})
            return self.send(404, {"error": "unknown product"})
        if target.path == "/login" and self.command == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            return self.send(200, {"signed_in": True})
        return self.send(404, {"error": "not found", "path": target.path})

    do_GET = route
    do_HEAD = route
    do_POST = route

    def log_message(self, pattern, *args):
        print("app %s %s" % (self.command, self.path), flush=True)


ThreadingHTTPServer(("0.0.0.0", 8090), App).serve_forever()
