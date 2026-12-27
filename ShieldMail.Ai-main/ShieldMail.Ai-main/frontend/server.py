"""
ShieldMail.AI frontend static server.
"""

import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))


def load_env():
    env_path = os.path.join(PROJECT_ROOT, ".env")
    if not os.path.exists(env_path):
        return {}
    values = {}
    with open(env_path, "r", encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


ENV = load_env()
HOST = ENV.get("FRONTEND_HOST", "127.0.0.1")
PORT = int(ENV.get("FRONTEND_PORT", "8081"))
API_URL = ENV.get("SHIELDMAIL_API_URL", "http://127.0.0.1:8080").rstrip("/")


class FrontendHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=FRONTEND_DIR, **kwargs)

    def do_GET(self):
        if urlparse(self.path).path == "/config.js":
            body = f"window.SHIELDMAIL_API_URL = {API_URL!r};\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


if __name__ == "__main__":
    httpd = ThreadingHTTPServer((HOST, PORT), FrontendHandler)
    print(f"ShieldMail frontend: http://{HOST}:{PORT}")
    print(f"ShieldMail API: {API_URL}")
    httpd.serve_forever()

