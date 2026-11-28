"""Stand in for an IT historian or broker. Appends each record to a file."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from guard.policy import data_dir


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != "/telemetry" or not 0 < length <= 4096:
            self.send_response(400)
            self.end_headers()
            return
        record = json.loads(self.rfile.read(length))
        path = data_dir() / "it" / "telemetry.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    address = (os.environ.get("IT_BIND", "127.0.0.1"), int(os.environ.get("IT_PORT", "8088")))
    ThreadingHTTPServer(address, Handler).serve_forever()
