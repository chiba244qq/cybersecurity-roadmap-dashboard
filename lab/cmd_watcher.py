#!/usr/bin/env python3
"""Lightweight HTTP server exposing the latest executed bash command."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

STATE_FILE = "/tmp/last_cmd.json"


class Handler(BaseHTTPRequestHandler):
    def _send_cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors()
        self.end_headers()

    def do_GET(self):
        if self.path.split("?")[0] != "/last_cmd":
            self.send_response(404)
            self._send_cors()
            self.end_headers()
            return

        payload = {"seq": 0, "cmd": ""}
        if os.path.exists(STATE_FILE):
            try:
                with open(STATE_FILE, "r", encoding="utf-8") as f:
                    payload = json.load(f)
            except Exception:
                pass

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self._send_cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 7682), Handler).serve_forever()
