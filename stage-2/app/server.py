"""The HTTP transport: a threaded HTTP/1.1 server in front of `Service`.

Reads `PORT` (default 8080) and `DATA_DIR` (default /data). The state is loaded from disk
before the port opens, so `GET /health` answers 200 only once the service is ready (D-18).
"""
from __future__ import annotations

import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import Service
from .store import dumps

MOST_BODY = 64 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    service: Service      # set on the class by `main`

    def do_GET(self):  # pylint: disable=invalid-name
        self._serve("GET")

    def do_POST(self):  # pylint: disable=invalid-name
        self._serve("POST")

    def do_PUT(self):  # pylint: disable=invalid-name
        self._serve("PUT")

    def do_PATCH(self):  # pylint: disable=invalid-name
        self._serve("PATCH")

    def do_DELETE(self):  # pylint: disable=invalid-name
        self._serve("DELETE")

    def _serve(self, method: str) -> None:
        try:
            raw = self._body()
        except ValueError:
            self._send(400, dumps({"error": {"code": "bad_request",
                                             "message": "the request body cannot be read"}}))
            self.close_connection = True
            return
        try:
            status, text = self.service.handle(method, self.path, self.headers, raw)
        except Exception:  # pylint: disable=broad-exception-caught
            traceback.print_exc()
            status, text = 500, dumps({"error": {"code": "internal",
                                                 "message": "internal error"}})
        self._send(status, text)

    def _body(self) -> bytes:
        """The request body, sent with Content-Length or chunked."""
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks, total = [], 0
            while True:
                size = int(self.rfile.readline(1024).split(b";")[0].strip(), 16)
                if size == 0:
                    while self.rfile.readline(1024).strip():   # trailers
                        pass
                    return b"".join(chunks)
                total += size
                if total > MOST_BODY:
                    raise ValueError("body too large")
                chunks.append(self.rfile.read(size))
                self.rfile.readline(1024)
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= MOST_BODY:
            raise ValueError("bad Content-Length")
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, text: str | None) -> None:
        payload = text.encode() if text is not None else b""
        self.send_response(status)
        if text is not None:
            self.send_header("Content-Type", getattr(text, "content_type", "application/json"))
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Quiet: one line per request would cost more than the request."""


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    Handler.service = Service(os.environ.get("DATA_DIR", "/data"))
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure listening on {port}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
