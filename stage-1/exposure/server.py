"""The HTTP front: a threaded HTTP/1.1 server that hands each request to the `Service`."""
from __future__ import annotations

import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import Service

MAX_BODY = 64 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    """Reads a request, asks the service, writes the JSON answer."""
    protocol_version = "HTTP/1.1"
    server_version = "exposure/1"
    service: Service = None  # set by `serve`

    def setup(self):
        super().setup()
        # Headers and body go out as separate writes; without this, Nagle's algorithm and
        # the client's delayed ACK hold every response back by about 40 ms.
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def _answer(self):
        length = self.headers.get("Content-Length")
        try:
            size = int(length) if length else 0
        except ValueError:
            size = -1
        if size < 0 or size > MAX_BODY:
            self._send(400, {"error": {"code": "validation_failed",
                                       "message": "bad Content-Length"}}, close=True)
            return
        raw = self.rfile.read(size) if size else b""
        status, body = self.service.handle(self.command, self.path, self.headers, raw)
        self._send(status, body)

    def _send(self, status: int, body, close: bool = False):
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if data:
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _answer

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Quiet: no line per request."""


class Server(ThreadingHTTPServer):
    """A threaded server with room for many waiting connections."""
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256


def serve(port: int, data_dir: str) -> None:
    """Load the journal, then answer on `port` until killed."""
    Handler.service = Service(data_dir)
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure listening on {port}, data in {data_dir}", file=sys.stderr, flush=True)
    server.serve_forever()


def main() -> None:
    """Entry point: PORT and DATA_DIR from the environment."""
    serve(int(os.environ.get("PORT", "8080")), os.environ.get("DATA_DIR", "data"))


if __name__ == "__main__":
    main()
