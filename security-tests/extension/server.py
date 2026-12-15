"""Pentest harness: serves security-tests/extension/pages on one loopback port,
speaking TLS or plain HTTP per connection (first byte 0x16 = TLS ClientHello).

Chromium maps every test hostname to it with
  --host-resolver-rules="MAP * 127.0.0.1:<port>"
so https://bank.test, http://bank.test, https://bank.test:8444 ... all land here
with their own origin. A throwaway self-signed certificate is generated into
the scratch folder given as argv[2]; Chromium runs with ignoreHTTPSErrors.

Every request is logged (method, host, path, body length, first 300 bytes of a
POST body) to <scratch>/server.jsonl, so exfiltration attempts are visible.

Usage: python server.py <port> <scratch dir>
"""
from __future__ import annotations

import datetime
import json
import mimetypes
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingTCPServer

PAGES = Path(__file__).with_name("pages")


def make_cert(folder: Path) -> tuple[Path, Path]:
    cert, key = folder / "cert.pem", folder / "key.pem"
    if cert.exists() and key.exists():
        return cert, key
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lgk-pentest")])
    names = ["*.test", "*.bank.test", "*.evil.test", "*.corp.test", "*.shop.test", "localhost", "*.localhost"]
    now = datetime.datetime.now(datetime.UTC)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=7))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False))
    certificate = builder.sign(private, hashes.SHA256())
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return cert, key


class Handler(BaseHTTPRequestHandler):
    log_path: Path = Path("server.jsonl")

    def log_message(self, fmt, *args):
        pass

    def _record(self, body: bytes = b"") -> None:
        entry = {"at": round(time.time(), 3), "method": self.command, "host": self.headers.get("Host", ""),
                 "path": self.path, "tls": isinstance(self.connection, ssl.SSLSocket), "body_len": len(body),
                 "body": body[:300].decode("utf-8", "replace"), "referer": self.headers.get("Referer", "")}
        with self.log_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry) + "\n")

    def _serve(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path in ("", "/"):
            path = "/index.html"
        if path.startswith("/collect"):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            return
        target = (PAGES / path.lstrip("/")).resolve()
        if PAGES.resolve() not in target.parents or not target.is_file():
            # Default page for any host: a plain login form posting to itself.
            target = PAGES / "login.html"
        data = target.read_bytes()
        self.send_response(200)
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") else ""))
        self.send_header("Cache-Control", "no-store")
        extra = PAGES / (target.name + ".headers")
        if extra.is_file():
            for line in extra.read_text(encoding="utf-8").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    self.send_header(k.strip(), v.strip())
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._record()
        self._serve()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self._record(body)
        self._serve()


class SniffServer(ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    context: ssl.SSLContext | None = None

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        try:
            first = sock.recv(1, socket.MSG_PEEK)
        except OSError:
            first = b""
        if first == b"\x16" and self.context is not None:
            sock = self.context.wrap_socket(sock, server_side=True)
        return sock, addr


def main() -> None:
    port, scratch = int(sys.argv[1]), Path(sys.argv[2])
    scratch.mkdir(parents=True, exist_ok=True)
    cert, key = make_cert(scratch)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    Handler.log_path = scratch / "server.jsonl"
    server = SniffServer(("127.0.0.1", port), Handler)
    server.context = context
    print(f"serving on 127.0.0.1:{port}", flush=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
