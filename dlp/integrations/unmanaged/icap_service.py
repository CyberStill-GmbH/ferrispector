#!/usr/bin/env python3
"""Adaptador ICAP con la forma que usa Squid delante de c-icap.

Escucha REQMOD, extrae el cuerpo de la petición HTTP encapsulada y llama al
clasificador compartido. En ``audit`` responde 204 y deja pasar la carga.
En ``block`` devuelve una respuesta HTTP 403 encapsulada. No modifica el
contenido. Esto no es un despliegue de Squid ni de c-icap.
"""

from __future__ import annotations

import argparse
import socket
import socketserver
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from gateway import (  # noqa: E402
    DEFAULT_MODE,
    append_event,
    channel_mode,
    decide,
    event_from_verdict,
    load_policy,
)

ISTAG = '"rabbitdlp-icap-1"'
SERVICE_PATH = "/rabbitdlp"
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 8 * 1024 * 1024


def _read_until(sock: socket.socket, marker: bytes, limit: int) -> bytes:
    buf = bytearray()
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > limit:
            raise ValueError("ICAP_HEADER_TOO_LARGE")
    return bytes(buf)


def parse_headers(raw: bytes) -> tuple[str, dict[str, str], bytes]:
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    start = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return start, headers, rest


def encapsulated_offsets(value: str) -> dict[str, int]:
    offsets: dict[str, int] = {}
    for part in value.split(","):
        item = part.strip()
        if not item or "=" not in item:
            continue
        name, _, number = item.partition("=")
        offsets[name.strip().lower()] = int(number.strip())
    return offsets


def decode_chunked(data: bytes) -> bytes:
    """Cuerpo ICAP en fragmentos hexadecimales, como c-icap y Squid."""
    out = bytearray()
    index = 0
    while index < len(data):
        line_end = data.find(b"\r\n", index)
        if line_end < 0:
            break
        size_token = data[index:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_token, 16)
        except ValueError as exc:
            raise ValueError("ICAP_CHUNK_INVALID") from exc
        index = line_end + 2
        if size == 0:
            break
        out.extend(data[index:index + size])
        index += size + 2
        if len(out) > MAX_BODY_BYTES:
            raise ValueError("ICAP_BODY_TOO_LARGE")
    return bytes(out)


def read_icap_message(sock: socket.socket) -> tuple[str, dict[str, str], bytes]:
    raw = _read_until(sock, b"\r\n\r\n", MAX_HEADER_BYTES)
    if b"\r\n\r\n" not in raw:
        raise ValueError("ICAP_INCOMPLETE")
    start, headers, rest = parse_headers(raw)
    encapsulated = headers.get("encapsulated", "null-body=0")
    offsets = encapsulated_offsets(encapsulated)
    body_at = offsets.get("req-body", offsets.get("res-body"))
    if body_at is None:
        return start, headers, b""
    # req-hdr precede al cuerpo; el offset Encapsulated marca el inicio del chunked.
    needed_guess = MAX_BODY_BYTES + MAX_HEADER_BYTES
    payload = rest
    while True:
        body_section = payload[body_at:] if body_at <= len(payload) else b""
        if b"\r\n0\r\n\r\n" in body_section or body_section.endswith(b"0\r\n\r\n"):
            break
        if b"\r\n0;" in body_section and body_section.endswith(b"\r\n\r\n"):
            break
        chunk = sock.recv(4096)
        if not chunk:
            break
        payload += chunk
        if len(payload) > needed_guess:
            raise ValueError("ICAP_BODY_TOO_LARGE")
    return start, headers, decode_chunked(payload[body_at:])


def icap_response(status: str, headers: list[tuple[str, str]], body: bytes = b"") -> bytes:
    lines = [f"ICAP/1.0 {status}"]
    for name, value in headers:
        lines.append(f"{name}: {value}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("iso-8859-1") + body


def options_response() -> bytes:
    return icap_response(
        "200 OK",
        [
            ("Methods", "REQMOD"),
            ("Service", "RabbitDLP ICAP adapter"),
            ("ISTag", ISTAG),
            ("Allow", "204"),
            ("Preview", "0"),
            ("Transfer-Complete", "*"),
            ("Encapsulated", "null-body=0"),
        ],
    )


def allow_response() -> bytes:
    return icap_response("204 No Content", [("ISTag", ISTAG)])


def deny_response() -> bytes:
    http_body = b"blocked\r\n"
    http = (
        b"HTTP/1.1 403 Forbidden\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: " + str(len(http_body)).encode("ascii") + b"\r\n"
        b"\r\n"
    )
    chunk = f"{len(http_body):x}".encode("ascii") + b"\r\n" + http_body + b"\r\n0\r\n\r\n"
    encapsulated = http
    return icap_response(
        "200 OK",
        [
            ("ISTag", ISTAG),
            ("Encapsulated", f"res-hdr=0, res-body={len(encapsulated)}"),
        ],
        encapsulated + chunk,
    )


class IcapHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: IcapServer = self.server  # type: ignore[assignment]
        try:
            start, headers, body = read_icap_message(self.request)
        except (ValueError, OSError):
            try:
                self.request.sendall(icap_response("400 Bad Request", [("Encapsulated", "null-body=0")]))
            except OSError:
                return
            return
        method = start.split(" ", 1)[0].upper()
        if method == "OPTIONS":
            self.request.sendall(options_response())
            return
        if method != "REQMOD":
            self.request.sendall(icap_response("405 Method Not Allowed", [("Encapsulated", "null-body=0")]))
            return
        mode = server.current_mode()
        verdict = decide(body, channel="icap", mode=mode, yr_path=server.yr_path)
        event = event_from_verdict(verdict, endpoint=server.endpoint)
        append_event(server.events_path, event)
        if verdict["allow"]:
            self.request.sendall(allow_response())
        else:
            self.request.sendall(deny_response())


class IcapServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        policy_path: str | Path | None = None,
        events_path: str | Path | None = None,
        mode: str | None = None,
        yr_path: str | None = None,
        endpoint: str | None = None,
    ) -> None:
        super().__init__(address, IcapHandler)
        self.policy_path = Path(policy_path) if policy_path else None
        self.events_path = Path(events_path) if events_path else None
        self.yr_path = yr_path
        self.endpoint = endpoint
        self._mode_override = mode
        self._lock = threading.Lock()

    def current_mode(self) -> str:
        with self._lock:
            if self._mode_override:
                return self._mode_override
            if self.policy_path:
                return channel_mode(load_policy(self.policy_path), "icap")
            return DEFAULT_MODE

    def set_mode_override(self, mode: str | None) -> None:
        with self._lock:
            self._mode_override = mode


def serve_in_thread(server: IcapServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def build_reqmod(http_body: bytes, *, host: str = "127.0.0.1", path: str = SERVICE_PATH) -> bytes:
    """Construye un REQMOD sintético con la forma Squid/c-icap. Solo para pruebas."""
    http_headers = (
        b"POST /upload HTTP/1.1\r\n"
        b"Host: uploads.example.invalid\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Length: " + str(len(http_body)).encode("ascii") + b"\r\n"
        b"\r\n"
    )
    chunk = f"{len(http_body):x}".encode("ascii") + b"\r\n" + http_body + b"\r\n0\r\n\r\n"
    encapsulated = f"req-hdr=0, req-body={len(http_headers)}"
    request = (
        f"REQMOD icap://{host}:1344{path} ICAP/1.0\r\n"
        f"Host: {host}\r\n"
        f"Allow: 204\r\n"
        f"Encapsulated: {encapsulated}\r\n"
        f"\r\n"
    ).encode("ascii")
    return request + http_headers + chunk


def icap_exchange(address: tuple[str, int], payload: bytes, timeout: float = 5.0) -> bytes:
    with socket.create_connection(address, timeout=timeout) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            piece = sock.recv(4096)
            if not piece:
                break
            chunks.append(piece)
        return b"".join(chunks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RabbitDLP ICAP adapter (REQMOD)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1344)
    parser.add_argument("--policy", default="")
    parser.add_argument("--events", default="")
    parser.add_argument("--mode", choices=("audit", "block", "off"), default="")
    parser.add_argument("--yr", default="")
    args = parser.parse_args(argv)
    server = IcapServer(
        (args.host, args.port),
        policy_path=args.policy or None,
        events_path=args.events or None,
        mode=args.mode or None,
        yr_path=args.yr or None,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
