#!/usr/bin/env python3
"""Adaptador milter para Postfix.

Habla el protocolo milter (paquetes con longitud, negociación, cabeceras y
cuerpo). Al cierre del mensaje llama al clasificador compartido. En
``audit`` acepta y registra. En ``block`` responde rechazo. No es un
despliegue de Postfix.
"""

from __future__ import annotations

import argparse
import socket
import socketserver
import struct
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

SMFIF_NONE = 0
SMFIP_NONE = 0
MILTER_VERSION = 6
MAX_MESSAGE_BYTES = 8 * 1024 * 1024

# Comandos milter (libmilter).
CMD_ABORT = b"A"
CMD_BODY = b"B"
CMD_CONNECT = b"C"
CMD_MACRO = b"D"
CMD_BODYEOB = b"E"
CMD_HELO = b"H"
CMD_HEADER = b"L"
CMD_MAIL = b"M"
CMD_EOH = b"N"
CMD_OPTNEG = b"O"
CMD_QUIT = b"Q"
CMD_RCPT = b"R"
CMD_DATA = b"T"

# Respuestas milter.
RSP_ACCEPT = b"a"
RSP_CONTINUE = b"c"
RSP_REJECT = b"r"
RSP_TEMPFAIL = b"t"


def pack_packet(command: bytes, payload: bytes = b"") -> bytes:
    body = command + payload
    return struct.pack("!I", len(body)) + body


def read_packet(sock: socket.socket) -> tuple[bytes, bytes] | None:
    header = _read_exact(sock, 4)
    if len(header) < 4:
        return None
    (length,) = struct.unpack("!I", header)
    if length < 1 or length > MAX_MESSAGE_BYTES + 1024:
        raise ValueError("MILTER_PACKET_INVALID")
    body = _read_exact(sock, length)
    if len(body) < length:
        return None
    return body[:1], body[1:]


def _read_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def optneg_payload() -> bytes:
    return struct.pack("!III", MILTER_VERSION, SMFIF_NONE, SMFIP_NONE)


class MilterHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: MilterServer = self.server  # type: ignore[assignment]
        headers = bytearray()
        body = bytearray()
        negotiated = False
        try:
            while True:
                packet = read_packet(self.request)
                if packet is None:
                    return
                command, payload = packet
                if command == CMD_OPTNEG:
                    self.request.sendall(pack_packet(CMD_OPTNEG, optneg_payload()))
                    negotiated = True
                    continue
                if not negotiated:
                    self.request.sendall(pack_packet(RSP_TEMPFAIL))
                    return
                if command == CMD_MACRO:
                    continue
                if command in {CMD_CONNECT, CMD_HELO, CMD_MAIL, CMD_RCPT, CMD_EOH, CMD_DATA}:
                    self.request.sendall(pack_packet(RSP_CONTINUE))
                    continue
                if command == CMD_HEADER:
                    headers.extend(payload)
                    headers.extend(b"\n")
                    self.request.sendall(pack_packet(RSP_CONTINUE))
                    continue
                if command == CMD_BODY:
                    body.extend(payload)
                    if len(body) > MAX_MESSAGE_BYTES:
                        self.request.sendall(pack_packet(RSP_TEMPFAIL))
                        return
                    self.request.sendall(pack_packet(RSP_CONTINUE))
                    continue
                if command == CMD_ABORT:
                    headers.clear()
                    body.clear()
                    self.request.sendall(pack_packet(RSP_CONTINUE))
                    continue
                if command == CMD_QUIT:
                    return
                if command == CMD_BODYEOB:
                    content = bytes(headers) + b"\n" + bytes(body)
                    mode = server.current_mode()
                    verdict = decide(
                        content,
                        channel="postfix_milter",
                        mode=mode,
                        yr_path=server.yr_path,
                    )
                    event = event_from_verdict(verdict, endpoint=server.endpoint)
                    append_event(server.events_path, event)
                    reply = RSP_ACCEPT if verdict["allow"] else RSP_REJECT
                    self.request.sendall(pack_packet(reply))
                    headers.clear()
                    body.clear()
                    continue
                self.request.sendall(pack_packet(RSP_CONTINUE))
        except (OSError, ValueError):
            return


class MilterServer(socketserver.ThreadingTCPServer):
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
        super().__init__(address, MilterHandler)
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
                return channel_mode(load_policy(self.policy_path), "postfix_milter")
            return DEFAULT_MODE

    def set_mode_override(self, mode: str | None) -> None:
        with self._lock:
            self._mode_override = mode


def serve_in_thread(server: MilterServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def encode_header(name: str, value: str) -> bytes:
    return name.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00"


class MilterSimulator:
    """Cliente milter local. Sustituye a Postfix en las pruebas."""

    def __init__(self, address: tuple[str, int], timeout: float = 5.0) -> None:
        self.sock = socket.create_connection(address, timeout=timeout)

    def close(self) -> None:
        try:
            self.sock.sendall(pack_packet(CMD_QUIT))
        except OSError:
            pass
        self.sock.close()

    def _roundtrip(self, command: bytes, payload: bytes = b"") -> tuple[bytes, bytes]:
        self.sock.sendall(pack_packet(command, payload))
        packet = read_packet(self.sock)
        if packet is None:
            raise ConnectionError("MILTER_NO_REPLY")
        return packet

    def negotiate(self) -> None:
        command, _payload = self._roundtrip(CMD_OPTNEG, optneg_payload())
        if command != CMD_OPTNEG:
            raise RuntimeError("MILTER_OPTNEG_FAILED")

    def send_message(self, *, sender: str, recipient: str, subject: str, body: bytes) -> bytes:
        self._roundtrip(CMD_CONNECT, b"localhost\x00")
        self._roundtrip(CMD_HELO, b"localhost\x00")
        self._roundtrip(CMD_MAIL, sender.encode("utf-8") + b"\x00")
        self._roundtrip(CMD_RCPT, recipient.encode("utf-8") + b"\x00")
        self._roundtrip(CMD_HEADER, encode_header("Subject", subject))
        self._roundtrip(CMD_EOH)
        if body:
            self._roundtrip(CMD_BODY, body)
        command, _payload = self._roundtrip(CMD_BODYEOB)
        return command


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RabbitDLP Postfix milter adapter")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=11332)
    parser.add_argument("--policy", default="")
    parser.add_argument("--events", default="")
    parser.add_argument("--mode", choices=("audit", "block", "off"), default="")
    parser.add_argument("--yr", default="")
    args = parser.parse_args(argv)
    server = MilterServer(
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
