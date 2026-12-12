#!/usr/bin/env python3
"""Lightweight asyncio HTTP/1.1 keepalive mock upstream for Nginora benchmarks."""

import argparse
import asyncio
import os
import signal
import sys


def build_response(body: bytes, status: bytes = b"200 OK", content_type: bytes = b"application/octet-stream") -> bytes:
    header = (
        b"HTTP/1.1 " + status + b"\r\n"
        b"Content-Type: " + content_type + b"\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n"
    )
    return header + body


class BenchUpstreamProtocol(asyncio.Protocol):
    def __init__(self, ok_resp: bytes, health_resp: bytes) -> None:
        self.ok_resp = ok_resp
        self.health_resp = health_resp
        self.transport = None
        self.buf = bytearray()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def data_received(self, data: bytes) -> None:
        self.buf.extend(data)
        while True:
            end = self.buf.find(b"\r\n\r\n")
            if end == -1:
                break
            req_head = bytes(self.buf[:end])
            del self.buf[: end + 4]

            # Consume any Content-Length body if present
            content_length = 0
            for line in req_head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    try:
                        content_length = int(line.split(b":", 1)[1].strip())
                    except ValueError:
                        content_length = 0
                    break
            if content_length > 0:
                if len(self.buf) < content_length:
                    # Wait for remaining body bytes; re-prepend header
                    self.buf = bytearray(req_head + b"\r\n\r\n") + self.buf
                    break
                del self.buf[:content_length]

            first_line = req_head.split(b"\r\n", 1)[0]
            if b" /healthz " in first_line:
                self.transport.write(self.health_resp)
            else:
                self.transport.write(self.ok_resp)


async def serve(host: str, port: int, body_bytes: int, pid_file: str | None) -> None:
    if pid_file:
        with open(pid_file, "w", encoding="utf-8") as fh:
            fh.write(f"{os.getpid()}\n")

    body = (b"nginora-bench-payload-" * ((body_bytes // 22) + 1))[:body_bytes]
    ok_resp = build_response(body, b"200 OK", b"application/octet-stream")
    health_resp = build_response(b"ok\n", b"200 OK", b"text/plain")

    loop = asyncio.get_running_loop()
    server = await loop.create_server(
        lambda: BenchUpstreamProtocol(ok_resp, health_resp),
        host=host,
        port=port,
        backlog=4096,
        reuse_address=True,
    )

    stop_event = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    async with server:
        await stop_event.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="Mock HTTP/1.1 keepalive upstream for benchmarks")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19080)
    parser.add_argument("--body-bytes", type=int, default=1024)
    parser.add_argument("--pid-file", default=None)
    args = parser.parse_args()

    try:
        asyncio.run(serve(args.host, args.port, args.body_bytes, args.pid_file))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
