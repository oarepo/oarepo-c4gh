"""
Asynchronous HTTP key server.

It will be run under strong security - wireguard tunnels with
assigned client IP addresses, no external connectivity allowed.

Still precaution is needed to guard against network problems,
such as timeouts, stuck clients etc.

Note: Python's implementation of HTTP server should not be used
in production as it has not received any security review. That
is why this socket-based mini-http protocol was created as we
do not want to use 3-rd party libraries such as uwsgi (no longer
maintained) or waitress.
"""
import asyncio
import binascii
import contextlib
import logging
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import quote

from nacl.exceptions import CryptoError

from ..exceptions import Crypt4GHKeyException
from .external import ExternalKey

log = logging.getLogger("key-server")

MAX_HEADER_SIZE = 1024
"""Default limit for the request line and for all header lines together."""

POINT_LENGTH = 64
"""The length of a hex-encoded point (32 bytes)."""

HEADER_LS = b"\r\n"
"""HTTP header lines separator"""

CLIENT_CLOSE_TIMEOUT = 1.0
"""Seconds to wait for the client to close after an early error response."""


class HTTPException(Exception):
    """Ends the request with the given status; `message` is the response body."""

    def __init__(self, code: int, message: bytes):
        self.code = code
        self.message = message


@dataclass
class RequestContext:
    """State of a single request, filled in as the request is processed.

    An instance is passed to the hooks and finally to `_log_request`.
    """

    client_ip: str | None = None
    path: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    key_alias: str | None = None
    public_point: str | None = None
    """Hex-encoded, as received."""
    status: int | str | None = None
    """HTTP status, or a label when no response was sent (e.g. "timeout")."""
    start: float = field(default_factory=time.monotonic)
    extra: dict[str, str] = field(default_factory=dict)
    """Additional values set by subclasses (e.g. an audit id); logged as key=value."""

    @property
    def duration_ms(self) -> float:
        """Milliseconds elapsed since the request started."""
        return (time.monotonic() - self.start) * 1000


class AsyncHttpPathKeyServer:
    """Hardened HTTP/1.0 asyncio server to be used with the HTTPKey.

    Serves `GET /<key alias>/<suffix>/<hex point>` and `GET /_health`.

    Parameters:
        mapping: key alias -> key.
        max_http_headers_length: limit for the request line and for all
            header lines together, in bytes.
        socket_opts: extra arguments for `asyncio.start_server` (e.g. `ssl`).
        timeout: deadline in seconds for the whole request, not per read.
        ecdh_workers: maximal number of concurrent key operations; further
            requests get 429.
        max_connections: maximal number of open connections; further
            connections get 503 without the request being read.
    """

    def __init__(
        self,
        host: str,
        port: int,
        mapping: dict[str, ExternalKey],
        suffix: str = "x25519",
        max_http_headers_length: int = MAX_HEADER_SIZE,
        socket_opts: dict | None = None,
        timeout=5.0,
        ecdh_workers: int = 4,
        max_connections: int = 10,
    ):
        self.host = host
        self.port = port
        self.mapping = mapping
        self.suffix = suffix
        self.max_http_headers_length = max_http_headers_length
        self.timeout = timeout
        self.socket_opts = socket_opts or {}
        # Dedicated pool for (possibly slow or stuck) key backends, so they
        # cannot exhaust asyncio's default executor.
        self._ecdh_pool = ThreadPoolExecutor(
            max_workers=ecdh_workers, thread_name_prefix="ecdh"
        )
        # One slot per worker; released by the worker thread itself when the
        # backend call returns (see _compute_ecdh).
        self._ecdh_slots = threading.BoundedSemaphore(ecdh_workers)
        self.max_connections = max_connections
        # only touched from the event loop thread
        self._open_connections = 0

    async def create_server(self):
        """Create a HTTP server."""
        return await asyncio.start_server(
            self.handle_connection,
            host=self.host,
            port=self.port,
            limit=self.max_http_headers_length,
            **self.socket_opts,
        )

    async def run(self):
        """Create and run a HTTP server.

        Shuts the key pool down when it returns; the instance cannot be reused.
        """
        server = await self.create_server()
        try:
            async with server:
                await server.serve_forever()
        finally:
            # do not wait for stuck backend calls
            self._ecdh_pool.shutdown(wait=False, cancel_futures=True)

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        ctx = RequestContext()
        request_read = False
        self._open_connections += 1
        try:
            peername = writer.get_extra_info("peername")
            # TCP peername is a (host, port, ...) tuple; Unix sockets give a str
            ctx.client_ip = peername[0] if isinstance(peername, tuple) else ""

            if self._open_connections > self.max_connections:
                raise HTTPException(503, b"Too many connections")

            self._verify_connection(ctx, reader, writer)

            async with asyncio.timeout(self.timeout):
                ctx.path = await self._read_http_preamble(reader)
                ctx.headers = await self._read_headers(reader)
                request_read = True
                self._verify_headers(ctx)

                if ctx.path == "/_health":
                    handler = self._handle_health
                else:
                    handler = self._handle_multiplication

                ctx.status, payload, content_type = await handler(ctx)
                self._write_response(writer, ctx.status, payload, content_type)

        except TimeoutError:
            ctx.status = "timeout"
            writer.transport.abort()
        except HTTPException as e:
            ctx.status = e.code
            self._write_response(writer, e.code, e.message)
        except asyncio.IncompleteReadError:
            ctx.status = "incomplete"
            writer.transport.abort()
        except asyncio.LimitOverrunError:
            ctx.status = "limit"
            self._write_response(writer, 400, b"Headers too large")
        except UnicodeDecodeError:
            ctx.status = "decode_error"
            self._write_response(writer, 400, b"ASCII expected")
        except Exception:  # noqa: BLE001
            # intentionally not logged to prevent log flooding
            ctx.status = "exception"
            self._write_response(writer, 500, b"Server error")
        finally:
            try:
                if not request_read and not writer.transport.is_closing():
                    await self._wait_for_client_close(reader, writer)
                self._log_request(ctx)
            finally:
                self._open_connections -= 1
                writer.close()

    async def _wait_for_client_close(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Let the client read an error response sent before its request was read.

        Closing a socket with unread data makes the OS send RST, and the client
        may then lose the response. So send FIN and discard incoming data until
        the client closes or CLIENT_CLOSE_TIMEOUT expires.
        """
        with contextlib.suppress(Exception):
            writer.write_eof()
            async with asyncio.timeout(CLIENT_CLOSE_TIMEOUT):
                while await reader.read(self.max_http_headers_length):
                    pass

    async def _compute_ecdh(self, key: ExternalKey, public_point: bytes) -> bytes:
        """Run `key.compute_ecdh` in the dedicated pool.

        Requests are refused with 429 instead of queued when every worker is
        busy. A worker counts as busy until the backend call really returns:
        if the request times out, its thread keeps running and keeps the slot,
        so a stuck backend cannot pile up threads.
        """
        if not self._ecdh_slots.acquire(blocking=False):
            raise HTTPException(429, b"Occupied")

        def run() -> bytes:
            try:
                return key.compute_ecdh(public_point)
            finally:
                self._ecdh_slots.release()

        def release_if_never_started(future: Future) -> None:
            # A running future cannot be cancelled, so this never double-releases.
            if future.cancelled():
                self._ecdh_slots.release()

        try:
            future = self._ecdh_pool.submit(run)
        except BaseException:
            self._ecdh_slots.release()
            raise
        future.add_done_callback(release_if_never_started)
        return await asyncio.wrap_future(future)

    async def _handle_health(self, ctx: RequestContext) -> tuple[int, bytes, str]:
        return 200, b"ok", "text/plain"

    async def _handle_multiplication(
        self, ctx: RequestContext
    ) -> tuple[int, bytes, str]:
        """Handle `/<key alias>/<suffix>/<hex point>`: return the ECDH result."""
        path_components = [x for x in ctx.path.strip("/").split("/") if x]
        if len(path_components) != 3:
            raise HTTPException(400, b"Malformed path")

        key_alias, suffix, public_point = path_components

        ctx.key_alias = key_alias
        ctx.public_point = public_point

        # verification
        if len(public_point) != POINT_LENGTH:
            raise HTTPException(400, b"Invalid point")
        if suffix != self.suffix:
            raise HTTPException(400, b"Invalid suffix")
        if key_alias not in self.mapping:
            raise HTTPException(400, b"Invalid key alias")
        self._verify_key(ctx)

        # processing of the public point
        try:
            public_point_bytes = binascii.unhexlify(public_point)
        except binascii.Error:
            raise HTTPException(400, b"Bad public point")

        key = self.mapping[key_alias]
        # Run the key in its own thread (yubikey takes time)
        try:
            result = await self._compute_ecdh(key, public_point_bytes)
        except (CryptoError, Crypt4GHKeyException):
            # the key refused the point (e.g. low-order point)
            raise HTTPException(400, b"Bad public point")

        # Reject a low-order public point.
        if len(result) != 32 or result == bytes(32):
            raise HTTPException(400, b"Bad public point")

        return 200, result, "application/octet-stream"

    def _verify_connection(
        self,
        ctx: RequestContext,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Hook: verify the connection, e.g. the client IP address.

        Called before the request is read, so only `ctx.client_ip` is set.
        Raise `HTTPException` to reject the request with that status; any
        other exception results in a 500.
        """

    def _verify_headers(self, ctx: RequestContext) -> None:
        """Hook: verify the headers, e.g. that the required ones are present.

        Called for every request, including `/_health`, after the headers are
        read. Raise `HTTPException` to reject the request.
        """

    def _verify_key(self, ctx: RequestContext) -> None:
        """Hook: verify that `ctx.client_ip` may use `ctx.key_alias`.

        Called only for existing aliases and before the key is used.
        Raise `HTTPException` to reject the request.
        """

    def _log_request(self, ctx: RequestContext) -> None:
        """Log the finished request.

        Override to change the format or the destination (e.g. an audit
        store). Client-supplied values are percent-encoded so that control
        characters cannot reach the log.
        """
        log_path = quote(ctx.path, safe="/") or "-"
        extra = "".join(
            f" {quote(str(k))}={quote(str(v))}"
            for k, v in ctx.extra.items()
        )
        log.info(
            "%s %s %s %.1fms%s",
            ctx.client_ip,
            log_path,
            ctx.status,
            ctx.duration_ms,
            extra,
        )

    async def _read_http_preamble(self, reader: asyncio.StreamReader) -> str:
        """Reads HTTP preamble and returns the path."""

        header_parts = (
            (await reader.readuntil(HEADER_LS)).decode("ASCII").strip().split()
        )
        if len(header_parts) != 3:
            raise HTTPException(400, b"Malformed HTTP preamble")
        if not header_parts[2].startswith("HTTP/"):
            raise HTTPException(400, b"Bad protocol")
        if header_parts[0] != "GET":
            raise HTTPException(405, b"Method not allowed")
        return header_parts[1]

    async def _read_headers(
        self, reader: asyncio.StreamReader
    ) -> list[tuple[str, str]]:
        """Read HTTP headers. At most max_http_headers_length bytes will be read."""
        read_bytes = 0
        headers = []
        while True:
            # reads up to limit bytes
            data = await reader.readuntil(HEADER_LS)
            if data == HEADER_LS:
                break

            # check for header size
            read_bytes += len(data)
            if read_bytes > self.max_http_headers_length:
                raise HTTPException(400, b"Header too large")

            # parse the HTTP header
            data = data.decode("ASCII")
            if ":" not in data:
                raise HTTPException(400, b"Malformed header")
            header, val = data.split(":", maxsplit=1)
            headers.append((header.strip(), val.strip()))
        return headers

    def _write_response(
        self,
        writer: asyncio.StreamWriter,
        code: int,
        message: bytes,
        content_type: str = "text/plain",
    ):
        head = (
            f"HTTP/1.0 {code}\r\n"
            f"Content-Length: {len(message)}\r\n"
            f"Content-Type: {content_type}\r\n"
            "Connection: close\r\n"
            "\r\n"
        )
        writer.write(head.encode("ascii"))
        writer.write(message)
