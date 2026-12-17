import unittest

import asyncio
import contextlib
import socket
import threading
import time
import urllib.request
from threading import Thread
from urllib.error import HTTPError, URLError

from _test_data import (
    alice_sec_bstr,
    alice_sec_password,
    bob_sec_bstr,
    bob_sec_password,
)
from oarepo_c4gh.exceptions import Crypt4GHKeyException
from oarepo_c4gh.key.c4gh import C4GHKey
from oarepo_c4gh.key.external_software import ExternalSoftwareKey
from oarepo_c4gh.key.http import HTTPKey
from oarepo_c4gh.key.async_http_path_key_server import HTTPException, AsyncHttpPathKeyServer

LOGGER = "key-server"

# loading a key runs the password KDF, which is slow - do it once
alice_key = ExternalSoftwareKey(
    C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
)

bob_public_point = C4GHKey.from_bytes(bob_sec_bstr, lambda: bob_sec_password).public_key


class LocalKeyServer(AsyncHttpPathKeyServer):
    """Key server on a free local port; `with` runs it in a background thread."""

    def __init__(self, mapping, **kwargs):
        super().__init__("127.0.0.1", 0, mapping, **kwargs)
        self.listening = threading.Event()

    async def create_server(self):
        server = await super().create_server()
        self.bound_port = server.sockets[0].getsockname()[1]
        task = asyncio.current_task()
        self.stop = lambda: task.get_loop().call_soon_threadsafe(task.cancel)
        self.listening.set()
        return server

    def __enter__(self):
        self.thread = Thread(target=self.run_in_thread, daemon=True)
        self.thread.start()
        assert self.listening.wait(5), "server did not start"
        return self

    def __exit__(self, *exc_info):
        self.stop()
        self.thread.join(5)

    def run_in_thread(self):
        with contextlib.suppress(asyncio.CancelledError):
            asyncio.run(self.run())

    def request(self, path, headers=None, data=None):
        """Sends a request with urllib (POST if data is given) and returns
        (status, body); status is None if the connection was closed without
        a response."""
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.bound_port}{path}",
            data=data,
            headers=headers or {},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status, response.read()
        except HTTPError as e:
            with e:
                return e.code, e.read()
        except (ConnectionError, URLError):
            return None, b""

    def raw(self, data):
        """Sends raw bytes and returns everything received until the server
        closes."""
        response = b""
        with socket.create_connection(("127.0.0.1", self.bound_port), timeout=5) as s:
            s.sendall(data)
            with contextlib.suppress(ConnectionResetError):
                while chunk := s.recv(4096):
                    response += chunk
        return response


def point_path(alias="alice", point="11" * 32, suffix="x25519"):
    return f"/{alias}/{suffix}/{point}"


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


class BlockingKey:
    """Key whose computation blocks until released."""

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def compute_ecdh(self, public_point):
        self.entered.set()
        self.release.wait(10)
        return b"\x01" * 32


class RefusingKey:
    def compute_ecdh(self, public_point):
        raise Crypt4GHKeyException("c4gh error")


class BrokenKey:
    def compute_ecdh(self, public_point):
        raise ValueError("bug in the key implementation")


class ZeroKey:
    def compute_ecdh(self, public_point):
        return bytes(32)


DEFAULT_MAPPING = {
    "alice": alice_key,
    "zero": ZeroKey(),
    "refusing": RefusingKey(),
    "broken": BrokenKey(),
}
"""Keys served unless a test passes its own mapping."""


# Requests the server must reject. The server keeps no state between
# requests, so all cases share one server (see test_bad_requests).
# (case, path, other request arguments, expected (status, body))
BAD_REQUESTS = [
    ("short path", "/alice/x25519", {}, (400, b"Malformed path")),
    ("long path", point_path() + "/extra", {}, (400, b"Malformed path")),
    ("empty path", "/", {}, (400, b"Malformed path")),
    ("wrong suffix", point_path(suffix="ed25519"), {}, (400, b"Invalid suffix")),
    ("unknown alias", point_path(alias="bob"), {}, (400, b"Invalid key alias")),
    ("short point", point_path(point="11" * 31), {}, (400, b"Invalid point")),
    ("long point", point_path(point="11" * 33), {}, (400, b"Invalid point")),
    ("non-hex point", point_path(point="zz" * 32), {}, (400, b"Bad public point")),
    ("low-order point", point_path(point="00" * 32), {}, (400, b"Bad public point")),
    ("all-zero result", point_path(alias="zero"), {}, (400, b"Bad public point")),
    (
        "key raises Crypt4GHKeyException",
        point_path(alias="refusing"),
        {},
        (400, b"Bad public point"),
    ),
    (
        "POST with unread body",
        "/_health",
        {"data": b"x" * 50000},
        (405, b"Method not allowed"),
    ),
    ("request line too long", "/" + "a" * 3000, {}, (400, b"Headers too large")),
    (
        "headers too large in total",
        "/_health",
        {"headers": {f"X-H{i}": "v" * 400 for i in range(3)}},
        (400, b"Header too large"),
    ),
]

# Malformed requests urllib refuses to send.
# (case, raw request, expected (status line, body))
MALFORMED_RAW_REQUESTS = [
    (
        "missing protocol",
        b"GET /_health\r\n\r\n",
        (b"HTTP/1.0 400", b"Malformed HTTP preamble"),
    ),
    (
        "bad protocol",
        b"GET /_health FTP/1.0\r\n\r\n",
        (b"HTTP/1.0 400", b"Bad protocol"),
    ),
    (
        "header without colon",
        b"GET /_health HTTP/1.0\r\nno colon here\r\n\r\n",
        (b"HTTP/1.0 400", b"Malformed header"),
    ),
    (
        "non-ASCII path",
        b"GET /\xff HTTP/1.0\r\n\r\n",
        (b"HTTP/1.0 400", b"ASCII expected"),
    ),
]


class TestAsyncHTTPKeyServer(unittest.TestCase):

    def start_server(self, server_class=LocalKeyServer, mapping=None, **kwargs):
        """Starts a server that is stopped automatically at the end of the test."""
        return self.enterContext(server_class(mapping or DEFAULT_MAPPING, **kwargs))

    def test_health(self):
        server = self.start_server()
        assert server.request("/_health") == (200, b"ok"), "health check failed"

    def test_http_key_public_key(self):
        server = self.start_server()
        hkey = HTTPKey(f"http://127.0.0.1:{server.bound_port}/alice/x25519")
        assert hkey.public_key == alice_key.public_key, "cannot compute public key"

    def test_ecdh_result(self):
        server = self.start_server()
        expected = alice_key.compute_ecdh(bob_public_point)
        for case, point in [
            ("lowercase hex", bob_public_point.hex()),
            ("uppercase hex", bob_public_point.hex().upper()),
        ]:
            assert server.request(point_path(point=point)) == (200, expected), case

    def test_custom_suffix(self):
        server = self.start_server(suffix="dh")
        assert server.request(point_path(suffix="dh"))[0] == 200, "custom suffix"
        assert server.request(point_path())[0] == 400, "default suffix not allowed"

    def test_bad_requests(self):
        server = self.start_server()
        for case, path, kwargs, expected in BAD_REQUESTS:
            assert server.request(path, **kwargs) == expected, case

    def test_malformed_raw_requests(self):
        server = self.start_server()
        for case, request, (status_line, body) in MALFORMED_RAW_REQUESTS:
            response = server.raw(request)
            assert response.startswith(status_line), case
            assert response.endswith(body), case

    def test_key_bug(self):
        server = self.start_server()
        with self.assertLogs(LOGGER, level="INFO") as cm:
            assert server.request(point_path(alias="broken")) == (
                500,
                b"Server error",
            ), "unexpected exception must be 500"
            # urllib returns after Content-Length bytes; the log line may follow
            assert wait_for(lambda: cm.output), "request not logged"
        assert " exception " in cm.output[0], "must be logged as exception"

    def test_slow_client_timeout(self):
        server = self.start_server(timeout=0.3)
        with self.assertLogs(LOGGER, level="INFO") as cm:
            response = server.raw(b"GET /_health HTTP/1.0\r\n")
        assert response == b"", "incomplete request must be dropped"
        assert " timeout " in cm.output[0], "must be logged as timeout"

    def test_pool_full(self):
        bkey = BlockingKey()
        server = self.start_server(
            mapping={"alice": alice_key, "blocking": bkey}, ecdh_workers=1
        )
        blocked = Thread(target=server.request, args=(point_path(alias="blocking"),))
        blocked.start()
        try:
            assert bkey.entered.wait(5), "blocking key not called"
            assert server.request(point_path()) == (
                429,
                b"Occupied",
            ), "must refuse when all workers are busy"
        finally:
            bkey.release.set()
            blocked.join(5)
        assert wait_for(
            lambda: server.request(point_path())[0] == 200
        ), "slot not released after the key returned"

    def test_stuck_key_keeps_slot(self):
        bkey = BlockingKey()
        server = self.start_server(
            mapping={"alice": alice_key, "blocking": bkey},
            ecdh_workers=1,
            timeout=0.3,
        )
        try:
            assert server.request(point_path(alias="blocking")) == (
                None,
                b"",
            ), "stuck key request must time out"
            assert (
                server.request(point_path())[0] == 429
            ), "timed out request must keep its slot while the key is stuck"
        finally:
            bkey.release.set()
        assert wait_for(
            lambda: server.request(point_path())[0] == 200
        ), "slot not released after the stuck key returned"

    def test_max_connections(self):
        server = self.start_server(max_connections=2)
        # idle connections that never send a request
        idle = [
            socket.create_connection(("127.0.0.1", server.bound_port))
            for _ in range(2)
        ]
        try:
            assert wait_for(
                lambda: server._open_connections == 2
            ), "idle connections not accepted"
            assert server.request("/_health") == (
                503,
                b"Too many connections",
            ), "503 must reach the client"
        finally:
            for s in idle:
                s.close()
        assert wait_for(
            lambda: server.request("/_health")[0] == 200
        ), "connections not released"

    def test_verify_connection_hook(self):
        class RejectingServer(LocalKeyServer):
            def _verify_connection(self, ctx, reader, writer):
                assert ctx.client_ip == "127.0.0.1", "client IP not set"
                raise HTTPException(403, b"Forbidden")

        server = self.start_server(RejectingServer)
        assert server.request("/_health") == (403, b"Forbidden"), "hook ignored"

    def test_verify_headers_hook(self):
        class HeaderServer(LocalKeyServer):
            def _verify_headers(self, ctx):
                if ("X-Token", "secret") not in ctx.headers:
                    raise HTTPException(401, b"Unauthorized")

        server = self.start_server(HeaderServer)
        assert server.request("/_health")[0] == 401, "missing header accepted"
        assert (
            server.request("/_health", {"X-Token": "secret"})[0] == 200
        ), "valid header refused"

    def test_verify_key_hook(self):
        class KeyAclServer(LocalKeyServer):
            def _verify_key(self, ctx):
                if ctx.key_alias != "alice":
                    raise HTTPException(403, b"Forbidden")

        server = self.start_server(
            KeyAclServer, mapping={"alice": alice_key, "other": alice_key}
        )
        assert server.request(point_path())[0] == 200, "allowed key refused"
        assert (
            server.request(point_path(alias="other"))[0] == 403
        ), "forbidden key allowed"

    def test_log_line(self):
        server = self.start_server()
        with self.assertLogs(LOGGER, level="INFO") as cm:
            server.request(point_path())
            # urllib returns after Content-Length bytes; the log line may follow
            assert wait_for(lambda: cm.output), "request not logged"
        line = cm.output[0]
        assert "127.0.0.1" in line, "client IP not logged"
        assert point_path() in line, "path not logged"
        assert " 200 " in line, "status not logged"

    def test_log_escapes_path(self):
        server = self.start_server()
        # urllib refuses to send control characters
        with self.assertLogs(LOGGER, level="INFO") as cm:
            server.raw(b"GET /a\x1b[31mb HTTP/1.0\r\n\r\n")
        assert "\x1b" not in cm.output[0], "control character reached the log"
        assert "/a%1B%5B31mb" in cm.output[0], "path not percent-encoded"

    def test_log_extra(self):
        class AuditServer(LocalKeyServer):
            def _verify_connection(self, ctx, reader, writer):
                ctx.extra["audit_id"] = "id 1\x1b"

        server = self.start_server(AuditServer)
        with self.assertLogs(LOGGER, level="INFO") as cm:
            server.request("/_health")
            # urllib returns after Content-Length bytes; the log line may follow
            assert wait_for(lambda: cm.output), "request not logged"
        assert cm.output[0].endswith(
            " audit_id=id%201%1B"
        ), "extra values must be logged percent-encoded"
