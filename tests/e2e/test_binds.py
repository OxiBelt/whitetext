"""Tests of the bound UDP proxying scenarios that need neither Docker nor
Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "peer"))

import binds  # noqa: E402
import e2e  # noqa: E402
import proxy  # noqa: E402

import bind_peer  # noqa: E402

RUST_SOURCE = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "binds.rs").read_text()
PEER_SOURCE = (e2e.PEER_DIR / "bind_peer.py").read_text()
CAPABILITIES = {p.capability for p in e2e.PROTOCOLS.values() if p.capability}


class FakeRun:
    """Records the containers; the clients answer as `outputs` says."""

    def __init__(self, outputs: dict[str, tuple] | None = None) -> None:
        self.outputs = outputs or {}
        self.started: dict[str, tuple] = {}
        self.clients: list[tuple[str, ...]] = []

    def start_server(self, image: str, alias: str, *args: str) -> None:
        self.started[alias] = (image, args)

    def curl_with(self, protocol: str, *args: str) -> tuple[int, str, str]:
        return 0, "", ""

    def client(self, image: str, *args: str) -> tuple[int, str, str]:
        self.clients.append((image, *args))
        lines = binds.PYTHON_CHECKS
        if args[0] == "bind-client":
            lines = (*binds.WHITETEXT_CHECKS, "2" if args[1] in ("h2", "h2c") else "1.1")
        return self.outputs.get(args[2], (0, "\n".join(lines) + "\n", ""))


def run_suite(
    fake: FakeRun, capabilities: set[str] = CAPABILITIES
) -> tuple[int, list[str], list[str]]:
    logs: list[str] = []
    proxies: list[str] = []

    def proxy_host(protocol: str) -> str:
        proxies.append(protocol)
        return proxy.host(protocol)

    failures = binds.run(
        fake, "nginx", e2e.SUITES["nginx"].ports, capabilities, e2e.PROTOCOLS, "image",
        logs.append, proxy_host,
    )
    return failures, logs, proxies


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        for suite in e2e.SUITES:
            names = [s.name for s in binds.scenarios(suite, list(e2e.SUITES[suite].ports))]
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual(sorted(names), sorted(
                f"{path} ({protocol}, connect-udp-bind)"
                for protocol, paths in {
                    "http1": 4, "http1-tls": 4, "h2c": 1, "h2": 1,
                }.items()
                for path in (
                    "whitetext -> whitetext", f"whitetext -> {suite} -> whitetext",
                    "whitetext -> python", "python -> whitetext",
                )[:paths]
            ))
        self.assertIn(binds.HOST, e2e.certificate_names())

    def test_the_run(self) -> None:
        fake = FakeRun()
        failures, logs, proxies = run_suite(fake)
        self.assertEqual(failures, 0, logs)
        self.assertEqual(len(logs), 10)
        self.assertEqual(set(proxies), set(proxy.PROTOCOLS))
        self.assertEqual(fake.started, {
            "bind-peer": (binds.IMAGE, ("python", binds.SCRIPT, "host")),
        })
        path = proxy.TEMPLATE_PATH
        for client in (
            ("image", "bind-client", "h2c", f"http://whitetext-proxy-h2c:8080{path}"),
            ("image", "bind-client", "http/1.1-tls", f"https://server:8445{path}"),
            ("image", "bind-client", "http/1.1-tls", f"https://bind-peer:8443{path}"),
            (binds.IMAGE, "python", binds.SCRIPT, "client", "http://whitetext-proxy-http1:8080"),
        ):
            self.assertIn((*client, "bind-peer:7000"), fake.clients)

    def test_failures(self) -> None:
        url = f"https://whitetext-proxy-h2:8080{proxy.TEMPLATE_PATH}"
        good = "\n".join(binds.WHITETEXT_CHECKS)
        for output, failure in (
            ((1, "bound\n", "got nothing"), "exited with 1 after bound: got nothing"),
            ((0, f"{good}\n1.1\n", ""), "read "),
            ((0, f"{good}\n", ""), "read "),
        ):
            with self.subTest(output=output):
                failures, logs, _ = run_suite(FakeRun({url: output}))
                self.assertEqual(failures, 1)
                self.assertIn(failure, "\n".join(logs))

    def test_pending(self) -> None:
        failures, logs, _ = run_suite(FakeRun(), CAPABILITIES - {"h2"})
        self.assertEqual(failures, 0)
        self.assertEqual([line for line in logs if not line.startswith("PASS")], [
            "PENDING whitetext -> whitetext (h2, connect-udp-bind): "
            "whitetext does not implement h2 yet",
        ])

    def test_the_peers_have_the_checks(self) -> None:
        self.assertEqual(
            tuple(re.findall(r'println!\("([a-z]+)"\)', RUST_SOURCE)), binds.WHITETEXT_CHECKS
        )
        self.assertEqual(
            tuple(re.findall(r'^ +print\("([a-z]+)"\)$', PEER_SOURCE, re.M)),
            binds.PYTHON_CHECKS,
        )
        self.assertEqual(binds.PYTHON_PORTS, {
            "http1": bind_peer.HTTP_PORT, "http1-tls": bind_peer.HTTPS_PORT,
        })
        self.assertEqual(binds.PEER, f"{binds.HOST}:{bind_peer.PEER_PORT}")
        self.assertEqual(bind_peer.PATH.format("{target_host}", "{target_port}"),
                         proxy.TEMPLATE_PATH)
        main = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
        self.assertIn('["bind-client", protocol, template, peer]', main)


class PeerTest(unittest.TestCase):
    def test_capsules(self) -> None:
        # Written by hand from §3 and §4 of the draft.
        self.assertEqual(
            bind_peer.assign(2, ("192.0.2.42", 1234)), bytes.fromhex("11080204c000022a04d2")
        )
        self.assertEqual(bind_peer.assign(4, None), bytes.fromhex("11020400"))
        address = bytes.fromhex("06" "20010db8000000000000000000003456" "0035")
        self.assertEqual(bind_peer.write_address(("2001:db8::3456", 53)), address)
        self.assertEqual(
            bind_peer.read_address(address + b"x"), (("2001:db8::3456", 53), b"x")
        )
        self.assertEqual(bind_peer.read_assign(b"\x04\x00"), (4, None))
        with self.assertRaises(ValueError):
            bind_peer.read_assign(b"\x02\x04\xc0\x00\x02\x2a\x04\xd2\x00")
        with self.assertRaises(ValueError):
            bind_peer.read_address(b"\x04\xc0\x00\x02\x2a\x04")

    def test_a_capsule_may_come_in_parts(self) -> None:
        near, far = socket.socketpair()
        with near, far:
            stream = bind_peer.Stream(near)
            stream.data = bind_peer.capsule(0x3fff, b"ab")[:-1]
            self.assertEqual(stream.capsules(), [])
            stream.data += b"b\x12"
            self.assertEqual(stream.capsules(), [(0x3fff, b"ab")])
            self.assertEqual(stream.data, b"\x12")

    def test_the_proxy_opens_contexts_behind_the_uncompressed_one(self) -> None:
        near, far = socket.socketpair()
        with near, far:
            tunnel = bind_peer.Tunnel(bind_peer.Stream(near), mock.Mock(), None)
            stream = bind_peer.Stream(far)
            peer = ("192.0.2.42", 1234)
            tunnel.from_peer(b"dropped", peer)
            tunnel.from_client(bind_peer.ASSIGN, b"\x02\x00")
            tunnel.from_peer(b"one", peer)
            tunnel.from_client(bind_peer.ACK, b"\x01")
            tunnel.from_peer(b"two", peer)
            tunnel.from_client(bind_peer.CLOSE, b"\x01")
            tunnel.from_client(bind_peer.CLOSE, b"\x02")
            tunnel.from_peer(b"dropped", peer)
            tunnel.from_client(bind_peer.ASSIGN, b"\x04\x04\x7f\x00\x00\x01\x00\x09")
            written = bytes.fromhex("04c000022a04d2")
            self.assertEqual([bind_peer.receive(stream) for _ in range(5)], [
                (bind_peer.ACK, b"\x02"),
                (bind_peer.DATAGRAM, b"\x02" + written + b"one"),
                (bind_peer.ASSIGN, b"\x01" + written),
                (bind_peer.DATAGRAM, b"\x01two"),
                (bind_peer.CLOSE, b"\x04"),
            ])
            with self.assertRaises(ValueError):
                tunnel.from_client(bind_peer.ACK, b"\x07")

    def test_the_client_and_the_proxy_agree(self) -> None:
        """The first steps of the Python client against its own proxy and
        UDP peer."""
        with mock.patch.object(bind_peer, "own_address", return_value="127.0.0.2"):
            peer, stranger = (
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)
            )
            with peer, stranger:
                try:
                    peer.bind(("127.0.0.2", 0))
                except OSError:
                    self.skipTest("the loopback interface has only 127.0.0.1")
                stranger.bind(("127.0.0.2", 0))
                threading.Thread(
                    target=self.serve_peer, args=(peer, stranger), daemon=True
                ).start()
                with bind_peer.Proxy(0, None) as server:
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                    url = f"http://127.0.0.1:{server.server_address[1]}"
                    stream, public = bind_peer.Client(url).open("%2A", "%2A")
                    with stream.conn:
                        address = peer.getsockname()
                        stream.conn.sendall(
                            bind_peer.assign(2, None)
                            + bind_peer.datagram(2, bind_peer.write_address(address) + b"x")
                        )
                        self.assertEqual(bind_peer.receive(stream), (bind_peer.ACK, b"\x02"))
                        kind, value = bind_peer.receive(stream)
                        self.assertEqual(kind, bind_peer.DATAGRAM)
                        self.assertTrue(value.endswith(b"stranger:x"), value)
                    self.assertTrue(public.startswith("127.0.0.2:"))
                    server.shutdown()

    @staticmethod
    def serve_peer(peer: socket.socket, stranger: socket.socket) -> None:
        try:
            bind_peer.udp_peer(peer, stranger)
        except OSError:
            pass


if __name__ == "__main__":
    unittest.main()
