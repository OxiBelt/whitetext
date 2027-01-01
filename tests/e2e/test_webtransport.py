"""Tests of the WebTransport scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import webtransport  # noqa: E402

PEER_SOURCE = (e2e.PEER_DIR / "webtransport_peer.py").read_text()
RUST_DIR = e2e.ROOT / "crates" / "whitetext-e2e" / "src"
RUST_SOURCE = (RUST_DIR / "webtransport.rs").read_text()
GOOD = "".join(f"PASS {name}\n" for name in webtransport.CHECKS)
NAMES = [
    "python -> python (h2, webtransport)",
    "python -> whitetext (h2, webtransport)",
    "whitetext -> python (h2, webtransport)",
    "whitetext -> whitetext (h2, webtransport)",
]


class FakeRun:
    def __init__(self, result: tuple[int, str, str] = (0, GOOD, ""), broken: bool = False) -> None:
        self.result = result
        self.broken = broken
        self.servers: list[tuple[str, ...]] = []
        self.clients: list[tuple[str, ...]] = []

    def start_server(self, *args: str) -> None:
        if self.broken:
            raise subprocess.CalledProcessError(125, ["docker"])
        self.servers.append(args)

    def curl_with(self, protocol: str, *args: str) -> tuple[int, str, str]:
        return 0, "", ""

    def client(self, *args: str) -> tuple[int, str, str]:
        self.clients.append(args)
        return self.result


def run(current: FakeRun, suite: str = webtransport.SUITE,
        capabilities: set[str] | None = None) -> tuple[int, list[str]]:
    logs: list[str] = []
    failures = webtransport.run(
        current, suite, e2e.SUITES[suite].ports,
        {"h2"} if capabilities is None else capabilities, e2e.PROTOCOLS, "image", logs.append,
    )
    return failures, logs


class ScenarioTest(unittest.TestCase):
    def test_all_pairs_run_in_one_suite(self) -> None:
        current = FakeRun()
        self.assertEqual(run(current), (0, [f"PASS {name}" for name in NAMES]))
        self.assertEqual([args[1] for args in current.servers], list(webtransport.HOSTS.values()))
        self.assertEqual(len(current.clients), 4)
        self.assertEqual(run(FakeRun(), suite="httpd"), (0, []))
        self.assertEqual(webtransport.scenarios("nginx", ["http1", "h2c", "http1-tls"]), [])

    def test_pending_without_h2(self) -> None:
        failures, logs = run(FakeRun(), capabilities={"http/1.1"})
        self.assertEqual(failures, 0)
        self.assertTrue(all(line.startswith("PENDING ") for line in logs))

    def test_failures(self) -> None:
        self.assertEqual(run(FakeRun(broken=True))[0], 4)
        for result, expected in (
            ((1, "PASS session\nFAIL echo: why\n", ""), "FAIL echo: why"),
            ((1, GOOD, "failed"), "exited with 1: failed"),
            ((0, "PASS session\n", ""), "not all checks ran"),
            ((0, "", ""), "not all checks ran"),
        ):
            with self.subTest(result=result):
                failures, logs = run(FakeRun(result))
                self.assertEqual(failures, 4)
                self.assertIn(expected, logs[0])


class PeerTest(unittest.TestCase):
    def test_both_clients_make_the_checks(self) -> None:
        rust = re.findall(r'^        \("(\w+)", ', RUST_SOURCE, re.MULTILINE)
        self.assertEqual(tuple(rust), webtransport.CHECKS)
        listed = re.search(r"^CHECKS = \((.*?)\)$", PEER_SOURCE, re.MULTILINE | re.DOTALL)
        assert listed
        names = re.findall(r'"(\w+)"', listed[1])
        self.assertEqual(("session", *names), webtransport.CHECKS)

    def test_the_peer_has_the_commands(self) -> None:
        main = (RUST_DIR / "main.rs").read_text()
        for command in ('["webtransport-server", protocol, port]',
                        '["webtransport-client", protocol, url]'):
            self.assertIn(command, main)

    def test_the_certificate_names_the_servers(self) -> None:
        for host in webtransport.HOSTS.values():
            self.assertIn(host, e2e.certificate_names())

    def test_only_its_suite_builds_the_image(self) -> None:
        image = (webtransport.IMAGE, webtransport.DOCKERFILE)
        self.assertTrue((e2e.PEER_DIR / webtransport.DOCKERFILE).is_file())
        for suite in e2e.SUITES:
            self.assertEqual(image in e2e.peer_images(suite), suite == webtransport.SUITE)


if __name__ == "__main__":
    unittest.main()
