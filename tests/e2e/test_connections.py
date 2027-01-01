"""Tests of the connection scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import connections  # noqa: E402
import e2e  # noqa: E402

RUST_SOURCE = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "connections.rs").read_text()
NODE_SOURCE = (e2e.PEER_DIR / "connections_peer.mjs").read_text()
CERTIFICATES_SOURCE = (e2e.PEER_DIR / "certificates_peer.py").read_text()
PKI_SOURCE = (e2e.E2E_DIR / "gen-pki.sh").read_text()
NGINX_SOURCE = (e2e.PEER_DIR / "nginx-connections.conf").read_text()

PORTS = list(e2e.SUITES[connections.SUITE].ports)


def find(name: str) -> connections.Scenario:
    return next(s for s in connections.scenarios(PORTS) if s.name == name)


class FakeRun:
    """Records the containers; every client but curl's readiness check gives
    `answers` in turn."""

    def __init__(self, answers: list[tuple[int, str, str]], ready: int = 0) -> None:
        self.answers = iter(answers)
        self.ready = ready
        self.started: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = []
        self.clients: list[tuple[str, tuple[str, ...]]] = []

    def start_server(
        self, image: str, alias: str, *args: str, options: tuple[str, ...] = ()
    ) -> str:
        self.started.append((image, alias, args, options))
        return alias

    def curl_with(self, protocol: str, *args: str) -> tuple[int, str, str]:
        return self.ready, "", "refused"

    def client(self, image: str, *args: str) -> tuple[int, str, str]:
        self.clients.append((image, args))
        return next(self.answers)


def output(scenario: connections.Scenario) -> str:
    return "".join(f"{line}\n" for line in scenario.expected)


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        scenarios = connections.scenarios(PORTS)
        names = [s.name for s in scenarios]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual({s.protocol for s in scenarios}, set(connections.PROTOCOLS))
        self.assertEqual({s.client for s in scenarios}, {"curl", "whitetext", "node", "python"})
        self.assertEqual(connections.scenarios(["http1", "h2c"]), [])
        for s in connections.scenarios(["http1-tls"]):
            self.assertEqual((s.protocol, s.coalescing), ("http1-tls", "off"))

    def test_every_host_has_a_server_and_a_name(self) -> None:
        own = [s for p in connections.PROTOCOLS for s in connections.servers(p)]
        served = {h for s in (*own, connections.NGINX) for h in (s.host, *s.aliases)}
        certified = {h for s in connections.certified_servers() for h in (s.host, *s.aliases)}
        hosts = {
            re.fullmatch(r"https://([a-z0-9-]+):\d+/", url)[1]  # type: ignore[index]
            for s in connections.scenarios(PORTS) for url in s.urls
        }
        # Those have no address on purpose.
        absent = {"connections-listed-unresolved", "connections-node-unresolved"}
        self.assertEqual(hosts - served - certified, absent)
        # These have certificates of their own.
        self.assertTrue(certified.isdisjoint(connections.NAMES))
        kinds = re.search(r"for server in ([a-z ]+); do", PKI_SOURCE)[1]  # type: ignore[index]
        self.assertEqual(
            {f"connections-{kind}-{x}" for kind in kinds.split() for x in "abc"}, certified)
        self.assertEqual(served | absent, set(connections.NAMES))
        self.assertEqual(len(connections.NAMES), len(set(connections.NAMES)))
        self.assertLessEqual(set(connections.NAMES), set(e2e.certificate_names()))
        # A label of a DNS name.
        self.assertLessEqual(max(map(len, connections.NAMES)), 63)

    def test_expectations(self) -> None:
        moved = find("whitetext -> nginx (h2, alternative service)")
        self.assertEqual(moved.expected, (
            "nginx-origin HTTP/2.0 sni=connections-nginx-a alt-used=", "*",
            "nginx HTTP/2.0 sni=connections-nginx-a alt-used=connections-nginx-a:8450",
        ))
        for name, own in (
            ("whitetext -> nginx (h2, shared connection)", "aaa"),
            ("whitetext -> nginx (h2, connections not shared)", "aba"),
            ("whitetext -> nginx (h2, 421 on a shared connection)", "abab"),
            ("whitetext -> whitetext (h2, origin that is not listed)", "aba"),
            ("whitetext -> node (h2, listed origins)", "aac"),
            ("whitetext -> node (h2, listed origin without an address)", "aac"),
            ("whitetext -> python (h2, secondary certificate)", "aaca"),
            ("whitetext -> python (h2, secondary certificate not used)", "abca"),
        ):
            with self.subTest(name=name):
                lines = find(name).expected
                self.assertEqual("".join(
                    re.search(r"sni=connections-\w+-(\w) ", line)[1]  # type: ignore[index]
                    for line in lines
                ), own)

    def test_commands(self) -> None:
        h2 = e2e.PROTOCOLS["h2"]
        self.assertEqual(
            connections.client_command(
                find("whitetext -> whitetext (h2, listed origins)"), h2),
            ["connections-client", "h2", "address", "off",
             "https://connections-listed-a:8094/", "https://connections-listed-b:8094/",
             "https://connections-listed-c:8094/"],
        )
        curl = connections.client_command(find("curl -> nginx (h2, alternative service)"), h2)
        self.assertEqual(curl[:2], ["sh", "-c"])
        self.assertEqual(curl[3:5], ["sh", "--http2"])
        self.assertEqual(len(curl), 8)
        self.assertEqual(
            connections.client_command(find("node -> node (h2, listed origins)"), h2),
            ["node", connections.SCRIPT, "client", "https://connections-node-a:8094/"],
        )
        by_host = {s.host: connections.server_command(s, e2e.PROTOCOLS)
                   for s in connections.servers("h2")}
        self.assertEqual(
            by_host["connections-broken-h2"],
            ["connections-server", "h2", "8094", "broken", "any", "connections-broken-h2:9"],
        )
        self.assertEqual(
            by_host["connections-node-a"],
            ["node", connections.SCRIPT, "server", "8094", "node",
             "connections-service-h2:8094", "https://connections-node-b:8094",
             "https://connections-node-unresolved:8094"],
        )
        self.assertEqual(
            [connections.server_command(s, e2e.PROTOCOLS)
             for s in connections.certified_servers()],
            [["connections-server", "h2", "8094", "certified", "certified", "-"],
             ["python", connections.CERTIFICATES_SCRIPT, "server", "8094", "python", "genuine"],
             ["python", connections.CERTIFICATES_SCRIPT, "server", "8094", "forged", "forged"]],
        )
        self.assertEqual(
            connections.client_command(
                find("python -> whitetext (h2, secondary certificate)"), h2),
            ["python", connections.CERTIFICATES_SCRIPT, "client", "connections-certified-a",
             "8094"],
        )

    def test_checks(self) -> None:
        moved = find("whitetext -> whitetext (h2, alternative service)")
        first, _, last = moved.expected
        for middle in (first, last):
            self.assertIsNone(
                connections.check(moved, 0, f"{first}\n{middle}\n{last}\n", ""))
        for status, text, failure in (
            (0, f"{first}\n{first}\n{first}\n", "expected 'service"),
            (0, f"{first}\n{last}\n", "expected ["),
            (0, "", "expected ["),
            (1, output(moved), "exited with 1: x"),
        ):
            with self.subTest(text=text):
                result = connections.check(moved, status, text, "x\n")
                self.assertIn(failure, result or "")
        forged = find("whitetext -> python (h2, forged secondary certificate)")
        self.assertIsNone(connections.check(forged, 1, "", f"error: {forged.error}\n"))
        for status, errors in ((0, forged.error), (1, "refused")):
            self.assertIn("expected", connections.check(forged, status, "", errors) or "")


class RunTest(unittest.TestCase):
    def run_with(self, current: FakeRun, suite: str = connections.SUITE,
                 missing: str = "") -> tuple[int, list[str]]:
        capabilities = {"http/1.1-tls", "h2"} - {missing}
        lines: list[str] = []
        failures = connections.run(
            current, suite, e2e.SUITES[suite].ports, capabilities, e2e.PROTOCOLS,
            "own", "nginx", "curl", lines.append,
        )
        return failures, lines

    def test_run(self) -> None:
        scenarios = connections.scenarios(PORTS)
        answers = [(1 if s.error else 0, output(s), s.error) for s in scenarios]
        current = FakeRun(answers)
        failures, lines = self.run_with(current)
        self.assertEqual((failures, len(lines)), (0, len(scenarios)))
        self.assertTrue(all(line.startswith("PASS ") for line in lines))
        self.assertIn(
            ("nginx", "connections-nginx-a", (), ("--network-alias", "connections-nginx-b")),
            current.started,
        )
        images = {"whitetext": "own", "node": connections.IMAGE, "curl": "curl",
                  "python": connections.CERTIFICATES_IMAGE}
        self.assertEqual(
            [image for image, _ in current.clients], [images[s.client] for s in scenarios])

        answers[3] = (0, "other\n", "")
        failures, lines = self.run_with(FakeRun(answers))
        self.assertEqual(failures, 1)
        self.assertTrue(lines[3].startswith(f"FAIL {scenarios[3].name}: "))

    def test_other_suites_and_missing_capabilities(self) -> None:
        current = FakeRun([])
        self.assertEqual(self.run_with(current, "httpd"), (0, []))
        failures, lines = self.run_with(current, missing="h2")
        self.assertEqual(failures, 0)
        self.assertTrue(lines and all(line.startswith("PENDING ") for line in lines))
        self.assertEqual(current.started, [])

    def test_a_server_that_does_not_start(self) -> None:
        waits: list[float] = []
        current = FakeRun([], ready=7)
        timeout, connections.READY_TIMEOUT = connections.READY_TIMEOUT, -1
        try:
            with self.assertRaisesRegex(RuntimeError, "did not answer .*: refused"):
                connections.start_servers(
                    current, {"nginx": "nginx"}, [connections.NGINX], e2e.PROTOCOLS,
                    waits.append,
                )
        finally:
            connections.READY_TIMEOUT = timeout


class PeerTest(unittest.TestCase):
    def test_image(self) -> None:
        self.assertIn(
            (connections.IMAGE, connections.DOCKERFILE), e2e.peer_images(connections.SUITE))
        self.assertNotIn(connections.IMAGE, [tag for tag, _ in e2e.peer_images("httpd")])
        dockerfile = (e2e.PEER_DIR / connections.DOCKERFILE).read_text()
        self.assertRegex(dockerfile, r"(?m)^FROM node:\S+@sha256:[0-9a-f]{64}$")
        directory, script = connections.SCRIPT.rsplit("/", 1)
        self.assertIn(f"COPY {script} {directory}/", dockerfile)

    def test_certificates_image(self) -> None:
        image = (connections.CERTIFICATES_IMAGE, connections.CERTIFICATES_DOCKERFILE)
        self.assertIn(image, e2e.peer_images(connections.SUITE))
        self.assertNotIn(image, e2e.peer_images("httpd"))
        dockerfile = (e2e.PEER_DIR / connections.CERTIFICATES_DOCKERFILE).read_text()
        self.assertRegex(dockerfile, r"(?m)^FROM python:\S+@sha256:[0-9a-f]{64}$")
        self.assertIn("--require-hashes --only-binary :all:", dockerfile)
        directory, script = connections.CERTIFICATES_SCRIPT.rsplit("/", 1)
        self.assertIn(f"COPY {script} {directory}/", dockerfile)

    def test_code_points_agree(self) -> None:
        frames = e2e.ROOT / "crates" / "whitetext-h2" / "src" / "frame"
        self.assertIn(
            "SERVER_CERTIFICATE: Self = Self(0xf5);", (frames / "mod.rs").read_text())
        self.assertIn(
            "HTTP_SERVER_CERT_AUTH: Self = Self(0xf5ce);", (frames / "settings.rs").read_text())
        self.assertIn("SERVER_CERTIFICATE = 0xF5\n", CERTIFICATES_SOURCE)
        self.assertIn("SETTINGS_HTTP_SERVER_CERT_AUTH = 0xF5CE\n", CERTIFICATES_SOURCE)

    def test_answers_agree(self) -> None:
        self.assertIn('f"{name} HTTP/{{version}} sni={sni} alt-used=\\n"', CERTIFICATES_SOURCE)
        self.assertIn('"{name} {version} sni={sni} alt-used={used}\\n"', RUST_SOURCE)
        self.assertIn(
            "${name} HTTP/${request.httpVersion} sni=${sni} alt-used=${used}\\n", NODE_SOURCE)
        self.assertEqual(
            NGINX_SOURCE.count(
                "$server_protocol sni=$ssl_server_name alt-used=$http_alt_used\\n"),
            NGINX_SOURCE.count("return 200"),
        )

    def test_nginx_ports(self) -> None:
        own = {connections.NGINX_ORIGIN_PORT, connections.NGINX_SERVICE_PORT,
               connections.NGINX_STRICT_PORT}
        listened = {int(p) for p in re.findall(r"listen (\d+) ssl;", NGINX_SOURCE)}
        self.assertEqual(listened, own)
        self.assertIn(f'"$server_name:{connections.NGINX_SERVICE_PORT}"', NGINX_SOURCE)
        others = "".join(
            p.read_text() for p in e2e.PEER_DIR.glob("nginx*.conf")
            if p.name != "nginx-connections.conf"
        )
        used = {int(p) for p in re.findall(r"listen (\d+)", others)}
        self.assertTrue(own.isdisjoint(used))


if __name__ == "__main__":
    unittest.main()
