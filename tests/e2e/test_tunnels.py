"""Tests of the IP proxying scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import ipaddress
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import proxy  # noqa: E402
import tunnels  # noqa: E402

RUST_SOURCE = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "tunnels.rs").read_text()
STACK_SOURCE = (e2e.PEER_DIR / "ip_stack.py").read_text()
NGINX_SOURCE = (e2e.PEER_DIR / "nginx.conf").read_text()
HTTPD_SOURCE = (e2e.PEER_DIR / "httpd.conf").read_text()
CAPABILITIES = {p.capability for p in e2e.PROTOCOLS.values() if p.capability}


def constant(name: str) -> str:
    """The value of a constant of `ip_stack.py`, which imports modules that
    only Unix has."""
    match = re.search(rf"^{name} = (.*)$", STACK_SOURCE, re.M)
    assert match is not None
    return match[1]


class FakeRun:
    """Records the containers; the clients answer as `outputs` says."""

    def __init__(self, ipv6: str = "yes", outputs: dict[str, tuple] | None = None) -> None:
        self.ipv6 = ipv6
        self.outputs = outputs or {}
        self.started: dict[str, tuple] = {}
        self.clients: list[tuple[str, ...]] = []

    def start_server(self, image: str, alias: str = "server", *args: str,
                     options: tuple[str, ...] = ()) -> str:
        self.started[alias] = (image, args, options)
        return alias

    def curl_with(self, protocol: str, *args: str) -> tuple[int, str, str]:
        return 0, "", ""

    def client(self, image: str, *args: str) -> tuple[int, str, str]:
        if args[-1] == "ipv6":
            return 0, f"{self.ipv6}\n", ""
        self.clients.append(args)
        version = "2" if args[1] == "h2" else "1.1"
        compressed = args[-1] == "compressed"
        good = (0, tunnels.expected(version, self.ipv6 == "yes", compressed), "")
        return self.outputs.get(args[2], good)


def run_suite(
    fake: FakeRun, suite: str = "nginx", capabilities: set[str] = CAPABILITIES
) -> tuple[int, list[str]]:
    logs: list[str] = []
    failures = tunnels.run(
        fake, suite, e2e.SUITES[suite].ports, capabilities, e2e.PROTOCOLS, "image",
        logs.append,
    )
    return failures, logs


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        for suite in e2e.SUITES:
            with self.subTest(suite=suite):
                scenarios = tunnels.scenarios(suite, list(e2e.SUITES[suite].ports))
                self.assertEqual([s.name for s in scenarios], [
                    f"{path} ({protocol}, {label})"
                    for label in ("connect-ip", "connect-ip, compressed")
                    for path, protocol in (
                        ("whitetext -> whitetext", "http1-tls"),
                        ("whitetext -> whitetext", "h2"),
                        (f"whitetext -> {suite} -> whitetext", "http1-tls"),
                    )
                ])
                # Each has an interface of its own.
                self.assertEqual(len({s.source for s in scenarios}), len(scenarios))
                hosts = {s.host for s in scenarios}
                self.assertLessEqual(hosts, set(e2e.certificate_names()))
        self.assertEqual(tunnels.scenarios("nginx", ["http1", "h2c"]), [])
        self.assertEqual(tunnels.servers(["http1", "h2c"]), [])

    def test_the_run(self) -> None:
        for ipv6 in ("yes", "no"):
            with self.subTest(ipv6=ipv6):
                fake = FakeRun(ipv6)
                failures, logs = run_suite(fake)
                self.assertEqual(failures, 0, logs)
                self.assertEqual(len([line for line in logs if line.startswith("PASS")]), 6)
                self.assertEqual("connect-ip: IPv4 only, the kernel has no IPv6" in logs,
                                 ipv6 == "no")
                image, arguments, options = fake.started["ip-target-h2"]
                self.assertEqual((image, arguments[-1]), (tunnels.IMAGE, "target"))
                self.assertIn("/dev/net/tun", options)
                self.assertEqual("--sysctl" in options, ipv6 == "yes")
                self.assertEqual(fake.started["ip-http1"], (
                    "image", ("ip-server", "http/1.1", "8080", "ip-target-http1:7000"), (),
                ))
                self.assertEqual(fake.clients[-1], (
                    "ip-client", "http/1.1-tls",
                    "https://server:8445/.well-known/masque/ip/{target}/{ipproto}/",
                    "ip-source-suite-compressed:7000", "compressed",
                ))
                self.assertEqual(fake.clients[0][-1], "ip-source-http1-tls:7000")

    def test_failures(self) -> None:
        url = "https://ip-h2:8080" + tunnels.TEMPLATE_PATH
        # The same answer goes to both tunnels over HTTP/2.
        for output, failure in (
            ((1, "", "tunnel refused"), "ip-client exited with 1: tunnel refused"),
            ((0, tunnels.expected("1.1", True), ""), "read "),
            ((0, tunnels.expected("2", False), ""), "read "),
            ((0, "", ""), "read "),
        ):
            with self.subTest(output=output):
                failures, logs = run_suite(FakeRun(outputs={url: output}))
                self.assertEqual(failures, 2)
                failed = [line for line in logs if line.startswith("FAIL")]
                self.assertIn(f"(h2, connect-ip): {failure}", failed[0])
                self.assertIn(f"(h2, connect-ip, compressed): {failure}", failed[1])
        failures, logs = run_suite(FakeRun(ipv6=""))
        self.assertEqual((failures, len(logs)), (1, 1))

    def test_pending(self) -> None:
        fake = FakeRun()
        failures, logs = run_suite(fake, capabilities=CAPABILITIES - {"h2"})
        self.assertEqual((failures, fake.started), (0, {}))
        self.assertTrue(all(line.startswith("PENDING") for line in logs))


class PeerTest(unittest.TestCase):
    def test_the_results_are_those_of_the_checks(self) -> None:
        checks = re.search(r"^CHECKS = \{(.*?)^\}", STACK_SOURCE, re.M | re.S)
        assert checks is not None
        names = re.findall(r'"([a-z ]+)": check_', checks[1])
        for results in tunnels.RESULTS.values():
            self.assertEqual(list(results), names)

    def test_addresses_agree(self) -> None:
        def networks(name: str) -> list:
            match = re.search(rf'const {name}: \[&str; 2\] = \["(.*)", "(.*)"\];', RUST_SOURCE)
            assert match is not None
            return [ipaddress.ip_network(match[i]) for i in (1, 2)]

        def addresses(name: str) -> list:
            return [ipaddress.ip_address(a) for a in re.findall(r'"([^"]+)"', constant(name))]

        pools, routes = networks("POOLS"), networks("ROUTES")
        for pool, route, host, unleased in zip(
            pools, routes, addresses("HOSTS"), addresses("UNLEASED"), strict=True
        ):
            self.assertIn(host, route)
            self.assertIn(unleased, pool)
            self.assertFalse(pool.overlaps(route))
        self.assertIn("const MTU: u16 = 1400;", RUST_SOURCE)
        self.assertEqual(constant("PORT"), str(tunnels.STACK_PORT))
        self.assertGreater(int(constant("TOO_BIG")), 1400)

    def test_the_suites_pass_the_upgrade_on(self) -> None:
        self.assertEqual(proxy.SUITE_PROXY_PORTS[tunnels.SUITE_PROTOCOL], tunnels.SUITE_PROXY_PORT)
        path = tunnels.TEMPLATE_PATH.partition("{")[0]
        backend = f"ip-{tunnels.BACKEND}:{tunnels.PORT}"
        self.assertRegex(
            NGINX_SOURCE, rf"location {re.escape(path)} \{{\s*set \$backend {backend};"
        )
        self.assertIn(
            f"ProxyPass {path} http://{backend}{path} nocanon upgrade=connect-ip", HTTPD_SOURCE
        )

    def test_the_commands_exist(self) -> None:
        main = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
        self.assertIn('["ip-server", protocol, port, stack]', main)
        self.assertIn('["ip-client", protocol, template, stack, compressed @ ..]', main)
        self.assertIn("const COMPRESSED_MTU: u64 = 65_535;", RUST_SOURCE)
        self.assertTrue(tunnels.COMPRESSED.endswith(" 65535"))

    def test_every_suite_builds_the_image(self) -> None:
        for suite in e2e.SUITES:
            self.assertIn((tunnels.IMAGE, tunnels.DOCKERFILE), e2e.peer_images(suite))


if __name__ == "__main__":
    unittest.main()
