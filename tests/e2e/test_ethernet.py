"""Tests of the Ethernet proxying scenarios that need neither Docker nor
Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import ethernet  # noqa: E402
import tunnels  # noqa: E402

RUST_SOURCE = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "ethernet.rs").read_text()
STACK_SOURCE = (e2e.PEER_DIR / "ethernet_stack.py").read_text()
CAPABILITIES = {p.capability for p in e2e.PROTOCOLS.values() if p.capability}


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
        good = (0, ethernet.expected(version, self.ipv6 == "yes"), "")
        return self.outputs.get(args[2], good)


def run_suite(
    fake: FakeRun, suite: str = "nginx", capabilities: set[str] = CAPABILITIES
) -> tuple[int, list[str]]:
    logs: list[str] = []
    failures = ethernet.run(
        fake, suite, e2e.SUITES[suite].ports, capabilities, e2e.PROTOCOLS, "image",
        logs.append,
    )
    return failures, logs


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        for suite in e2e.SUITES:
            with self.subTest(suite=suite):
                ports = list(e2e.SUITES[suite].ports)
                scenarios = ethernet.scenarios(suite, ports)
                self.assertEqual([s.name for s in scenarios], [
                    "whitetext -> whitetext (http1-tls, connect-ethernet)",
                    "whitetext -> whitetext (h2, connect-ethernet)",
                    f"whitetext -> {suite} -> whitetext (http1-tls, connect-ethernet)",
                ])
                # Each has an interface of its own, apart from `tunnels.py`.
                sources = [s.source for s in scenarios + tunnels.scenarios(suite, ports)]
                self.assertEqual(len(set(sources)), len(sources))
                hosts = {s.host for s in scenarios}
                self.assertLessEqual(hosts, set(e2e.certificate_names()))
        self.assertEqual(ethernet.scenarios("nginx", ["http1", "h2c"]), [])

    def test_the_run(self) -> None:
        for ipv6 in ("yes", "no"):
            with self.subTest(ipv6=ipv6):
                fake = FakeRun(ipv6)
                failures, logs = run_suite(fake)
                self.assertEqual(failures, 0, logs)
                self.assertEqual(len([line for line in logs if line.startswith("PASS")]), 3)
                self.assertEqual(
                    "connect-ethernet: IPv4 only, the kernel has no IPv6" in logs, ipv6 == "no"
                )
                image, arguments, options = fake.started["ethernet-target-h2"]
                self.assertEqual((image, arguments), (
                    tunnels.IMAGE, ("python", ethernet.SCRIPT, "target"),
                ))
                self.assertIn("/dev/net/tun", options)
                self.assertEqual("--sysctl" in options, ipv6 == "yes")
                self.assertEqual(fake.started["ethernet-http1"], (
                    "image",
                    ("ethernet-server", "http/1.1", "8080", "ethernet-target-http1:7000"), (),
                ))
                self.assertEqual(fake.clients[-1], (
                    "ethernet-client", "http/1.1-tls",
                    "https://server:8445/.well-known/masque/ethernet/{segment}/",
                    "ethernet-source-suite:7000",
                ))

    def test_failures(self) -> None:
        url = "https://ethernet-h2:8080" + ethernet.TEMPLATE_PATH
        expected = ethernet.expected("2", True)
        for output, failure in (
            ((1, "", "tunnel refused"), "ethernet-client exited with 1: tunnel refused"),
            ((0, ethernet.expected("1.1", True), ""), "read "),
            ((0, ethernet.expected("2", False), ""), "read "),
            ((0, expected.replace("got: largest", "got: forged"), ""), "read "),
            ((0, "", ""), "read "),
        ):
            with self.subTest(output=output):
                failures, logs = run_suite(FakeRun(outputs={url: output}))
                self.assertEqual(failures, 1)
                failed = [line for line in logs if line.startswith("FAIL")]
                self.assertIn(f"(h2, connect-ethernet): {failure}", failed[0])
        failures, logs = run_suite(FakeRun(ipv6=""))
        self.assertEqual((failures, len(logs)), (1, 1))

    def test_pending(self) -> None:
        fake = FakeRun()
        failures, logs = run_suite(fake, capabilities=CAPABILITIES - {"h2"})
        self.assertEqual((failures, fake.started), (0, {}))
        self.assertTrue(all(line.startswith("PENDING") for line in logs))


class PeerTest(unittest.TestCase):
    def test_the_peers_agree(self) -> None:
        self.assertIn(
            f'ADDRESSES = {{"target": "{ethernet.TARGET}", "source": "{ethernet.SOURCE}"}}',
            STACK_SOURCE,
        )
        for source in (RUST_SOURCE, STACK_SOURCE):
            self.assertRegex(source, r"(?m)^(const )?MTU(: usize)? = 1400;?$")

    def test_the_suites_pass_the_upgrade_on(self) -> None:
        path = ethernet.TEMPLATE_PATH.partition("{")[0]
        backend = f"ethernet-{tunnels.BACKEND}:{tunnels.PORT}"
        self.assertRegex(
            (e2e.PEER_DIR / "nginx.conf").read_text(),
            rf"location {re.escape(path)} \{{\s*set \$backend {backend};",
        )
        self.assertIn(
            f"ProxyPass {path} http://{backend}{path} upgrade=ANY",
            (e2e.PEER_DIR / "httpd.conf").read_text(),
        )

    def test_the_commands_exist(self) -> None:
        main = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
        self.assertIn('["ethernet-server", protocol, port, stack]', main)
        self.assertIn('["ethernet-client", protocol, template, stack]', main)

    def test_the_image_has_the_script(self) -> None:
        dockerfile = (e2e.PEER_DIR / tunnels.DOCKERFILE).read_text()
        self.assertIn(Path(ethernet.SCRIPT).name, dockerfile)


if __name__ == "__main__":
    unittest.main()
