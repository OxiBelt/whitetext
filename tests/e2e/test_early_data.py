"""Tests of the early data scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import early_data  # noqa: E402

PEER_SOURCES = e2e.ROOT / "crates" / "whitetext-e2e" / "src"
NGINX_SOURCE = (e2e.PEER_DIR / "nginx-early-data.conf").read_text()


class ScenarioTest(unittest.TestCase):
    def test_names_follow_the_protocols(self) -> None:
        ports = list(e2e.SUITES[early_data.SUITE].ports)
        self.assertEqual(early_data.scenario_names(early_data.SUITE, ports), [
            "curl -> nginx (http1-tls, early data)",
            "whitetext -> nginx (http1-tls, early data)",
            "whitetext -> nginx (h2, early data)",
        ])
        self.assertEqual(early_data.scenario_names("httpd", ports), [])
        self.assertEqual(early_data.scenario_names("nginx", ["http1", "h2c", "wss"]), [])
        for protocol in early_data.PROTOCOLS:
            self.assertEqual(e2e.PROTOCOLS[protocol].scheme, "https")

    def test_curl_output(self) -> None:
        good = early_data.CURL_OUTPUT
        self.assertIsNone(early_data.check_curl(0, good, ""))
        self.assertIn("exited with 35", early_data.check_curl(35, good, "failed") or "")
        # Not early, and a 425 that did not come.
        for output in ("", good.replace("early=1", "early="), good.replace("425", "200")):
            self.assertIsNotNone(early_data.check_curl(0, output, ""))


class PeerTest(unittest.TestCase):
    def test_one_server_of_nginx_accepts_early_data(self) -> None:
        servers = NGINX_SOURCE.split("\nserver {")[1:]
        self.assertEqual(len(servers), 2)
        for server, port in zip(servers, (early_data.PORT, early_data.DECLINING_PORT)):
            self.assertIn(f"listen {port} ssl;", server)
            self.assertEqual("ssl_early_data on;" in server, port == early_data.PORT)
        self.assertIn(
            "include /etc/nginx/whitetext-e2e-early-data.conf;",
            (e2e.PEER_DIR / "nginx.conf").read_text(),
        )
        # The session of one is good for the other.
        key = NGINX_SOURCE.split("ssl_session_ticket_key ")[1].split(";")[0]
        self.assertIn(key, (e2e.PEER_DIR / "nginx.Dockerfile").read_text())

    def test_the_certificate_names_the_relay(self) -> None:
        self.assertIn(early_data.RELAY, e2e.certificate_names())

    def test_ports_are_free(self) -> None:
        for path in e2e.PEER_DIR.glob("nginx*.conf"):
            if path.name == "nginx-early-data.conf":
                continue
            for port in (early_data.PORT, early_data.DECLINING_PORT):
                self.assertNotIn(f"listen {port}", path.read_text())

    def test_the_peer_expects_the_answers(self) -> None:
        source = (PEER_SOURCES / "early_data.rs").read_text()
        for answer in ("early= reused=.", "early=1 reused=r"):
            self.assertIn(answer, early_data.CURL_OUTPUT)
            self.assertIn(answer, source)
        main = (PEER_SOURCES / "main.rs").read_text()
        self.assertIn('["early-data-client", protocol, base, declining]', main)
        self.assertIn('["relay", host, ports @ ..]', main)


if __name__ == "__main__":
    unittest.main()
