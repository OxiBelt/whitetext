"""Tests of the transport security scenarios that need neither Docker nor
Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import strict  # noqa: E402

CRATES = e2e.ROOT / "crates"
PEER_SOURCE = CRATES / "whitetext-e2e" / "src" / "strict.rs"
SERVER_SOURCE = CRATES / "whitetext" / "src" / "server" / "credentials.rs"


class ScenarioTest(unittest.TestCase):
    def test_names_follow_the_protocols(self) -> None:
        names = strict.scenario_names("httpd", list(e2e.PROTOCOLS))
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), len(strict.PROTOCOLS) * (4 + len(strict.CURL_CHECKS)))
        self.assertIn("whitetext -> whitetext (h2, transport security)", names)
        self.assertIn("curl -> whitetext (http1-tls, exposed token)", names)
        self.assertIn("whitetext -> httpd (h2, hsts)", names)
        self.assertIn("whitetext -> httpd (h2, client hints)", names)
        self.assertEqual(strict.scenario_names("nginx", ["http1", "h2c", "wss"]), [])

    def test_protocols_run_over_tls(self) -> None:
        for protocol, cleartext in strict.PROTOCOLS.items():
            self.assertEqual(e2e.PROTOCOLS[protocol].scheme, "https")
            self.assertEqual(e2e.PROTOCOLS[cleartext].scheme, "http")
            for suite in e2e.SUITES.values():
                self.assertIn(protocol, suite.ports)
                self.assertIn("http1", suite.ports)

    def test_the_certificate_names_the_servers(self) -> None:
        for protocol in strict.PROTOCOLS:
            self.assertIn(strict.host(protocol), e2e.certificate_names())

    def test_tokens_are_exposed_between_the_checks(self) -> None:
        names = [check.name for _, check in strict.CURL_CHECKS]
        order = [names.index(n) for n in ("good token", "exposed token", "revoked token")]
        self.assertEqual(order, sorted(order))


class AnswerTest(unittest.TestCase):
    def test_hsts_lines(self) -> None:
        good = "https://strict-h2/ 1\nhttps://strict-h2/ 0\n"
        self.assertIsNone(strict.check_hsts(good, "strict-h2"))
        for output in ("", good.replace(" 0", " 1"), good.replace("https", "http"), good * 2):
            self.assertIsNotNone(strict.check_hsts(output, "strict-h2"))

    def test_texts_match_the_peer(self) -> None:
        self.assertEqual(strict.BODY, e2e.BODY)
        self.assertIn(repr(strict.REFUSAL)[1:-1], SERVER_SOURCE.read_text())
        source = PEER_SOURCE.read_text()
        self.assertIn("const MAX_AGE: u64 = 3600;", source)
        self.assertIn(".with_subdomains(true)", source)
        self.assertIn('HeaderName::from_static("x-api-key")', source)


class PeerTest(unittest.TestCase):
    def test_the_suites_send_a_policy(self) -> None:
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertEqual(nginx.count("location = /hsts {"), 2)
        self.assertEqual(nginx.count("add_header Strict-Transport-Security"), 2)
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn('Header always add Strict-Transport-Security "max-age=', httpd)

    def test_the_suites_ask_for_a_hint(self) -> None:
        source = PEER_SOURCE.read_text()
        self.assertIn('from_static("Sec-CH-UA-Platform")', source)
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertEqual(nginx.count('add_header Accept-CH "Sec-CH-UA-Platform";'), 2)
        self.assertEqual(
            nginx.count('add_header Hint "platform=$http_sec_ch_ua_platform";'), 2
        )
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn('Header always add Accept-CH "Sec-CH-UA-Platform"', httpd)
        self.assertIn('Hint "expr=platform=%{req:Sec-CH-UA-Platform}"', httpd)

    def test_peer_has_the_commands(self) -> None:
        main = (CRATES / "whitetext-e2e" / "src" / "main.rs").read_text()
        for command in (
            '["strict-client", protocol, base, tls_base, file]',
            '["strict-server", protocol, port, tls_port]',
            '["hsts-client", protocol, base, tls_base]',
            '["hint-client", protocol, base, tls_base]',
        ):
            self.assertIn(command, main)


if __name__ == "__main__":
    unittest.main()
