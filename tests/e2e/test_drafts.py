"""Tests of the Internet-Draft scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import drafts  # noqa: E402
import e2e  # noqa: E402
import proxy  # noqa: E402
import security  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "drafts.rs"
ORDERS_SOURCE = PEER_SOURCE.with_name("idempotency.rs")


class ScenarioTest(unittest.TestCase):
    def test_names_follow_the_protocols(self) -> None:
        names = drafts.scenario_names("nginx", list(e2e.PROTOCOLS))
        self.assertEqual(len(names), len(set(names)))
        per_protocol = 1 + len(drafts.CURL_CHECKS)
        proxied = len(drafts.PROXY_CLIENT_CHECKS) + len(drafts.PROXY_CURL_CHECKS)
        self.assertEqual(len(names), len(drafts.HTTP) * per_protocol + proxied)
        self.assertIn("whitetext -> whitetext (h2c, drafts)", names)
        self.assertIn("whitetext -> nginx -> whitetext (http1, upload)", names)
        self.assertIn("curl -> nginx -> whitetext (http1, upload)", names)
        self.assertIn("curl -> nginx -> whitetext (http1, digest mismatched)", names)
        self.assertIn("whitetext -> nginx -> whitetext (http1, idempotency)", names)
        self.assertIn("curl -> nginx -> whitetext (http1, idempotency-key retry)", names)
        self.assertFalse(any("h2c" in n and "nginx ->" in n for n in names))
        self.assertEqual(drafts.scenario_names("nginx", ["ws", "wss-h2"]), [])

    def test_http_protocols_exist(self) -> None:
        for protocol in drafts.HTTP:
            self.assertIn(protocol, e2e.PROTOCOLS)

    def test_check_names_are_unique(self) -> None:
        names = [check.name for check, _ in drafts.CURL_CHECKS]
        self.assertEqual(len(names), len(set(names)))


class AnswerTest(unittest.TestCase):
    def test_checksum_matches_the_peer(self) -> None:
        source = PEER_SOURCE.read_text()
        self.assertIn("sum.wrapping_add(u32::from(byte))", source)
        self.assertIn('format!("{} bytes {}\\n", data.len(), checksum(&data))', source)
        self.assertEqual(drafts.checksum(b"\xff" * 3), 765)
        self.assertEqual(drafts.files_answer("ab"), "2 bytes 195\n")

    def test_body_matches_the_peer(self) -> None:
        self.assertEqual(drafts.BODY, e2e.BODY)

    def test_upload_length_matches_the_body(self) -> None:
        creation = next(c for c, _ in drafts.CURL_CHECKS if c.name == "upload creation")
        self.assertIn(f"Upload-Length: {len(drafts.BODY.encode())}", creation.args)

    def test_sha256_is_a_byte_sequence(self) -> None:
        self.assertEqual(
            drafts.sha256(""), ":47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
        )

    def test_problem_is_that_of_the_draft(self) -> None:
        # Figure 8 of draft-ietf-httpapi-digest-fields-problem-types-06, with
        # the status and another digest.
        digest = drafts.sha256("other")
        self.assertEqual(drafts.MISMATCHED.body, (
            '{"type":"https://iana.org/assignments/http-problem-types#'
            'digest-mismatched-values","status":400,"title":"Mismatched digest values",'
            '"mismatched_digests":[{"algorithm":"sha-256",'
            f'"provided_digest":"{digest}","header":"Repr-Digest"}}]}}'
        ))

    def test_orders_match_the_peer(self) -> None:
        source = ORDERS_SOURCE.read_text()
        self.assertIn('format!("{content} for {}", account(&head))', source)
        self.assertIn('format!("order {n} of {order}\\n")', source)
        self.assertIn(f'"{drafts.ORDER_DOCUMENTATION}"', source)
        self.assertIn('PATH: &str = "/orders"', source)

    def test_orders_do_not_meet(self) -> None:
        """A proxied check must not find the orders of a direct one."""
        def sent(checks: list[drafts.CurlCheck]) -> set[str]:
            orders = [c for c in checks if c.path == "/orders"]
            self.assertTrue(orders)
            return {arg for c in orders for arg in c.args if "order " in arg or '"' in arg}

        direct = sent([check for check, _ in drafts.CURL_CHECKS])
        proxied = sent([check for check, _ in drafts.PROXY_CURL_CHECKS])
        self.assertEqual(direct & proxied, {'Idempotency-Key: "order-1"'})

    def test_interim_texts(self) -> None:
        output = "HTTP/1.1 104 Upload Resumption Supported\r\nLocation: /uploads/ab\r\n"
        self.assertIsNone(drafts.check_interim(output, (" 104", "location: /uploads/")))
        failure = drafts.check_interim(output, ("upload-draft-interop-version: 11",))
        self.assertIn("lacks", failure or "")


class PeerTest(unittest.TestCase):
    def test_suites_proxy_to_the_drafts_server(self) -> None:
        backend = f"{drafts.host('http1')}:{drafts.PORT}"
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertIn(f"listen {drafts.SUITE_PROXY_PORT};", nginx)
        self.assertIn(f"set $backend {backend};", nginx)
        self.assertIn("proxy_request_buffering off;", nginx)
        self.assertIn('proxy_set_header Upload-Draft-Interop-Version "";', nginx)
        self.assertEqual(set(drafts.PROXY_INTERIM), set(e2e.SUITES))
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn(f"Listen {drafts.SUITE_PROXY_PORT}", httpd)
        self.assertIn(f"ProxyPass / http://{backend}/", httpd)

    def test_ports_are_free(self) -> None:
        used = {*proxy.SUITE_PROXY_PORTS.values(), proxy.WHITETEXT_PORT, security.PORT}
        for suite in e2e.SUITES.values():
            used.update(suite.ports.values())
        self.assertNotIn(drafts.SUITE_PROXY_PORT, used)
        self.assertNotIn(drafts.PORT, used)

    def test_peer_has_the_commands(self) -> None:
        main = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
        self.assertIn('["drafts-client", protocol, base, set]', main)
        self.assertIn('["drafts-server", protocol, port]', main)


if __name__ == "__main__":
    unittest.main()
