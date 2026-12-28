"""Tests of the client identity scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import identity  # noqa: E402

RUST_SOURCE = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "identity.rs").read_text()
PYTHON_SOURCE = (e2e.PEER_DIR / "concealed_peer.py").read_text()
NGINX_SOURCE = (e2e.PEER_DIR / "nginx-identity.conf").read_text()
PKI_SOURCE = (e2e.E2E_DIR / "gen-pki.sh").read_text()

PORTS = list(e2e.SUITES[identity.SUITE].ports)


def find(name: str) -> identity.Scenario:
    return next(s for s in identity.scenarios(PORTS) if s.name == name)


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        scenarios = identity.scenarios(PORTS)
        names = [s.name for s in scenarios]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual({s.protocol for s in scenarios}, set(identity.PROTOCOLS))
        self.assertEqual({s.client for s in scenarios}, {"curl", "whitetext", "python"})
        self.assertEqual(identity.scenarios(["http1", "h2c"]), [])
        for route in identity.CERT_ROUTES:
            for case in identity.CERT_CASES:
                self.assertIn(f"curl -> {route} (http1-tls, {case})", names)
        self.assertNotIn("curl -> nginx -> whitetext (h2, certificate, in Connection)", names)
        for s in scenarios:
            if s.client == "python" or "concealed-peer" in s.host:
                self.assertEqual(s.protocol, identity.PYTHON_PROTOCOL)

    def test_who_is_known(self) -> None:
        for name, status in (
            ("python -> whitetext (http1-tls, concealed p256, TLS 1.2)", 200),
            ("python -> whitetext (http1-tls, concealed p256, TLS 1.2 without EMS)", 404),
            ("whitetext -> python (http1-tls, concealed p256, TLS 1.2 without EMS)", 404),
            ("python -> python (http1-tls, concealed ed25519, TLS 1.2 without EMS)", 200),
            ("python -> whitetext (http1-tls, concealed, proof of another connection)", 404),
            ("whitetext -> whitetext -> whitetext (h2, concealed, unknown ID)", 404),
            ("whitetext -> whitetext (h2, concealed rsa-pss)", 200),
        ):
            with self.subTest(name=name):
                self.assertEqual(find(name).status, status)

    def test_every_server_starts_and_has_a_name(self) -> None:
        commands = identity.server_commands(PORTS, e2e.PROTOCOLS)
        hosts = {s.host for s in identity.scenarios(PORTS)} - {"server"}
        self.assertEqual(hosts | {identity.BACKEND}, set(commands))
        self.assertLessEqual(hosts, set(e2e.certificate_names()))
        self.assertEqual(
            commands["frontend-h2"],
            ["identity-frontend", "h2", "8094", "h2c", "identity-backend:8094"],
        )

    def test_client_commands(self) -> None:
        curl = identity.client_command(
            find("curl -> whitetext -> nginx (h2, certificate, forged)"), "h2")
        self.assertEqual(curl[:4], ["--cert", "/pki/client.crt", "--key", "/pki/client.key"])
        self.assertIn("Client_Cert: :MAA=:", curl)
        self.assertEqual(curl[-1], "https://frontend-nginx-h2:8094/client-cert")
        self.assertEqual(
            identity.client_command(find("whitetext -> whitetext (h2, concealed p256)"), "h2"),
            ["concealed-client", "h2", "https://identity-h2:8094/concealed", "p256", "e2e-p256"],
        )
        replay = find("python -> python (http1-tls, concealed, proof of another connection)")
        self.assertEqual(
            identity.client_command(replay, "http/1.1-tls"),
            ["python", identity.SCRIPT, "replay", "1.3", "concealed-peer-1-3", "8094",
             "ed25519", "e2e-ed25519"],
        )

    def test_checks(self) -> None:
        curl = find("curl -> whitetext -> nginx (h2, certificate)")
        self.assertIsNone(identity.check(curl, "2", "MAA=", 0, ":MAA=:\n\n200\n2\n*", ""))
        for output, failure in (
            ("\n\n200\n2\n*", "expected 200"),
            (":MAA=:\n\n200\n1.1\n*", "HTTP/1.1"),
            (":MAA=:\n\n200\n2\nclient-cert", "Vary"),
            (":MAA=:\n\n502\n2\n*", "502"),
            ("", "unexpected"),
        ):
            with self.subTest(output=output):
                result = identity.check(curl, "2", "MAA=", 0, output, "")
                self.assertIn(failure, result or "")
        self.assertIn("exited with 7", identity.check(curl, "2", "", 7, "", "x") or "")
        known = find("whitetext -> python (http1-tls, concealed p256, TLS 1.3)")
        self.assertIsNone(identity.check(known, "1.1", "", 0, "200\n1.1\nhello e2e-p256\n", ""))
        self.assertIn("404", identity.check(known, "1.1", "", 0, "404\n1.1\nnot found\n", "")
                      or "")

    def test_pem(self) -> None:
        pem = "-----BEGIN CERTIFICATE-----\nMAAA\nMAA=\n-----END CERTIFICATE-----\nrest\n"
        self.assertEqual(identity.pem_to_base64(pem), "MAAAMAA=")


class PeerTest(unittest.TestCase):
    def test_names_agree(self) -> None:
        for name in ("CERT_PATH", "CONCEALED_PATH", "NO_CERT", "NOT_FOUND"):
            with self.subTest(name=name):
                value = re.search(rf'const {name}: &str = "(.*)";', RUST_SOURCE)
                assert value is not None
                self.assertEqual(ast.literal_eval(f'"{value[1]}"'), getattr(identity, name))
        self.assertIn(f'PATH = "{identity.CONCEALED_PATH}"\n', PYTHON_SOURCE)
        self.assertIn('"not found\\n"', PYTHON_SOURCE)
        rust = tuple(re.findall(r'^    \("([a-z0-9-]+)", Algorithm::', RUST_SOURCE, re.M))
        self.assertEqual(rust, identity.ALGORITHMS)
        self.assertIn(f"for name in {' '.join(identity.ALGORITHMS)}; do", PKI_SOURCE)
        schemes = re.search(r"^SCHEMES = (.*)$", PYTHON_SOURCE, re.M)
        assert schemes is not None
        self.assertEqual(tuple(ast.literal_eval(schemes[1])), identity.ALGORITHMS)

    def test_nginx_ports(self) -> None:
        self.assertIn(f"listen {identity.NGINX_PROXY_PORT} ssl;", NGINX_SOURCE)
        self.assertIn(f"listen {identity.NGINX_BACKEND_PORT};", NGINX_SOURCE)
        self.assertIn(f"set $backend {identity.BACKEND}:{identity.PORT};", NGINX_SOURCE)
        used = set(e2e.SUITES["nginx"].ports.values())
        self.assertTrue(used.isdisjoint({identity.NGINX_PROXY_PORT, identity.NGINX_BACKEND_PORT}))


if __name__ == "__main__":
    unittest.main()
