"""Tests of the message protection scenarios that need neither Docker nor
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
import protection  # noqa: E402

RUST_DIR = e2e.ROOT / "crates" / "whitetext-e2e" / "src"
RUST_SOURCE = "".join((RUST_DIR / name).read_text() for name in ("protection.rs", "bots.rs"))
PYTHON_SOURCE = (e2e.PEER_DIR / "protection_peer.py").read_text()

PORTS = list(e2e.SUITES[protection.SUITE].ports)


def find(name: str) -> protection.Scenario:
    return next(s for s in protection.scenarios(PORTS) if s.name == name)


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        scenarios = protection.scenarios(PORTS)
        names = [s.name for s in scenarios]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual({s.protocol for s in scenarios}, set(protection.PROTOCOLS))
        self.assertEqual({s.client for s in scenarios}, {"curl", "whitetext", "python"})
        self.assertEqual(protection.scenarios(["http1", "h2c"]), [])
        for case in protection.CASES:
            for pair in ("whitetext -> whitetext", "whitetext -> python",
                         "python -> whitetext", "python -> python"):
                self.assertIn(f"{pair} (http1-tls, {case})", names)
            self.assertIn(f"whitetext -> whitetext (h2, {case})", names)
        for s in scenarios:
            if "python" in s.name:
                self.assertEqual(s.protocol, protection.PYTHON_PROTOCOL)

    def test_answers(self) -> None:
        for name, status in (
            ("whitetext -> whitetext (h2, changed)", 400),
            ("whitetext -> python (http1-tls, changed)", 403),
            ("python -> whitetext (http1-tls, plain)", 415),
            ("curl -> whitetext (h2, no HOBA credentials)", 401),
        ):
            with self.subTest(name=name):
                self.assertEqual(find(name).status, status)
        body = find("python -> whitetext (http1-tls, hoba)").body or ""
        self.assertTrue(body.endswith("\nhello python\n"), body)
        for name, agent in (
            ("whitetext -> whitetext (h2, bot)", "protection-peer"),
            ("whitetext -> python (http1-tls, bot)", "protection-http1-tls"),
        ):
            url = f"https://{agent}:8095{protection.DIRECTORY_PATH}"
            self.assertEqual(find(name).body, f"from {url}\n")

    def test_every_server_starts_and_has_a_name(self) -> None:
        commands = protection.server_commands(PORTS, e2e.PROTOCOLS)
        hosts = {s.host for s in protection.scenarios(PORTS)}
        self.assertEqual(hosts, set(commands))
        self.assertLessEqual(hosts, set(e2e.certificate_names()))
        self.assertEqual(
            commands["protection-h2"], ["protection-server", "h2", "8095", "protection-h2"])

    def test_the_image_is_built(self) -> None:
        for suite in e2e.SUITES:
            images = dict(e2e.peer_images(suite))
            self.assertEqual(protection.IMAGE in images, suite == protection.SUITE)
        self.assertTrue((e2e.PEER_DIR / protection.DOCKERFILE).is_file())

    def test_client_commands(self) -> None:
        self.assertEqual(
            protection.client_command(find("whitetext -> whitetext (h2, signed)"), "h2"),
            ["protection-client", "h2", "https://protection-h2:8095", "signed"],
        )
        self.assertEqual(
            protection.client_command(find("python -> python (http1-tls, hoba)"), "http/1.1-tls"),
            ["python", protection.SCRIPT, "client", "https://protection-peer:8095", "hoba"],
        )
        curl = protection.client_command(find("curl -> whitetext (h2, plain content)"), "h2")
        self.assertEqual(curl[:2], ["--data", "a note"])
        self.assertIn("%{http_code}\n%{http_version}\n%header{accept-encoding}", curl)
        self.assertEqual(curl[-1], "https://protection-h2:8095/encrypted")

    def test_checks(self) -> None:
        signed = find("whitetext -> whitetext (h2, signed)")
        good = "200\n2\nsigned by e2e-client: a note\n"
        self.assertIsNone(protection.check(signed, "2", 0, good, ""))
        for output, failure in (
            (good.replace("note", "vote"), "vote"),
            (good.replace("\n2\n", "\n1.1\n"), "HTTP/1.1"),
            ("403\n2\n", "expected 200"),
            ("", "unexpected"),
        ):
            with self.subTest(output=output):
                result = protection.check(signed, "2", 0, output, "")
                self.assertIn(failure, result or "")
        self.assertIn("exited with 1", protection.check(signed, "2", 1, "", "x") or "")
        curl = find("curl -> whitetext (h2, no HOBA credentials)")
        self.assertIsNone(protection.check(curl, "2", 0, "401\n2\nHOBA challenge=a", ""))
        self.assertIn("www-authenticate", protection.check(curl, "2", 0, "401\n2\n", "") or "")


class PeerTest(unittest.TestCase):
    def test_names_agree(self) -> None:
        for name in ("SIGNED_PATH", "ENCRYPTED_PATH", "HOBA_PATH", "CLIENT_KEY", "SERVER_KEY",
                     "BOTS_PATH", "PYTHON_HOST", "OWN_HOST"):
            with self.subTest(name=name):
                value = re.search(rf'const {name}: &str = "(.*)";', RUST_SOURCE)
                assert value is not None
                self.assertIn(f'\n{name} = "{value[1]}"\n', PYTHON_SOURCE)
        key = re.search(r'const CONTENT_KEY: .* = (\(".*", ".*"\));', RUST_SOURCE)
        assert key is not None
        self.assertIn(f"\nCONTENT_KEY = {key[1]}\n", PYTHON_SOURCE)
        for case in protection.CASES:
            self.assertIn(f'"{case}"', RUST_SOURCE)


if __name__ == "__main__":
    unittest.main()
