"""Tests of the quota scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import quotas  # noqa: E402

PEER = e2e.ROOT / "crates" / "whitetext-e2e" / "src"


class ScenarioTest(unittest.TestCase):
    def test_names_follow_the_protocols(self) -> None:
        names = quotas.scenario_names("nginx", list(e2e.PROTOCOLS))
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), len(quotas.HTTP) * (2 + len(quotas.CURL_CHECKS)))
        self.assertIn("whitetext -> whitetext (h2c, quotas)", names)
        self.assertIn("curl -> whitetext (http1, over the quota)", names)
        self.assertIn("whitetext -> nginx (h2, quotas)", names)
        self.assertEqual(quotas.scenario_names("nginx", ["ws", "h2c-upgrade"]), [])

    def test_every_suite_runs_the_protocols(self) -> None:
        for suite in e2e.SUITES.values():
            self.assertLessEqual(set(quotas.HTTP), set(suite.ports))

    def test_the_certificate_names_the_servers(self) -> None:
        for protocol in quotas.HTTP:
            if e2e.PROTOCOLS[protocol].scheme == "https":
                self.assertIn(quotas.host(protocol), e2e.certificate_names())

    def test_quotas_are_used_up_in_order(self) -> None:
        names = [check.name for check in quotas.CURL_CHECKS]
        order = ("quota", "quota used up", "over the quota", "quota of another user")
        self.assertEqual([names.index(name) for name in order], [1, 2, 3, 4])


class PeerTest(unittest.TestCase):
    def test_partition_keys_are_the_users(self) -> None:
        checked = 0
        for check in quotas.CURL_CHECKS:
            limit = dict(check.fields).get("ratelimit", "")
            if "pk=" in limit:
                name = check.args[1].removeprefix("X-User: ")
                key = base64.b64encode(name.encode()).decode()
                self.assertIn(f";pk=:{key}:;", limit)
                checked += 1
        self.assertEqual(checked, 2)

    def test_rules_match_the_peer(self) -> None:
        source = (PEER / "quotas.rs").read_text()
        self.assertIn('rule("user", "/user", 2, 3600)', source)
        self.assertIn('rule("hidden", "/hidden", 1, 3600)', source)
        self.assertIn('from_static("x-user")', source)
        self.assertEqual(quotas.BODY, e2e.BODY)

    def test_the_suites_ask_for_a_wait(self) -> None:
        nginx = (e2e.PEER_DIR / "nginx-quotas.conf").read_text()
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        for conf in (nginx, httpd):
            self.assertIn('RateLimit "\\"static\\";a=0;w=2"', conf)
            self.assertRegex(conf, r'Retry-After "?2"?')
        # In every server that a protocol of the scenarios has.
        servers = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertEqual(servers.count("include /etc/nginx/whitetext-e2e-quotas.conf;"), 3)

    def test_peer_has_the_commands(self) -> None:
        main = (PEER / "main.rs").read_text()
        self.assertIn("quotas::COMMANDS.contains(name)", main)
        source = (PEER / "quotas.rs").read_text()
        listed = source.split("const COMMANDS: &[&str] = &[", 1)[1].split("]", 1)[0]
        commands = ["quota-client", "quota-server", "quota-suite-client"]
        self.assertEqual([name.strip(' "') for name in listed.split(",")], commands)
        for command in commands:
            self.assertIn(f"{command} <protocol>", main)


if __name__ == "__main__":
    unittest.main()
