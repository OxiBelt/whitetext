"""Tests of the WebSocket compression scenarios that need neither Docker nor
Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import wsinterop  # noqa: E402

PEER_SCRIPT = e2e.PEER_DIR / "websockets_peer.py"
PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "websocket.rs"


def scenario(client: str = "python", server: str = "whitetext") -> wsinterop.Scenario:
    return wsinterop.Scenario("s", "ws", client, server)


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        scenarios = wsinterop.scenarios(list(e2e.SUITES[wsinterop.SUITE].ports))
        names = [s.name for s in scenarios]
        self.assertEqual(len(names), len(set(names)))
        cases = {(s.client, s.server, s.protocol, s.offer) for s in scenarios}
        for protocol in wsinterop.PROTOCOLS:
            for pair in (
                ("python", "websockets"), ("python", "whitetext"),
                ("whitetext", "websockets"),
            ):
                self.assertIn((*pair, protocol, "default"), cases)
        for offer in wsinterop.OFFERS:
            self.assertIn(("python", "whitetext", "ws", offer), cases)
        self.assertEqual(wsinterop.scenarios(["http1", "h2c"]), [])

    def test_suite_has_the_protocols(self) -> None:
        ports = e2e.SUITES[wsinterop.SUITE].ports
        for protocol, probe in wsinterop.PROTOCOLS.items():
            self.assertTrue(e2e.PROTOCOLS[protocol].websocket)
            self.assertIn(protocol, ports)
            self.assertEqual(e2e.PROTOCOLS[probe].scheme, "http" if protocol == "ws" else "https")

    def test_capabilities(self) -> None:
        self.assertEqual(scenario("python", "websockets").capabilities(e2e.PROTOCOLS), set())
        self.assertEqual(scenario().capabilities(e2e.PROTOCOLS), {"ws"})
        wss = wsinterop.Scenario("s", "wss", "whitetext", "websockets")
        self.assertEqual(wss.capabilities(e2e.PROTOCOLS), {"wss"})

    def test_check(self) -> None:
        python = scenario()
        agreed = "whitetext-e2e\npermessage-deflate; server_max_window_bits=10\n"
        self.assertIsNone(wsinterop.check(python, 0, agreed, ""))
        self.assertIn("agreed", wsinterop.check(python, 0, "whitetext-e2e\n\n", ""))
        self.assertIn("greeting", wsinterop.check(python, 0, "other\npermessage-deflate\n", ""))
        self.assertEqual(
            wsinterop.check(python, 1, "", "Traceback\ncompressed [True], expected\n"),
            "python exited with 1: compressed [True], expected",
        )
        whitetext = scenario("whitetext", "websockets")
        self.assertIsNone(wsinterop.check(whitetext, 0, "whitetext-e2e\n1.1", ""))
        self.assertIn("HTTP/2", wsinterop.check(whitetext, 0, "whitetext-e2e\n2", ""))

    def test_greeting_and_paths_agree(self) -> None:
        self.assertEqual(wsinterop.GREETING + "\n", e2e.BODY)
        script = PEER_SCRIPT.read_text()
        self.assertIn(f'BODY = "{wsinterop.GREETING}\\n"', script)
        self.assertIn(f'SUBPROTOCOL = "{wsinterop.GREETING}"', script)
        source = PEER_SOURCE.read_text()
        self.assertIn(f'const SUBPROTOCOL: &str = "{wsinterop.GREETING}";', source)
        self.assertIn(f'GREETING_PATH: &str = "{e2e.WS_GREETING_PATH}"', source)
        self.assertIn("websockets-{}", e2e.ALIASES)

    def test_peer_knows_the_offers(self) -> None:
        tree = ast.parse(PEER_SCRIPT.read_text())
        offers = next(
            node.value for node in tree.body
            if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "OFFERS"
        )
        assert isinstance(offers, ast.Dict)
        keys = [ast.literal_eval(key) for key in offers.keys if key is not None]
        self.assertEqual(keys, list(wsinterop.OFFERS))

    def test_image(self) -> None:
        dockerfile = (e2e.PEER_DIR / wsinterop.DOCKERFILE).read_text()
        self.assertIn("--require-hashes --only-binary :all:", dockerfile)
        self.assertIn("websockets-requirements.txt", dockerfile)
        self.assertIn(f"COPY {PEER_SCRIPT.name} {Path(wsinterop.SCRIPT).parent}/", dockerfile)
        self.assertIn(
            (wsinterop.IMAGE, wsinterop.DOCKERFILE), e2e.peer_images(wsinterop.SUITE)
        )
        for suite in e2e.SUITES:
            if suite != wsinterop.SUITE:
                self.assertNotIn(wsinterop.IMAGE, [tag for tag, _ in e2e.peer_images(suite)])

    def test_requirements_are_pinned_with_hashes(self) -> None:
        wanted = (e2e.PEER_DIR / "websockets-requirements.in").read_text()
        pinned = (e2e.PEER_DIR / "websockets-requirements.txt").read_text()
        requirements = dict(re.findall(r"(?m)^([a-z0-9._-]+)==(\S+) \\$", pinned))
        self.assertEqual(requirements, dict(re.findall(r"(?m)^([a-z0-9._-]+)==(\S+)$", wanted)))
        for block in re.split(r"(?m)^(?=[a-z0-9])", pinned)[1:]:
            self.assertIn("--hash=sha256:", block)


class FakeRun:
    """Records the containers `wsinterop.run` starts and runs."""

    def __init__(self, answers: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.calls: list[tuple] = []
        self.probes: list[tuple] = []
        self.answers = answers or {}

    def start_server(self, image: str, alias: str, *args: str, options: tuple = ()) -> str:
        self.calls.append(("start", image, alias, *args))
        return alias

    def curl_with(self, protocol: str, *args: str):
        self.probes.append((protocol, args[-1]))
        return 0, "", ""

    def client(self, image: str, *args: str):
        self.calls.append(("client", image, *args))
        if image == wsinterop.IMAGE:
            default = (0, "whitetext-e2e\npermessage-deflate\n", "")
            return self.answers.get(f"python {args[3]} {args[4]}", default)
        return self.answers.get(f"whitetext {args[2]}", (0, "whitetext-e2e\n1.1", ""))


class RunTest(unittest.TestCase):
    def run_suite(
        self, fake: FakeRun, capabilities: set[str], suite: str = wsinterop.SUITE
    ) -> tuple[int, list[str], list[str]]:
        logs: list[str] = []
        started: list[str] = []

        def whitetext(protocol: str) -> str:
            started.append(protocol)
            return f"{protocol}://whitetext-{protocol}:8080/.well-known/whitetext-e2e"

        failures = wsinterop.run(
            fake, suite, e2e.SUITES[suite].ports, capabilities, e2e.PROTOCOLS,
            "whitetext-e2e:amd64", logs.append, whitetext,
        )
        return failures, logs, started

    def test_starts_each_server_once_and_passes(self) -> None:
        fake = FakeRun()
        failures, logs, started = self.run_suite(fake, {"ws", "wss"})
        self.assertEqual(failures, 0)
        starts = [call[2:] for call in fake.calls if call[0] == "start"]
        self.assertEqual(starts, [
            ("websockets-ws", "python", wsinterop.SCRIPT, "server", "8094"),
            ("websockets-wss", "python", wsinterop.SCRIPT, "server", "8094", "tls"),
        ])
        self.assertEqual(fake.probes, [
            ("http1", "http://websockets-ws:8094/"),
            ("http1-tls", "https://websockets-wss:8094/"),
        ])
        self.assertIn(
            ("client", "whitetext-e2e:amd64", "client", "wss", "wss://websockets-wss:8094/"),
            fake.calls,
        )
        self.assertIn(
            ("client", wsinterop.IMAGE, "python", wsinterop.SCRIPT, "client",
             "window-takeover", "ws://whitetext-ws:8080/.well-known/whitetext-e2e"),
            fake.calls,
        )
        self.assertEqual(started, ["ws", "ws", "ws", "wss"])
        scenarios = wsinterop.scenarios(list(e2e.SUITES[wsinterop.SUITE].ports))
        self.assertEqual(logs, [f"PASS {s.name}" for s in scenarios])

    def test_pending_without_the_capabilities(self) -> None:
        fake = FakeRun()
        failures, logs, started = self.run_suite(fake, set())
        self.assertEqual((failures, started), (0, []))
        self.assertEqual(
            [line for line in logs if line.startswith("PASS ")],
            ["PASS python -> websockets (ws)", "PASS python -> websockets (wss)"],
        )
        self.assertIn("PENDING whitetext -> websockets (wss): whitetext does not "
                      "implement wss yet", logs)

    def test_other_suites_run_nothing(self) -> None:
        fake = FakeRun()
        other = next(s for s in e2e.SUITES if s != wsinterop.SUITE)
        failures, logs, started = self.run_suite(fake, {"ws", "wss"}, other)
        self.assertEqual((failures, logs, started, fake.calls), (0, [], [], []))

    def test_failures_are_counted(self) -> None:
        url = "ws://whitetext-ws:8080/.well-known/whitetext-e2e"
        fake = FakeRun({
            f"python window {url}": (1, "", "compressed [False, False, False, False]"),
            "whitetext ws://websockets-ws:8094/": (1, "", "closed with 1008"),
        })
        failures, logs, _ = self.run_suite(fake, {"ws", "wss"})
        self.assertEqual(failures, 2)
        self.assertIn(
            "FAIL python -> whitetext (ws, window): python exited with 1: "
            "compressed [False, False, False, False]",
            logs,
        )
        self.assertIn("FAIL whitetext -> websockets (ws): whitetext exited with 1: "
                      "closed with 1008", logs)

    def test_a_server_that_does_not_start_fails_its_scenarios(self) -> None:
        class Failing(FakeRun):
            def curl_with(self, protocol: str, *args: str):
                raise RuntimeError("no answer")

        failures, logs, _ = self.run_suite(Failing(), {"ws", "wss"})
        failed = [line for line in logs if line.startswith("FAIL ")]
        self.assertEqual(failures, len(failed))
        self.assertIn("FAIL python -> websockets (ws): python exited with -1: no answer", logs)
        self.assertIn(
            "FAIL whitetext -> websockets (ws): whitetext exited with -1: "
            "the websockets server of ws did not start",
            logs,
        )

    def test_a_server_whose_container_fails_fails_its_scenarios(self) -> None:
        class Failing(FakeRun):
            def start_server(self, image: str, alias: str, *args: str,
                             options: tuple = ()) -> str:
                raise subprocess.CalledProcessError(125, ["docker", "run"])

        failures, logs, _ = self.run_suite(Failing(), {"ws", "wss"})
        failed = [line for line in logs if line.startswith("FAIL ")]
        self.assertEqual(len(failed), 4)
        self.assertEqual(failures, 4)
        self.assertTrue(failed[0].startswith(
            "FAIL python -> websockets (ws): python exited with -1: "
            "the websockets server did not start"
        ))


if __name__ == "__main__":
    unittest.main()
