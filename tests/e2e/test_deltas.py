"""Tests of the delta encoding scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deltas  # noqa: E402
import e2e  # noqa: E402

PEER_SCRIPT = e2e.PEER_DIR / "delta_peer.py"
PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "deltas.rs"


def load_peer():
    spec = importlib.util.spec_from_file_location("delta_peer", PEER_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


peer = load_peer()


class PeerTest(unittest.TestCase):
    """The script of the peer image."""

    def test_the_codings_give_the_next_version(self) -> None:
        tools = {"vcdiff": ("xdelta3",), "gdiff": (), "diffe": ("diff", "ed")}
        for coding in peer.CODINGS:
            if any(shutil.which(tool) is None for tool in tools[coding]):
                continue
            for kind in peer.KINDS:
                for version in range(1, peer.VERSIONS):
                    base, target = (peer.content(kind, v) for v in (version, version + 1))
                    delta = peer.encode(coding, base, target)
                    if (coding, kind) == ("diffe", "data"):
                        self.assertIsNone(delta)
                        continue
                    self.assertLess(len(delta) * 3, len(target))
                    self.assertEqual(peer.apply(coding, base, delta), target)

    def test_gdiff_example(self) -> None:
        # The example of NOTE-gdiff-19970901.
        delta = bytes.fromhex("d1ffd1ff04" "f9000002" "025859" "f9000202" "025859"
                              "f9000401" "00")
        self.assertEqual(peer.gdiff_apply(b"ABCDEFG", delta), b"ABXYCDXYE")

    def test_gdiff_refuses_bad_deltas(self) -> None:
        magic = peer.GDIFF_MAGIC
        for delta in (b"", b"GDIFF\0", magic + b"\xf9\0\5\3\0", magic + b"\5ab", magic + b"\0\0"):
            with self.assertRaises(ValueError):
                peer.gdiff_apply(b"ABCDEF", delta)

    def test_versions_differ_in_what_they_are_for(self) -> None:
        self.assertIn(b"\n.\n", peer.text(3))
        self.assertEqual(len(peer.data(1)), 16384)
        self.assertFalse(any(peer.data(v).endswith(b"\n") for v in (1, 2, 3)))
        self.assertEqual(len({peer.content(k, v) for k in peer.KINDS for v in (1, 2, 3)}), 6)

    def test_the_whitetext_peer_has_the_same_resources(self) -> None:
        source = PEER_SOURCE.read_text()
        kinds = ", ".join(f'"{kind}"' for kind in peer.KINDS)
        self.assertIn(f"const KINDS: [&str; {len(peer.KINDS)}] = [{kinds}];", source)
        self.assertIn(f"const VERSIONS: usize = {peer.VERSIONS};", source)

    def test_curl_flags(self) -> None:
        self.assertEqual(tuple(peer.CURL_FLAGS), deltas.PROTOCOLS)
        for protocol, flags in peer.CURL_FLAGS.items():
            self.assertEqual(flags, e2e.PROTOCOLS[protocol].curl_flags)


class HarnessTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        scenarios = deltas.scenarios(list(e2e.SUITES[deltas.SUITE].ports))
        names = [scenario.name for scenario in scenarios]
        self.assertEqual(len(names), len(set(names)))
        cases = {(s.protocol, s.client, s.server) for s in scenarios}
        expected = {(p, c, "whitetext") for p in deltas.PROTOCOLS for c in deltas.CHECKS}
        expected |= {(p, c, "python") for p in deltas.PYTHON_PROTOCOLS for c in deltas.CHECKS}
        self.assertEqual(cases, expected)

    def test_check(self) -> None:
        passed = "PASS a\n" * deltas.CHECKS["python"]
        self.assertIsNone(deltas.check("python", 0, passed, ""))
        self.assertIn("1 checks", deltas.check("python", 0, "PASS a\n", ""))
        self.assertIn("exited with 2: bad", deltas.check("python", 2, "", "bad\n"))
        self.assertEqual(deltas.check("python", 1, "PASS a\nFAIL b: c\n", ""), "b: c")

    def test_image(self) -> None:
        dockerfile = (e2e.PEER_DIR / deltas.DOCKERFILE).read_text()
        self.assertRegex(dockerfile, r"(?m)^FROM \S+@sha256:[0-9a-f]{64}$")
        self.assertIn(f"COPY {PEER_SCRIPT.name} {Path(deltas.SCRIPT).parent}/", dockerfile)
        for package in ("curl", "diffutils", "ed", "python3", "xdelta3"):
            self.assertTrue(re.search(rf"install [^\n]* {package}\b", dockerfile))
        for suite in e2e.SUITES:
            images = e2e.peer_images(suite)
            self.assertEqual((deltas.IMAGE, deltas.DOCKERFILE) in images, suite == deltas.SUITE)

    def test_hosts_are_in_the_certificate(self) -> None:
        for alias in deltas.HOSTS.values():
            self.assertIn(alias, e2e.ALIASES)


class FakeRun:
    """Records the containers `deltas.run` starts and runs."""

    def __init__(self, fail: str = "") -> None:
        self.started: list[tuple[str, ...]] = []
        self.clients: list[tuple[str, ...]] = []
        self.fail = fail

    def start_server(self, image: str, alias: str, *args: str) -> str:
        if alias == self.fail:
            raise subprocess.CalledProcessError(125, "docker")
        self.started.append((image, alias, *args))
        return alias

    def curl_with(self, protocol: str, *args: str) -> tuple[int, str, str]:
        return 0, "", ""

    def client(self, *args: str) -> tuple[int, str, str]:
        self.clients.append(args)
        client = "python" if args[0] == deltas.IMAGE else "whitetext"
        return 0, "PASS a\n" * deltas.CHECKS[client], ""


class RunTest(unittest.TestCase):
    def run_suite(
        self, fake: FakeRun, capabilities: set[str], suite: str = deltas.SUITE,
    ) -> tuple[int, list[str]]:
        logs: list[str] = []
        failures = deltas.run(
            fake, suite, e2e.SUITES[suite].ports, capabilities, e2e.PROTOCOLS,
            "whitetext-e2e:amd64", logs.append,
        )
        return failures, logs

    def test_all_pass(self) -> None:
        fake = FakeRun()
        failures, logs = self.run_suite(fake, {"http/1.1", "h2c", "http/1.1-tls", "h2"})
        self.assertEqual((failures, len(logs)), (0, 12))
        self.assertTrue(all(line.startswith("PASS ") for line in logs))
        # Each server once.
        self.assertEqual(len(fake.started), 6)
        self.assertIn(
            (deltas.IMAGE, "delta-python-http1-tls", "python3", deltas.SCRIPT, "server",
             "8095", "tls"), fake.started,
        )
        self.assertIn(
            ("whitetext-e2e:amd64", "delta-client", "h2", "https://delta-h2:8095"), fake.clients,
        )

    def test_pending_without_whitetext(self) -> None:
        failures, logs = self.run_suite(FakeRun(), set())
        self.assertEqual(failures, 0)
        self.assertEqual(sum(line.startswith("PASS python -> python") for line in logs), 2)
        self.assertEqual(sum(line.startswith("PENDING ") for line in logs), 10)

    def test_a_server_that_does_not_start_fails_its_scenarios(self) -> None:
        failures, logs = self.run_suite(FakeRun("delta-h2c"), {"h2c"})
        self.assertEqual(failures, 2)
        self.assertTrue(any("(h2c, delta encoding): the whitetext server" in x for x in logs))

    def test_other_suites_have_none(self) -> None:
        self.assertEqual(self.run_suite(FakeRun(), {"http/1.1"}, "httpd"), (0, []))


if __name__ == "__main__":
    unittest.main()
