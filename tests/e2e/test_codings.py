"""Tests of the compression scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import codings  # noqa: E402
import e2e  # noqa: E402

PEER = e2e.ROOT / "tests" / "e2e" / "peer"
PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "compression.rs"
CONFIGURATIONS = {
    "nginx": PEER / "nginx-compression.conf",
    "httpd": PEER / "httpd.conf",
}


def answer(content: bytes, size: int, **fields: str) -> codings.Answer:
    named = {name.replace("_", "-"): [value] for name, value in fields.items()}
    return codings.Answer(content, f"200\n{size}\n{json.dumps(named)}\n")


class OutputTest(unittest.TestCase):
    def test_codings(self) -> None:
        text = codings.FIRST_TEXT
        fields = {
            "content_encoding": "br", "vary": "Accept-Encoding",
            "use_as_dictionary": codings.MATCH,
        }
        check = codings.check_coding
        self.assertIsNone(check(answer(text, 200, **fields), "br"))
        self.assertIn("content-encoding", check(answer(text, 200, **fields), "gzip") or "")
        self.assertIn("received", check(answer(text, len(text), **fields), "br") or "")
        self.assertIn("other bytes", check(answer(b"x", 200, **fields), "br") or "")
        self.assertIn("vary", check(answer(text, 200, **{**fields, "vary": "Origin"}), "br") or "")
        del fields["content_encoding"]
        self.assertIsNone(check(answer(text, len(text), **fields), "identity"))

    def test_dictionaries(self) -> None:
        vary = "accept-encoding, available-dictionary"
        check = codings.check_dictionary
        for coding, delta in codings.DELTAS.items():
            good = answer(delta, len(delta), content_encoding=coding, vary=vary)
            for server in ("nginx", "whitetext"):
                self.assertIsNone(check(good, coding, server))
                self.assertIsNotNone(check(good, None, server))
                bad = answer(delta[1:], 1, content_encoding=coding, vary=vary)
                self.assertIn("other bytes", check(bad, coding, server) or "")
        text = codings.SECOND_TEXT
        self.assertIsNone(check(answer(text, len(text), vary=vary), None, "nginx"))
        bad = answer(text, len(text), vary="accept-encoding")
        self.assertIn("vary", check(bad, None, "nginx") or "")

    def test_dcz_of_the_reference_implementation(self) -> None:
        decoded = codings.decode_dcz(codings.DELTAS["dcz"])
        self.assertIn(decoded, (None, codings.SECOND_TEXT))

    def test_scenario_names(self) -> None:
        names = codings.scenario_names("nginx", ["http1", "h2", "h2c", "ws"])
        self.assertEqual(len(names), 21)
        self.assertEqual(len(set(names)), 21)


class PeerTest(unittest.TestCase):
    """The harness, the whitetext peer and the suites' servers agree."""

    def test_the_dictionary_is_the_first_text(self) -> None:
        for coding, delta in codings.DELTAS.items():
            self.assertTrue(delta.startswith(codings.HEADERS[coding]))
        available = codings.available(codings.HASH)
        nginx = (PEER / "nginx.conf").read_text(encoding="utf-8").replace("\\+", "+")
        self.assertIn(available, nginx)
        self.assertIn(available, CONFIGURATIONS["httpd"].read_text(encoding="utf-8"))

    def test_the_peers_use_the_same_paths_and_fields(self) -> None:
        source = PEER_SOURCE.read_text(encoding="utf-8")
        for constant in (codings.FIRST, codings.SECOND, codings.ECHO,
                         codings.CODING_FIELD, "/compression/v*"):
            self.assertIn(f'"{constant}"', source)
        for path in CONFIGURATIONS.values():
            text = path.read_text(encoding="utf-8")
            for constant in (codings.FIRST, codings.SECOND):
                self.assertIn(constant, text)
            self.assertIn(codings.MATCH, text.replace("\\", ""))
            self.assertIn(codings.CODING_FIELD, text.lower())

    def test_every_suite_has_codings(self) -> None:
        self.assertEqual(set(codings.CODINGS), {*e2e.SUITES, "whitetext"})

    def test_run_is_wired_into_the_harness(self) -> None:
        self.assertIn("codings.run(", (e2e.ROOT / "tests" / "e2e" / "e2e.py").read_text())


if __name__ == "__main__":
    unittest.main()
