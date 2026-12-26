"""Tests of the form scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cookies  # noqa: E402
import drafts  # noqa: E402
import e2e  # noqa: E402
import forms  # noqa: E402
import semantics  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "forms.rs"
PEER = e2e.ROOT / "tests" / "e2e" / "peer"


class OutputTest(unittest.TestCase):
    def test_lines(self) -> None:
        self.assertIsNone(forms.check_lines("a|-|b|c\nd\n", ("a|-|b|c", "d")))
        self.assertIsNotNone(forms.check_lines("a|-|b|c\n", ("a|-|b|c", "d")))
        self.assertIsNotNone(forms.check_lines("", ("a|-|b|c",)))

    def test_every_line_has_four_parts(self) -> None:
        lines = [line for form in forms.CURL_FORMS for line in form.lines]
        for line in [*lines, forms.LARGE_LINE]:
            self.assertEqual(line.count("|"), 3, line)
            self.assertTrue(line.isascii(), line)

    def test_scenario_names(self) -> None:
        names = forms.scenario_names("httpd", ["http1", "h2", "h2c", "ws"])
        self.assertEqual(len(names), 2 * (4 + len(forms.CURL_FORMS)))
        self.assertEqual(len(set(names)), len(names))


class PeerTest(unittest.TestCase):
    """The harness, the whitetext peer and httpd agree."""

    def test_the_peer_uses_the_same_paths(self) -> None:
        source = PEER_SOURCE.read_text(encoding="utf-8")
        for path in (forms.ECHO, forms.SMALL):
            self.assertIn(f'"{path}"', source)
        self.assertIn("const SMALL_LIMIT: usize = 1000;", source)
        self.assertIn('const LUA: &str = "/forms/lua";', source)
        self.assertIn('"^/forms/lua$"', (PEER / "httpd.conf").read_text())
        self.assertIn("forms.lua", (PEER / "httpd.Dockerfile").read_text())

    def test_the_port_is_its_own(self) -> None:
        others = {cookies.PORT, drafts.PORT, semantics.PORT}
        self.assertNotIn(forms.PORT, others)

    def test_run_is_wired_into_the_harness(self) -> None:
        self.assertIn("forms.run(", (e2e.ROOT / "tests" / "e2e" / "e2e.py").read_text())


if __name__ == "__main__":
    unittest.main()
