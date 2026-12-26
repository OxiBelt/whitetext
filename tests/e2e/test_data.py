"""Tests of the JSON and CBOR scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import json
import re
import struct
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import data  # noqa: E402
import e2e  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "data.rs"
NGINX = e2e.ROOT / "tests" / "e2e" / "peer" / "nginx-dav.conf"
HTTPD = e2e.ROOT / "tests" / "e2e" / "peer" / "httpd.conf"


def head(major: int, argument: int) -> bytes:
    """An initial byte with the shortest argument (RFC 8949 §3)."""
    if argument < 24:
        return bytes([major << 5 | argument])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if argument < 1 << 8 * size:
            return bytes([major << 5 | info]) + argument.to_bytes(size, "big")
    raise ValueError(argument)


def encode(value: Any) -> bytes:
    """The preferred serialization of a value that JSON has."""
    for constant, byte in ((False, b"\xf4"), (True, b"\xf5"), (None, b"\xf6")):
        if value is constant:
            return byte
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, float):
        for initial, size in ((b"\xf9", ">e"), (b"\xfa", ">f"), (b"\xfb", ">d")):
            try:
                packed = struct.pack(size, value)
            except OverflowError:
                continue
            if struct.unpack(size, packed)[0] == value:
                return initial + packed
    if isinstance(value, str):
        text = value.encode()
        return head(3, len(text)) + text
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(encode, value))
    if isinstance(value, dict):
        pairs = (encode(k) + encode(v) for k, v in value.items())
        return head(5, len(value)) + b"".join(pairs)
    raise ValueError(value)


def output(content: bytes, *lines: str) -> bytes:
    return b"\n".join([content, *(line.encode() for line in lines)])


class OutputTest(unittest.TestCase):
    def test_both_forms_are_the_same_value(self) -> None:
        self.assertEqual(encode(json.loads(data.JSON)), data.CBOR)

    def test_cbor_answer(self) -> None:
        answer = data.split_answer(output(data.CBOR, "200", data.CBOR_TYPE, "", ""))
        self.assertIsNone(data.check_cbor(answer))
        for wrong in (
            output(data.CBOR + b"\n", "200", data.CBOR_TYPE, "", ""),
            output(data.CBOR, "200", data.JSON_TYPE, "", ""),
            output(data.CBOR, "400", data.CBOR_TYPE, "", ""),
            b"",
        ):
            self.assertIsNotNone(data.check_cbor(data.split_answer(wrong)))

    def test_json_answer(self) -> None:
        def check(content: bytes) -> str | None:
            lines = ("200", data.JSON_TYPE, "", "")
            return data.check_json(data.split_answer(output(content, *lines)))

        self.assertIsNone(check(data.JSON))
        self.assertIsNone(check(json.dumps(json.loads(data.JSON), indent=1).encode()))
        self.assertIsNotNone(check(data.JSON.replace(b"1.5", b"1.25")))
        self.assertIsNotNone(check(data.JSON.replace(b"[0,", b"[false,")))
        self.assertIsNotNone(check(data.JSON[:-1]))

    def test_refused_answer(self) -> None:
        for refused in data.REFUSED.values():
            lines = (refused.status, "", refused.accept, refused.accept_encoding)
            answer = data.split_answer(output(b"", *lines))
            self.assertIsNone(data.check_refused(refused, answer))
            answer = data.split_answer(output(b"", "200", *lines[1:]))
            self.assertIsNotNone(data.check_refused(refused, answer))

    def test_scenario_names(self) -> None:
        names = data.scenario_names("nginx", ["http1", "h2", "h2c", "ws"])
        self.assertEqual(len(names), 10)
        self.assertTrue(all("(http1," in n or "(h2c," in n for n in names))


class PeerTest(unittest.TestCase):
    """The harness, the whitetext peer and the suites' servers agree."""

    def test_the_peer_has_the_same_paths_and_values(self) -> None:
        source = PEER_SOURCE.read_text(encoding="utf-8")
        for path in (data.FROM_JSON, data.FROM_CBOR):
            self.assertIn(f'"{path}"', source)
        self.assertIn(f'const JSON: &str = r#"{data.JSON.decode()}"#;', source)
        self.assertIn(f"const LIMIT: usize = {data.LIMIT};", source)
        literal = re.search(r'const CBOR: &\[u8\] = b"([^"]*)";', source)
        assert literal is not None
        cbor = literal[1].encode().decode("unicode_escape").encode("latin-1")
        self.assertEqual(cbor, data.CBOR)

    def test_the_suites_give_the_media_types(self) -> None:
        for media_type, extension in ((data.JSON_TYPE, "json"), (data.CBOR_TYPE, "cbor")):
            self.assertIn(f"{media_type} {extension};", NGINX.read_text())
            self.assertRegex(
                HTTPD.read_text(),
                rf'<Location "/dav/data\.{extension}">\s*ForceType {re.escape(media_type)}\n',
            )

    def test_run_is_wired_into_the_harness(self) -> None:
        self.assertIn("data.run(", (e2e.ROOT / "tests" / "e2e" / "e2e.py").read_text())


if __name__ == "__main__":
    unittest.main()
