"""Tests of the byte range patch scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import extensions  # noqa: E402
import ranges  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "ranges.rs"


def parts(change: ranges.Change) -> list[tuple[bytes, bytes]]:
    """The header section and the data of each part of a patch."""
    content = change.content
    if change.media_type == ranges.MESSAGE:
        return [tuple(content.split(b"\r\n\r\n", 1))]
    if change.media_type.startswith(ranges.MULTIPART):
        return [
            tuple(part.strip(b"\r\n").split(b"\r\n\r\n", 1))
            for part in content.split(b"--b")[1:-1]
        ]
    found = []

    def take() -> bytes:
        nonlocal content
        length = content[0]
        text, content = content[1:length + 1], content[length + 1:]
        return text

    while content:
        indicator, content = content[0], content[1:]
        if indicator == 8:
            fields = take()
            name = fields[1:fields[0] + 1]
            value = fields[fields[0] + 2:]
            found.append((name + b": " + value, take()))
            continue
        assert indicator == 10
        name, value = take(), take()
        assert take() == b""
        data = b"".join(iter(take, b""))
        found.append((name + b": " + value, data))
    return found


def apply(content: bytes, change: ranges.Change) -> bytes:
    """Apply a valid patch."""
    for fields, data in parts(change):
        fields = fields.lower()
        length = re.search(rb"content-range: bytes \*/(\d+)", fields)
        if length:
            content = content[:int(length[1])]
            continue
        start = re.search(rb"content-(?:range: bytes|offset:) (\d+)", fields)
        assert start, fields
        at = int(start[1])
        assert at <= len(content)
        last = re.search(rb"content-range: bytes \d+-(\d+)", fields)
        assert not last or int(last[1]) == at + len(data) - 1
        content = content[:at] + data + content[at + len(data):]
    return content


class Server:
    """Answers as the file server does, `patch` the `PATCH` requests."""

    def __init__(self, patch: Any) -> None:
        self.files: dict[str, bytes] = {}
        self.patch = patch
        self.version = 0

    def send(
        self, method: str, path: str, fields: tuple[str, ...], content: bytes,
    ) -> ranges.Answer | str:
        if method == "PUT":
            created = path not in self.files
            self.files[path] = content
            return ranges.Answer(b"", "201" if created else "204")
        if method == "OPTIONS":
            return ranges.Answer(b"", "200", accept_patch=ranges.FORMATS)
        if method == "PATCH":
            return self.patch(self, path, fields, content)
        stored = self.files[path]
        etag = f'"{self.version}"'
        return ranges.Answer(stored, "200", etag, length=str(len(stored)))


def media_type(fields: tuple[str, ...]) -> str:
    return next(f.split(": ")[1] for f in fields if f.startswith("Content-Type"))


def right(server: Server, path: str, fields: Any, content: bytes) -> ranges.Answer:
    """Applies a patch as the file server does."""
    exists = path in server.files
    wrong = f'If-Match: "{server.version}"' not in fields and any(
        field.startswith("If-Match") for field in fields
    )
    if wrong or (exists and "If-None-Match: *" in fields):
        return ranges.Answer(b"", "412")
    change = ranges.Change(media_type(fields), content, b"")
    server.files[path] = apply(server.files.get(path, b""), change)
    server.version += 1
    applied = next(f.split(": ")[1] for f in fields if f.startswith("Prefer"))
    return ranges.Answer(b"", "204" if exists else "201", applied=applied)


def nothing(server: Server, path: str, fields: Any, content: bytes) -> ranges.Answer:
    """Says that it applied a patch."""
    return ranges.Answer(b"", "204", applied=fields[1].split(": ")[1])


class ScenarioTest(unittest.TestCase):
    def test_files_after_the_patches(self) -> None:
        for name, change in ranges.CHANGES.items():
            self.assertEqual(apply(ranges.CONTENT, change), change.result, name)
        self.assertIsNone(ranges.run_changes(Server(right).send))
        self.assertIn("GET", ranges.run_changes(Server(nothing).send) or "")
        failure = ranges.run_changes(Server(lambda *_: "no answer").send)
        self.assertIn("no answer", failure or "")

    def test_the_upload_makes_the_file(self) -> None:
        self.assertIsNone(ranges.run_upload(Server(right).send))
        self.assertIsNotNone(ranges.run_upload(Server(nothing).send))

    def test_a_refused_patch_must_change_nothing(self) -> None:
        def refuse(server: Server, path: str, fields: Any, content: bytes) -> ranges.Answer:
            refused = next(
                r for r in ranges.REFUSED.values()
                if (r.path, r.media_type, r.content, r.fields)
                == (path, media_type(fields), content, fields[2:])
            )
            return ranges.Answer(b"", refused.status, accept_patch=refused.accept_patch)

        def partial(server: Server, *args: Any) -> ranges.Answer:
            server.files[ranges.FILE] = b"x"
            return refuse(server, *args)

        self.assertIsNone(ranges.run_refused(Server(refuse).send))
        self.assertIn("GET", ranges.run_refused(Server(partial).send) or "")
        failure = ranges.run_refused(Server(nothing).send) or ""
        for what in ranges.REFUSED:
            self.assertIn(f"{what}, ", failure)

    def test_split_answer(self) -> None:
        output = b'a\nb\n200\n"x"\n\ntransaction=atomic\n3'
        expected = ranges.Answer(b"a\nb", "200", '"x"', "", "transaction=atomic", "3")
        self.assertEqual(ranges.split_answer(output), expected)
        self.assertEqual(ranges.split_answer(b"").status, "")

    def test_scenario_names(self) -> None:
        names = ranges.scenario_names("nginx", ["http1", "h2", "h2c", "ws"])
        self.assertEqual(len(names), 15)
        self.assertEqual(len(set(names)), 15)


class PeerTest(unittest.TestCase):
    """The harness and the whitetext peer agree."""

    def test_the_peer_has_the_modes(self) -> None:
        source = PEER_SOURCE.read_text(encoding="utf-8")
        for text in ("patch", "whole", *ranges.TRANSACTIONS):
            self.assertIn(f'"{text}"', source)

    def test_the_port_is_free(self) -> None:
        self.assertNotEqual(ranges.PORT, extensions.WHITETEXT_DAV_PORT)

    def test_run_is_wired_into_the_harness(self) -> None:
        source = (e2e.ROOT / "tests" / "e2e" / "e2e.py").read_text(encoding="utf-8")
        self.assertIn("ranges.run(", source)
        self.assertIn('"range-{}"', source)


if __name__ == "__main__":
    unittest.main()
