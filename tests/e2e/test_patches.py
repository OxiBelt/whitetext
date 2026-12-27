"""Tests of the JSON patch scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import patches  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "patches.rs"


def merge(target: Any, patch: Any) -> Any:
    """`MergePatch` as RFC 7396 §2 has it."""
    if not isinstance(patch, dict):
        return patch
    if not isinstance(target, dict):
        target = {}
    for name, value in patch.items():
        if value is None:
            target.pop(name, None)
        else:
            target[name] = merge(target.get(name), value)
    return target


def follow(document: Any, path: str) -> tuple[Any, Any]:
    """The value that holds the one at `path`, and its name or index there."""
    tokens = [
        token.replace("~1", "/").replace("~0", "~") for token in path.split("/")[1:]
    ]
    for token in tokens[:-1]:
        document = document[int(token) if isinstance(document, list) else token]
    if isinstance(document, list):
        return document, len(document) if tokens[-1] == "-" else int(tokens[-1])
    return document, tokens[-1]


def apply(document: Any, operations: list[dict[str, Any]]) -> Any:
    """Apply a JSON Patch that neither fails nor names the whole document."""
    def add(path: str, value: Any) -> None:
        holder, key = follow(document, path)
        if isinstance(holder, list):
            holder.insert(key, value)
        else:
            holder[key] = value

    for operation in operations:
        name, path = operation["op"], operation["path"]
        if name == "add":
            add(path, operation["value"])
        elif name in ("copy", "move"):
            holder, key = follow(document, operation["from"])
            value = copy.deepcopy(holder[key])
            if name == "move":
                del holder[key]
            add(path, value)
        else:
            holder, key = follow(document, path)
            if name == "remove":
                del holder[key]
            elif name == "replace":
                holder[key] = operation["value"]
            elif name == "test":
                assert holder[key] == operation["value"], operation
            else:
                raise ValueError(name)
    return document


def output(content: bytes, *lines: str) -> bytes:
    return b"\n".join([content, *(line.encode() for line in lines)])


class ExpectationTest(unittest.TestCase):
    def test_documents_after_the_patches(self) -> None:
        document = json.loads(patches.DOCUMENT)
        operations = json.loads(patches.JSON_PATCH)
        patched = apply(copy.deepcopy(document), operations)
        self.assertEqual(repr(patched), repr(json.loads(patches.PATCHED)))
        merged = merge(document, json.loads(patches.MERGE_PATCH))
        self.assertEqual(repr(merged), repr(json.loads(patches.MERGED)))

    def test_the_patch_has_every_operation(self) -> None:
        names = {operation["op"] for operation in json.loads(patches.JSON_PATCH)}
        self.assertEqual(names, {"add", "remove", "replace", "move", "copy", "test"})

    def test_only_one_request_is_over_the_limit(self) -> None:
        for what, refused in patches.REFUSED.items():
            over = len(refused.content) > patches.LIMIT
            self.assertEqual(over, refused.status == "413", what)

    def test_document_answer(self) -> None:
        def check(content: bytes, status: str = "200", media_type: str = patches.JSON_TYPE):
            answer = patches.split_answer(output(content, status, media_type, "", ""))
            return patches.check_document(patches.DOCUMENT, answer)

        self.assertIsNone(check(patches.DOCUMENT))
        self.assertIsNotNone(check(patches.PATCHED))
        self.assertIsNotNone(check(patches.DOCUMENT[:-1]))
        self.assertIsNotNone(check(patches.DOCUMENT, status="204"))
        self.assertIsNotNone(check(patches.DOCUMENT, media_type="text/plain"))

    def test_refused_answer(self) -> None:
        for refused in patches.REFUSED.values():
            lines = (refused.status, "", refused.accept_patch, refused.accept_encoding)
            answer = patches.split_answer(output(b"", *lines))
            self.assertIsNone(patches.check_refused(refused, answer))
            answer = patches.split_answer(output(b"", "200", *lines[1:]))
            self.assertIsNotNone(patches.check_refused(refused, answer))

    def test_scenario_names(self) -> None:
        names = patches.scenario_names(["http1", "h2", "h2c", "ws"])
        self.assertEqual(len(names), 12)
        self.assertFalse(any("(ws," in n for n in names))


class Server:
    """Answers the requests of a scenario as the patch server does, except
    for the `PATCH` requests that `patch` answers."""

    def __init__(self, patch: Any) -> None:
        self.document = b"null"
        self.patch = patch

    def send(
        self, method: str, path: str, fields: tuple[str, ...], content: bytes,
    ) -> patches.Answer | str:
        if method == "PUT":
            self.document = content
            return patches.Answer(b"", "204", "", "", "")
        if method == "OPTIONS":
            return patches.Answer(b"", "204", "", patches.BOTH_TYPES, "")
        if method == "PATCH":
            return self.patch(self, path, fields, content)
        return patches.Answer(self.document, "200", patches.JSON_TYPE, "", "")


class ScenarioTest(unittest.TestCase):
    def test_a_change_must_be_returned_and_stored(self) -> None:
        for change in patches.CHANGES.values():
            def answer(server: Server, *_: Any) -> patches.Answer:
                return patches.Answer(change.result, "200", patches.JSON_TYPE, "", "")

            def right(server: Server, *_: Any) -> patches.Answer:
                server.document = change.result
                return answer(server)

            self.assertIsNone(patches.run_change(Server(right).send, change))
            failure = patches.run_change(Server(answer).send, change)
            self.assertIn("GET:", failure or "")
            failure = patches.run_change(Server(lambda *_: "no answer").send, change)
            self.assertIn("no answer", failure or "")

    def test_a_refused_patch_must_change_nothing(self) -> None:
        def right(server: Server, path: str, fields: Any, content: bytes) -> patches.Answer:
            refused = next(
                r for r in patches.REFUSED.values()
                if (r.path, r.content) == (path, content)
                and fields == (f"Content-Type: {r.media_type}", *r.fields)
            )
            return patches.Answer(
                b"", refused.status, "", refused.accept_patch, refused.accept_encoding,
            )

        def partial(server: Server, *args: Any) -> patches.Answer:
            server.document = patches.PATCHED
            return right(server, *args)

        self.assertIsNone(patches.run_refused(Server(right).send))
        self.assertIn("GET:", patches.run_refused(Server(partial).send) or "")
        accepted = patches.Answer(b"", "200", "", "", "")
        failure = patches.run_refused(Server(lambda *_: accepted).send) or ""
        for what in patches.REFUSED:
            self.assertIn(f"{what}: ", failure)


class PeerTest(unittest.TestCase):
    """The harness and the whitetext peer agree."""

    def test_the_peer_has_the_same_paths_and_documents(self) -> None:
        source = PEER_SOURCE.read_text(encoding="utf-8")
        for path in (patches.ANY, patches.JSON_PATCH_ONLY, patches.MERGE_PATCH_ONLY):
            self.assertIn(f'"{path}"', source)
        for name in ("DOCUMENT", "JSON_PATCH", "PATCHED", "MERGE_PATCH", "MERGED"):
            text = getattr(patches, name).decode()
            self.assertIn(f'const {name}: &str = r#"{text}"#;', source)
        self.assertIn(f"const LIMIT: usize = {patches.LIMIT};", source)

    def test_run_is_wired_into_the_harness(self) -> None:
        self.assertIn("patches.run(", (e2e.ROOT / "tests" / "e2e" / "e2e.py").read_text())


if __name__ == "__main__":
    unittest.main()
