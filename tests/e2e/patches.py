"""JSON Patch (RFC 6902) and JSON Merge Patch (RFC 7396) scenarios of the
Docker end-to-end matrix, for the HTTP protocols whitetext has.

- `whitetext -> whitetext`: `whitetext-e2e patch-client` changes the
  document of `whitetext-e2e patch-server`
  (`crates/whitetext-e2e/src/patches.rs`) with both formats, and checks
  what the server refuses.
- `curl -> whitetext`: curl sends the patches of `CHANGES` and the requests
  of `REFUSED`, after which the document must be as before.

nginx and httpd do not apply patches to JSON, so the suite's server takes
no part. `e2e.py run` calls `run()` after the JSON and CBOR scenarios.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable

PORT = 8096
HTTP = ("http1", "h2c", "http1-tls", "h2")
READY_TIMEOUT = 60

# The server's document, to change with either format or with only one.
ANY = "/document"
JSON_PATCH_ONLY = "/document/json-patch"
MERGE_PATCH_ONLY = "/document/merge-patch"

JSON_TYPE = "application/json"
JSON_PATCH_TYPE = "application/json-patch+json"
MERGE_PATCH_TYPE = "application/merge-patch+json"
BOTH_TYPES = f"{JSON_PATCH_TYPE}, {MERGE_PATCH_TYPE}"

# The document of RFC 7396 §3, and a member that a JSON Pointer has to
# escape; a JSON Patch with every operation, and the merge patch of
# RFC 7396 §3, with the documents they make of it.
DOCUMENT = (
    b'{"title":"Goodbye!","author":{"givenName":"John","familyName":"Doe"},'
    b'"tags":["example","sample"],"content":"This will be unchanged",'
    b'"a/b":{"m~n":1.50}}'
)
JSON_PATCH = (
    b'[{"op":"test","path":"/a~1b/m~0n","value":1.5},'
    b'{"op":"add","path":"/tags/1","value":"middle"},'
    b'{"op":"add","path":"/tags/-","value":null},'
    b'{"op":"remove","path":"/author/familyName"},'
    b'{"op":"replace","path":"/title","value":"Hello!"},'
    b'{"op":"copy","from":"/author","path":"/editor"},'
    b'{"op":"move","from":"/content","path":"/author/note"}]'
)
PATCHED = (
    b'{"title":"Hello!",'
    b'"author":{"givenName":"John","note":"This will be unchanged"},'
    b'"tags":["example","middle","sample",null],"a/b":{"m~n":1.50},'
    b'"editor":{"givenName":"John"}}'
)
MERGE_PATCH = (
    b'{"title":"Hello!","phoneNumber":"+01-123-456-7890",'
    b'"author":{"familyName":null},"tags":["example"]}'
)
MERGED = (
    b'{"title":"Hello!","author":{"givenName":"John"},"tags":["example"],'
    b'"content":"This will be unchanged","a/b":{"m~n":1.50},'
    b'"phoneNumber":"+01-123-456-7890"}'
)
# The largest content that the patch server reads.
LIMIT = 4096

WRITE_OUT = (
    "\n%{http_code}\n%{content_type}\n%header{accept-patch}"
    "\n%header{accept-encoding}"
)


@dataclass(frozen=True)
class Answer:
    """A response as curl prints it with `WRITE_OUT`."""

    content: bytes
    status: str
    media_type: str
    accept_patch: str
    accept_encoding: str


@dataclass(frozen=True)
class Change:
    """A patch and the document it makes of `DOCUMENT`."""

    media_type: str
    content: bytes
    result: bytes
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Refused:
    """A `PATCH` request that the patch server refuses."""

    path: str
    media_type: str
    content: bytes
    status: str
    fields: tuple[str, ...] = ()
    accept_patch: str = ""
    accept_encoding: str = ""


CHANGES = {
    "JSON Patch": Change(
        JSON_PATCH_TYPE, JSON_PATCH, PATCHED, (ANY, JSON_PATCH_ONLY),
    ),
    "JSON Merge Patch": Change(
        MERGE_PATCH_TYPE, MERGE_PATCH, MERGED, (ANY, MERGE_PATCH_ONLY),
    ),
}


def patch(*operations: dict[str, Any]) -> bytes:
    """A JSON Patch that changes the title before `operations`, so that a
    patch applied in part would show."""
    first = {"op": "replace", "path": "/title", "value": "changed"}
    return json.dumps([first, *operations], separators=(",", ":")).encode()


# A patch below `LIMIT` whose document would have 2^50 strings.
DOUBLING = patch(
    {"op": "add", "path": "/x", "value": ["xxxxxxxx"]},
    *[{"op": "copy", "from": "/x", "path": "/x/-"}] * 50,
)

REFUSED = {
    "plain JSON": Refused(
        ANY, JSON_TYPE, MERGE_PATCH, "415", accept_patch=BOTH_TYPES,
    ),
    "a merge patch for a JSON Patch": Refused(
        JSON_PATCH_ONLY, MERGE_PATCH_TYPE, MERGE_PATCH, "415",
        accept_patch=JSON_PATCH_TYPE,
    ),
    "a JSON Patch for a merge patch": Refused(
        MERGE_PATCH_ONLY, JSON_PATCH_TYPE, JSON_PATCH, "415",
        accept_patch=MERGE_PATCH_TYPE,
    ),
    "a content coding": Refused(
        ANY, JSON_PATCH_TYPE, JSON_PATCH, "415",
        ("Content-Encoding: gzip",), accept_encoding="identity",
    ),
    "truncated JSON": Refused(ANY, MERGE_PATCH_TYPE, MERGE_PATCH[:-1], "400"),
    "an operation without its value": Refused(
        ANY, JSON_PATCH_TYPE, patch({"op": "add", "path": "/a"}), "400",
    ),
    "a failed test": Refused(
        ANY, JSON_PATCH_TYPE,
        patch({"op": "test", "path": "/title", "value": "Goodbye!"}), "409",
    ),
    "a target that is missing": Refused(
        ANY, JSON_PATCH_TYPE, patch({"op": "remove", "path": "/tags/2"}), "409",
    ),
    "a patch made for another state": Refused(
        ANY, MERGE_PATCH_TYPE, MERGE_PATCH, "412", ('If-Match: "other"',),
    ),
    "removing the document": Refused(
        ANY, JSON_PATCH_TYPE, patch({"op": "remove", "path": ""}), "422",
    ),
    "copies that double": Refused(ANY, JSON_PATCH_TYPE, DOUBLING, "422"),
    "content over the limit": Refused(
        ANY, MERGE_PATCH_TYPE, b" " * LIMIT + b"1", "413",
    ),
}


def split_answer(output: bytes) -> Answer:
    """Split curl's output into the content and the `WRITE_OUT` lines."""
    parts = output.rsplit(b"\n", 4)
    if len(parts) != 5:
        return Answer(output, "", "", "", "")
    return Answer(parts[0], *(part.decode("latin-1").strip() for part in parts[1:]))


def check_document(expected: bytes, answer: Answer) -> str | None:
    """Check that an answer has the document `expected`."""
    if (answer.status, answer.media_type) != ("200", JSON_TYPE):
        return f"{answer.status} {answer.media_type!r}, expected 200 {JSON_TYPE!r}"
    try:
        value = json.loads(answer.content)
    except ValueError as error:
        return f"content {answer.content!r}: {error}"
    # `repr` tells `1` from `1.0` and `True`, and has the members in order.
    if repr(value) != repr(json.loads(expected)):
        return f"content {answer.content!r}, expected {expected!r}"
    return None


def check_stored(answer: Answer) -> str | None:
    """Check the answer to the `PUT` of a document."""
    return None if answer.status == "204" else f"PUT: {answer.status}, expected 204"


def check_options(answer: Answer) -> str | None:
    """Check the answer to `OPTIONS` (RFC 5789 §3.1)."""
    got = (answer.status, answer.accept_patch)
    if got != ("204", BOTH_TYPES):
        return f"OPTIONS: status and accept-patch {got}, expected {('204', BOTH_TYPES)}"
    return None


def check_refused(refused: Refused, answer: Answer) -> str | None:
    """Check the patch server's answer to a request it must refuse."""
    got = (answer.status, answer.accept_patch, answer.accept_encoding)
    expected = (refused.status, refused.accept_patch, refused.accept_encoding)
    if got != expected:
        return f"status, accept-patch and accept-encoding {got}, expected {expected}"
    return None


def scenario_names(protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in HTTP:
            continue
        names += [
            f"whitetext -> whitetext ({protocol}, JSON patches)",
            *(f"curl -> whitetext ({protocol}, {name})" for name in CHANGES),
            f"curl -> whitetext ({protocol}, refused JSON patches)",
        ]
    return names


def docker(*args: str, content: bytes = b"") -> subprocess.CompletedProcess:
    """Run docker with `content` as its input; its output as bytes."""
    return subprocess.run(
        ["docker", *args], check=False, capture_output=True, input=content,
    )


# Sends a request with the method, path, header fields and content.
Send = Callable[[str, str, tuple[str, ...], bytes], "Answer | str"]


def failure_of(
    answer: Answer | str, check: Callable[[Answer], str | None],
) -> str | None:
    """What is wrong with an answer, or why there is none."""
    return answer if isinstance(answer, str) else check(answer)


def store(send: Send) -> str | None:
    """Make `DOCUMENT` the server's document."""
    content_type = (f"Content-Type: {JSON_TYPE}",)
    return failure_of(send("PUT", ANY, content_type, DOCUMENT), check_stored)


def stored(send: Send, expected: bytes) -> str | None:
    """Check the server's document."""
    failure = failure_of(
        send("GET", ANY, (), b""), lambda answer: check_document(expected, answer),
    )
    return failure and f"GET: {failure}"


def run_change(send: Send, change: Change) -> str | None:
    """Apply a patch to `DOCUMENT` on every path that takes it."""
    for path in change.paths:
        answer = store(send) or failure_of(
            send("PATCH", path, (f"Content-Type: {change.media_type}",), change.content),
            lambda answer: check_document(change.result, answer),
        )
        failure = answer or stored(send, change.result)
        if failure is not None:
            return f"{path}: {failure}"
    return None


def run_refused(send: Send) -> str | None:
    """Send the requests of `REFUSED`; the document must stay `DOCUMENT`."""
    failure = store(send) or failure_of(send("OPTIONS", ANY, (), b""), check_options)
    if failure is not None:
        return failure
    wrong = []
    for what, refused in REFUSED.items():
        fields = (f"Content-Type: {refused.media_type}", *refused.fields)
        failure = failure_of(
            send("PATCH", refused.path, fields, refused.content),
            lambda answer, refused=refused: check_refused(refused, answer),
        )
        if failure is not None:
            wrong.append(f"{what}: {failure}")
    failure = stored(send, DOCUMENT)
    if failure is not None:
        wrong.append(failure)
    return "; ".join(wrong) or None


def run(
    current: Any,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    client_image: str,
    log: Callable[[str], None],
) -> int:
    """Run the JSON patch scenarios of a suite; return the failures.

    `current` is the run (`e2e.Run`), `ports` the suite's ports, `protocols`
    the harness's protocol table and `image` the `whitetext-e2e` image.
    """
    failures = 0

    def result(name: str, failure: str | None) -> None:
        nonlocal failures
        if failure is None:
            log(f"PASS {name}")
        else:
            log(f"FAIL {name}: {failure}")
            failures += 1

    def curl(spec: Any, base: str) -> Send:
        """A function that sends a request to `base` with curl."""
        def send(
            method: str, path: str, fields: tuple[str, ...], content: bytes,
        ) -> Answer | str:
            args = ["--request", method] if method != "GET" else []
            args += [arg for field in fields for arg in ("--header", field)]
            if content:
                args += ["--data-binary", "@-"]
            done = docker(
                "run", "--rm", "--interactive", *current.options,
                client_image, "--silent", "--show-error", "--max-time", "10",
                "--cacert", "/pki/ca.crt", *spec.curl_flags,
                "--output", "-", "--write-out", WRITE_OUT, *args, base + path,
                content=content,
            )
            if done.returncode != 0:
                error = done.stderr.decode("utf-8", "replace").strip()
                return f"{method}: curl exited with {done.returncode}: {error}"
            return split_answer(done.stdout)
        return send

    for protocol in ports:
        if protocol not in HTTP:
            continue
        spec = protocols[protocol]
        names = scenario_names([protocol])
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue

        host = f"patch-{protocol}"
        try:
            current.start_server(image, host, "patch-server", spec.capability, str(PORT))
        except subprocess.CalledProcessError as error:
            for name in names:
                result(name, f"the patch server did not start: {error}")
            continue
        base = f"{spec.scheme}://{host}:{PORT}"
        send = curl(spec, base)
        deadline = time.monotonic() + READY_TIMEOUT
        ready = send("GET", "/", (), b"")
        while isinstance(ready, str) and time.monotonic() < deadline:
            time.sleep(1)
            ready = send("GET", "/", (), b"")
        if isinstance(ready, str):
            for name in names:
                result(name, f"no answer from the patch server within {READY_TIMEOUT} s: {ready}")
            continue
        done = docker(
            "run", "--rm", *current.options, image,
            "patch-client", spec.capability, base,
        )
        output = (done.stdout + b" " + done.stderr).decode("utf-8", "replace").strip()
        result(names[0], None if done.returncode == 0 else output)
        for name, change in zip(names[1:], CHANGES.values()):
            result(name, run_change(send, change))
        result(names[-1], run_refused(send))
    return failures
