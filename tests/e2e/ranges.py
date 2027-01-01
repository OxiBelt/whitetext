"""Byte range patch scenarios (draft-ietf-httpapi-patch-byterange-05) of the
Docker end-to-end matrix, for the HTTP protocols whitetext has.

- `whitetext -> whitetext`: `whitetext-e2e range-client`
  (`crates/whitetext-e2e/src/ranges.rs`) changes files of `whitetext-e2e
  dav-server` in every format, uploads some in segments, also after an
  interruption, and checks what the server refuses.
- `curl -> whitetext`: curl sends the patches of `CHANGES`, uploads a file
  in the segments of `UPLOAD`, and sends the requests of `REFUSED`, after
  which the file must be as before.
- `whitetext -> nginx` and `whitetext -> httpd`: neither takes byte range
  patches, so the client's upload in segments turns into a `PUT` under
  `/dav/`.

`e2e.py run` calls `run()` after the JSON patch scenarios.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable

import extensions
import patches

PORT = 8097
HTTP = ("http1", "h2c", "http1-tls", "h2")
READY_TIMEOUT = 60

MESSAGE = "message/byterange"
MULTIPART = "multipart/byteranges"
BINARY = "application/byteranges"
FORMATS = f"{MESSAGE}, {MULTIPART}, {BINARY}"
TRANSACTIONS = ("transaction=atomic", "transaction=persist")

FILE = "/file"
CONTENT = b"0123456789"

WRITE_OUT = (
    "\n%{http_code}\n%header{etag}\n%header{accept-patch}"
    "\n%header{preference-applied}\n%header{content-length}"
)


@dataclass(frozen=True)
class Answer:
    """A response as curl prints it with `WRITE_OUT`."""

    content: bytes
    status: str
    etag: str = ""
    accept_patch: str = ""
    applied: str = ""
    length: str = ""


@dataclass(frozen=True)
class Change:
    """A patch and the file it makes of `CONTENT`."""

    media_type: str
    content: bytes
    result: bytes


@dataclass(frozen=True)
class Refused:
    """A `PATCH` request that the server refuses."""

    media_type: str
    content: bytes
    status: str
    fields: tuple[str, ...] = ()
    accept_patch: str = ""
    path: str = FILE


def string(text: bytes) -> bytes:
    """`text` with its length before it, as `application/byteranges` has it
    (one byte is enough here)."""
    assert len(text) < 64
    return bytes([len(text)]) + text


def binary(name: bytes, value: bytes, data: bytes) -> bytes:
    """A part of `application/byteranges` with a known length."""
    return b"\x08" + string(string(name) + string(value)) + string(data)


CHANGES = {
    "a range": Change(
        MESSAGE, b"Content-Range: bytes 2-5/10\r\n\r\nabcd", b"01abcd6789",
    ),
    "an offset": Change(
        MESSAGE, b"Content-Offset: 8;complete-length=12\r\n\r\nabcd", b"01234567abcd",
    ),
    "a length": Change(MESSAGE, b"Content-Range: bytes */4\r\n\r\n", b"0123"),
    "two parts": Change(
        f"{MULTIPART}; boundary=b",
        b"--b\r\nContent-Range: bytes 0-1/12\r\n\r\nab\r\n"
        b"--b\r\nContent-Range: bytes 10-11/12\r\n\r\ncd\r\n--b--\r\n",
        b"ab23456789cd",
    ),
    "binary parts": Change(
        BINARY,
        binary(b"content-range", b"bytes 0-1/12", b"ab")
        # Its length is not known: chunks, the last one empty.
        + b"\x0a" + string(b"content-offset") + string(b"10") + b"\x00"
        + string(b"c") + string(b"d") + b"\x00",
        b"ab23456789cd",
    ),
}

# The segments of an upload of `UPLOADED`, the last one only its length.
UPLOADED = b"The uploaded file.\r\n"
UPLOAD = (
    b"Content-Range: bytes 0-7/20\r\nContent-Type: text/plain\r\n\r\n" + UPLOADED[:8],
    b"Content-Range: bytes 8-19/20\r\n\r\n" + UPLOADED[8:],
    b"Content-Range: bytes */20\r\n\r\n",
)

ONE = b"Content-Range: bytes 0-0/10\r\n\r\nx"

REFUSED = {
    "another media type": Refused(
        "application/json-patch+json", b"[]", "415", accept_patch=FORMATS,
    ),
    "a content coding": Refused(MESSAGE, ONE, "415", ("Content-Encoding: gzip",)),
    "no range": Refused(MESSAGE, b"Content-Type: text/plain\r\n\r\nx", "422"),
    "another unit": Refused(
        MESSAGE, b"Content-Range: lines 0-0/10\r\n\r\nx", "422",
    ),
    "too little data": Refused(
        MULTIPART + "; boundary=b",
        b"--b\r\nContent-Range: bytes 0-3/10\r\n\r\nab\r\n--b--\r\n", "400",
    ),
    "a gap": Refused(MESSAGE, b"Content-Offset: 11\r\n\r\nx", "409"),
    "another state": Refused(MESSAGE, ONE, "412", ('If-Match: "other"',)),
    "a new file": Refused(MESSAGE, ONE, "412", ("If-None-Match: *",)),
    "a collection": Refused(MESSAGE, ONE, "405", path="/"),
    "more than the quota": Refused(
        MESSAGE, b"Content-Range: bytes 0-0/1000000000\r\n\r\nx", "507",
    ),
}


def split_answer(output: bytes) -> Answer:
    """Split curl's output into the content and the `WRITE_OUT` lines."""
    parts = output.rsplit(b"\n", 5)
    if len(parts) != 6:
        return Answer(output, "")
    return Answer(parts[0], *(part.decode("latin-1").strip() for part in parts[1:]))


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol in HTTP:
            names += [
                f"whitetext -> {suite} ({protocol}, an upload in segments)",
                f"whitetext -> whitetext ({protocol}, byte range patches)",
                f"curl -> whitetext ({protocol}, byte range patches)",
                f"curl -> whitetext ({protocol}, an upload in segments)",
                f"curl -> whitetext ({protocol}, refused byte range patches)",
            ]
    return names


# Sends a request with the method, path, header fields and content.
Send = Callable[[str, str, tuple[str, ...], bytes], "Answer | str"]


def expect(answer: Answer | str, status: str, **fields: str) -> str | None:
    """What is wrong with an answer that must have `status` and `fields`."""
    if isinstance(answer, str):
        return answer
    got = {name: getattr(answer, name) for name in fields}
    if (answer.status, got) != (status, fields):
        return f"{answer.status} {got}, expected {status} {fields}"
    return None


def stored(send: Send, path: str, expected: bytes) -> str | None:
    """Check the content of a file."""
    answer = send("GET", path, (), b"")
    failure = expect(answer, "200")
    if failure is None and answer.content != expected:
        failure = f"{answer.content!r}, expected {expected!r}"
    return failure and f"GET {path}: {failure}"


def put(send: Send) -> str | None:
    """Make `CONTENT` the content of `FILE`."""
    answer = send("PUT", FILE, (), CONTENT)
    if not isinstance(answer, str) and answer.status == "201":
        return None
    failure = expect(answer, "204")
    return failure and f"PUT: {failure}"


def run_changes(send: Send) -> str | None:
    """Apply the patches of `CHANGES`, each to `CONTENT`."""
    for name, change in CHANGES.items():
        for transaction in TRANSACTIONS:
            fields = (f"Content-Type: {change.media_type}", f"Prefer: {transaction}")
            failure = put(send) or expect(
                send("PATCH", FILE, fields, change.content), "204", applied=transaction,
            ) or stored(send, FILE, change.result)
            if failure is not None:
                return f"{name}, {transaction}: {failure}"
    return None


def run_upload(send: Send) -> str | None:
    """Upload a file in segments (§6), then try to do it again."""
    path = "/upload"
    fields = (f"Content-Type: {MESSAGE}", f"Prefer: {TRANSACTIONS[1]}")
    first, rest, end = UPLOAD
    create = (*fields, "If-None-Match: *")
    failure = (
        expect(send("PATCH", path, create, first), "201")
        or expect(send("PATCH", path, create, first), "412")
    )
    if failure is not None:
        return f"the first segment: {failure}"
    head = send("HEAD", path, (), b"")
    failure = expect(head, "200", length="8")
    if failure is not None:
        return f"HEAD: {failure}"
    match = (*fields, f"If-Match: {head.etag}")
    failure = (
        expect(send("PATCH", path, match, rest), "204")
        or expect(send("PATCH", path, match, rest), "412")
        or expect(send("PATCH", path, fields, end), "204")
    )
    if failure is not None:
        return f"the rest: {failure}"
    return stored(send, path, UPLOADED)


def run_refused(send: Send) -> str | None:
    """Send the requests of `REFUSED`; the file must stay `CONTENT`."""
    failure = put(send) or expect(
        send("OPTIONS", FILE, (), b""), "200", accept_patch=FORMATS,
    )
    if failure is not None:
        return failure
    wrong = []
    for what, refused in REFUSED.items():
        for transaction in TRANSACTIONS:
            fields = (
                f"Content-Type: {refused.media_type}", f"Prefer: {transaction}",
                *refused.fields,
            )
            # What came before the interruption stays, if the client prefers.
            if what == "too little data" and transaction == TRANSACTIONS[1]:
                continue
            failure = expect(
                send("PATCH", refused.path, fields, refused.content),
                refused.status, accept_patch=refused.accept_patch,
            )
            if failure is not None:
                wrong.append(f"{what}, {transaction}: {failure}")
    failure = stored(send, FILE, CONTENT)
    if failure is not None:
        wrong.append(failure)
    return "; ".join(wrong) or None


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    client_image: str,
    log: Callable[[str], None],
) -> int:
    """Run the byte range patch scenarios of a suite; return the failures.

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
            args = ["--head"] if method == "HEAD" else []
            if method not in ("GET", "HEAD"):
                args = ["--request", method]
            args += [arg for field in fields for arg in ("--header", field)]
            if content:
                args += ["--data-binary", "@-"]
            done = patches.docker(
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

    def client(name: str, capability: str, collection: str, mode: str) -> None:
        done = patches.docker(
            "run", "--rm", *current.options, image,
            "range-client", capability, collection, mode,
        )
        output = (done.stdout + b" " + done.stderr).decode("utf-8", "replace").strip()
        result(name, None if done.returncode == 0 else output)

    for protocol, port in ports.items():
        if protocol not in HTTP:
            continue
        spec = protocols[protocol]
        names = scenario_names(suite, [protocol])
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue

        collection = f"{spec.scheme}://server:{port}{extensions.PEER_DAV_PATH}range-"
        client(names[0], spec.capability, collection, "whole")

        host = f"range-{protocol}"
        try:
            current.start_server(
                image, host, "dav-server", spec.capability, str(PORT),
                extensions.WHITETEXT_DAV_ROOT,
                options=("--tmpfs", extensions.WHITETEXT_DAV_TMPFS),
            )
        except subprocess.CalledProcessError as error:
            for name in names[1:]:
                result(name, f"the file server did not start: {error}")
            continue
        base = f"{spec.scheme}://{host}:{PORT}"
        send = curl(spec, base)
        deadline = time.monotonic() + READY_TIMEOUT
        ready = send("GET", "/", (), b"")
        while isinstance(ready, str) and time.monotonic() < deadline:
            time.sleep(1)
            ready = send("GET", "/", (), b"")
        if isinstance(ready, str):
            for name in names[1:]:
                result(name, f"no answer from the file server within {READY_TIMEOUT} s: {ready}")
            continue
        client(names[1], spec.capability, f"{base}/", "patch")
        result(names[2], run_changes(send))
        result(names[3], run_upload(send))
        result(names[4], run_refused(send))
    return failures
