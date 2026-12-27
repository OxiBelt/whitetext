"""Content coding scenarios of the Docker end-to-end matrix: `gzip`
(RFC 1952), `deflate` (RFC 1950, RFC 1951), `br` (RFC 7932), `zstd`
(RFC 8878, RFC 9659) and compression dictionaries (RFC 9842), over TCP
and TLS.

The suites' servers (`peer/nginx-compression.conf`, `peer/httpd.conf`)
and `whitetext-e2e compression-server`
(`crates/whitetext-e2e/src/compression.rs`) serve two versions of a text
(`peer/compression/`), `/compression/v1` and `/compression/v2`, in the
codings that they have, and the second as `dcb` or `dcz` to requests that
offer the first as their dictionary. The whitetext server also echoes the
content of a `POST` to `/compression/echo`, whatever its coding.

- `codings`: curl asks for each coding of the server and decodes it.
- `dictionary`: curl, which has neither `dcb` nor `dcz`, sends the fields of
  an offer and gets the content of `v2.<coding>.base64` from the suites'
  servers, and from whitetext content of its own encoders, of which Python
  decodes `dcz` if it has `compression.zstd` (3.14); and `v2` for another
  dictionary.
- `encoded requests`: curl posts content that Python's zlib encoded.
- `whitetext -> ...`: `whitetext-e2e compression-client` does all that, and
  decodes `dcb` and `dcz`, those of the whitetext server too.

`e2e.py run` calls `run()` after the cookie scenarios.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import importlib
import json
import subprocess
import time
import zlib
from pathlib import Path
from typing import Any, Callable

PORT = 8094
HTTP = ("http1", "h2c", "http1-tls", "h2")
READY_TIMEOUT = 60

FIRST = "/compression/v1"
SECOND = "/compression/v2"
ECHO = "/compression/echo"
CODING_FIELD = "x-coding"
MATCH = 'match="/compression/v*"'

TEXTS = Path(__file__).resolve().parent / "peer" / "compression"
FIRST_TEXT = (TEXTS / "v1.txt").read_bytes()
SECOND_TEXT = (TEXTS / "v2.txt").read_bytes()
HASH = hashlib.sha256(FIRST_TEXT).digest()
# The headers of the codings (RFC 9842 §4, §5).
HEADERS = {
    "dcb": b"\xffDCB" + HASH,
    "dcz": bytes.fromhex("5e2a4d1820000000") + HASH,
}
# The second text with the first as its dictionary, of the reference
# implementations.
DELTAS = {
    coding: base64.b64decode((TEXTS / f"v2.{coding}.base64").read_bytes())
    for coding in HEADERS
}

# The codings of the servers: nginx has no module for the others in its
# official image, and httpd none for `zstd` and `deflate`.
CODINGS = {
    "nginx": ("gzip",),
    "httpd": ("br", "gzip"),
    "whitetext": ("br", "zstd", "gzip", "deflate"),
}

WRITE_OUT = "%{stderr}%{http_code}\n%{size_download}\n%{header_json}"


def available(digest: bytes) -> str:
    """The `Available-Dictionary` value of a dictionary with this hash."""
    return f":{base64.b64encode(digest).decode()}:"


class Answer:
    """What curl got: the content, decoded if curl was asked to, and what
    it wrote with `WRITE_OUT`."""

    def __init__(self, content: bytes, written: str) -> None:
        status, size, fields = written.split("\n", 2)
        self.status = int(status)
        self.size = int(size)
        self.fields: dict[str, list[str]] = json.loads(fields)
        self.content = content

    def field(self, name: str) -> str:
        return ", ".join(self.fields.get(name, []))

    def varies(self, name: str) -> bool:
        names = [entry.strip().lower() for entry in self.field("vary").split(",")]
        return name in names


def check_coding(answer: Answer, coding: str) -> str | None:
    """Check the first version of the text, asked for in `coding`."""
    if answer.status != 200:
        return f"{coding}: status {answer.status}"
    got = answer.field("content-encoding")
    if got != ("" if coding == "identity" else coding):
        return f"{coding}: content-encoding {got!r}"
    if not answer.varies("accept-encoding"):
        return f"{coding}: vary {answer.field('vary')!r}"
    if answer.content != FIRST_TEXT:
        return f"{coding}: {len(answer.content)} other bytes"
    if (answer.size < len(FIRST_TEXT) // 2) != (coding != "identity"):
        return f"{coding}: {answer.size} bytes received"
    if answer.field("use-as-dictionary") != MATCH:
        return f"{coding}: use-as-dictionary {answer.field('use-as-dictionary')!r}"
    return None


def decode_dcz(content: bytes) -> bytes | None:
    """Decode `dcz` with Python's Zstandard; `None` before Python 3.14."""
    try:
        zstd = importlib.import_module("compression.zstd")
    except ModuleNotFoundError:
        return None
    dictionary = zstd.ZstdDict(FIRST_TEXT, is_raw=True)
    try:
        return zstd.decompress(content[len(HEADERS["dcz"]):], zstd_dict=dictionary)
    except zstd.ZstdError as error:
        raise ValueError(f"invalid dcz: {error}") from error


def check_dictionary(answer: Answer, coding: str | None, server: str) -> str | None:
    """Check the second version of the text from `server`, in a `coding` with
    the dictionary or without one."""
    if answer.status != 200:
        return f"status {answer.status}"
    got = answer.field("content-encoding")
    if got != (coding or ""):
        return f"content-encoding {got!r}, expected {coding}"
    if not (answer.varies("accept-encoding") and answer.varies("available-dictionary")):
        return f"vary {answer.field('vary')!r}"
    content = answer.content
    if coding is None:
        is_right = content == SECOND_TEXT
    elif server != "whitetext":
        is_right = content == DELTAS[coding]
    else:
        # The encoders of whitetext may find other matches than those of the
        # reference implementations.
        is_right = (
            content.startswith(HEADERS[coding])
            and len(content) < len(SECOND_TEXT) // 10
            and (coding != "dcz" or decode_dcz(content) in (None, SECOND_TEXT))
        )
    if not is_right:
        return f"{len(content)} other bytes, expected {coding}"
    return None


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in HTTP:
            continue
        names += [
            f"curl -> {suite} ({protocol}, codings)",
            f"curl -> {suite} ({protocol}, dictionary)",
            f"whitetext -> {suite} ({protocol}, codings and dictionary)",
            f"whitetext -> whitetext ({protocol}, codings and dictionary)",
            f"curl -> whitetext ({protocol}, codings)",
            f"curl -> whitetext ({protocol}, dictionary)",
            f"curl -> whitetext ({protocol}, encoded requests)",
        ]
    return names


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
    """Run the compression scenarios of a suite; return the failures.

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

    def curl(spec: Any, url: str, *args: str, data: bytes = b"") -> Answer:
        done = subprocess.run(
            ["docker", "run", "--rm", "-i", *current.options, client_image,
             "--silent", "--show-error", "--max-time", "10",
             "--cacert", "/pki/ca.crt", *spec.curl_flags,
             "--write-out", WRITE_OUT, *args, url],
            input=data, capture_output=True, check=False,
        )
        errors = done.stderr.decode("utf-8", "replace")
        if done.returncode != 0:
            raise RuntimeError(f"curl exited with {done.returncode}: {errors.strip()}")
        return Answer(done.stdout, errors)

    def codings(spec: Any, base: str, server: str) -> str | None:
        for coding in (*CODINGS[server], "identity"):
            answer = curl(spec, base + FIRST, "--compressed",
                          "--header", f"Accept-Encoding: {coding}")
            failure = check_coding(answer, coding)
            if failure is not None:
                return failure
        return None

    def dictionary(spec: Any, base: str, server: str) -> str | None:
        for digest, accept, coding in (
            (HASH, "dcb", "dcb"),
            (HASH, "dcz", "dcz"),
            (HASH, "dcb, dcz", "dcb"),
            (hashlib.sha256(b"other").digest(), "dcb, dcz", None),
            (HASH, "identity", None),
        ):
            answer = curl(spec, base + SECOND,
                          "--header", f"Accept-Encoding: {accept}",
                          "--header", f"Available-Dictionary: {available(digest)}")
            failure = check_dictionary(answer, coding, server)
            if failure is not None:
                return failure
        return None

    def requests(spec: Any, base: str) -> str | None:
        for coding, data, status in (
            ("gzip", gzip.compress(SECOND_TEXT), 200),
            ("deflate", zlib.compress(SECOND_TEXT, 9), 200),
            ("deflate, gzip", gzip.compress(zlib.compress(SECOND_TEXT)), 200),
            ("compress", b"\x1f\x9d\x90", 415),
        ):
            answer = curl(spec, base + ECHO, "--data-binary", "@-",
                          "--header", f"Content-Encoding: {coding}", data=data)
            if answer.status != status:
                return f"{coding}: status {answer.status}, expected {status}"
            if status == 200 and answer.content != SECOND_TEXT:
                return f"{coding}: {len(answer.content)} other bytes"
            if status == 415 and "gzip" not in answer.field("accept-encoding"):
                return f"{coding}: accept-encoding {answer.field('accept-encoding')!r}"
        return None

    def client(spec: Any, base: str, names: str) -> str | None:
        done = current.client(image, "compression-client", spec.capability, base, names)
        return None if done[0] == 0 else f"{done[1].strip()} {done[2].strip()}".strip()

    def check(name: str, scenario: Callable[..., str | None], *args: Any) -> None:
        try:
            result(name, scenario(*args))
        except (RuntimeError, ValueError) as error:
            result(name, str(error))

    for protocol in ports:
        if protocol not in HTTP:
            continue
        spec = protocols[protocol]
        names = scenario_names(suite, [protocol])
        suite_base = f"{spec.scheme}://server:{ports[protocol]}"
        check(names[0], codings, spec, suite_base, suite)
        check(names[1], dictionary, spec, suite_base, suite)
        if spec.capability not in capabilities:
            for name in names[2:]:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        check(names[2], client, spec, suite_base, ",".join(CODINGS[suite]))

        host = f"compression-{protocol}"
        base = f"{spec.scheme}://{host}:{PORT}"
        try:
            current.start_server(
                image, host, "compression-server", spec.capability, str(PORT)
            )
        except subprocess.CalledProcessError as error:
            for name in names[3:]:
                result(name, f"the compression server did not start: {error}")
            continue
        deadline = time.monotonic() + READY_TIMEOUT
        failure: str | None = "not tried"
        while failure is not None and time.monotonic() < deadline:
            try:
                curl(spec, base + FIRST)
                failure = None
            except RuntimeError as error:
                failure = str(error)
                time.sleep(1)
        if failure is not None:
            for name in names[3:]:
                result(name, "the compression server did not answer within "
                             f"{READY_TIMEOUT} s: {failure}")
            continue
        check(names[3], client, spec, base, ",".join((*CODINGS["whitetext"], "echo")))
        check(names[4], codings, spec, base, "whitetext")
        check(names[5], dictionary, spec, base, "whitetext")
        check(names[6], requests, spec, base)
    return failures
