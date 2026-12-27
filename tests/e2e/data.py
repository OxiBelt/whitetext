"""JSON (RFC 8259) and CBOR (RFC 8949) content scenarios of the Docker
end-to-end matrix, for the HTTP protocols whitetext has.

- `whitetext -> <suite>`: `whitetext-e2e data-client` stores a value in
  both formats on the suite's WebDAV server, which gives the files the
  right media types (`peer/nginx-dav.conf`, `peer/httpd.conf`), and reads
  it back.
- `whitetext -> whitetext`: `data-client` sends the value to
  `whitetext-e2e data-server` (`crates/whitetext-e2e/src/data.rs`), which
  answers JSON with CBOR and CBOR with JSON.
- `curl -> whitetext`: curl does the same with the content of `JSON` and
  `CBOR`, and sends the requests of `REFUSED`.

`e2e.py run` calls `run()` after the form scenarios.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable

PORT = 8095
HTTP = ("http1", "h2c", "http1-tls", "h2")
READY_TIMEOUT = 60

FROM_JSON = "/data/from-json"
FROM_CBOR = "/data/from-cbor"
JSON_TYPE = "application/json"
CBOR_TYPE = "application/cbor"

# A value with escapes, numbers of every kind, `null` and nested items, in
# JSON and in the preferred serialization of CBOR.
JSON = (
    rb'{"text":"\u00fc\ud83d\ude00",'
    rb'"numbers":[0,-1,1.5,18446744073709551615,1e300],'
    rb'"flags":[true,false,null],"nested":{"a":{"b":[]}}}'
)
CBOR = bytes.fromhex(
    "a4 6474657874 66c3bcf09f9880"
    "676e756d62657273 85 00 20 f93e00 1bffffffffffffffff fb7e37e43c8800759c"
    "65666c616773 83 f5 f4 f6 666e6573746564 a1 6161 a1 6162 80"
)
# The largest content that the data server reads.
LIMIT = 4096

WRITE_OUT = (
    "\n%{http_code}\n%{content_type}\n%header{accept}\n%header{accept-encoding}"
)


@dataclass(frozen=True)
class Answer:
    """A response as curl prints it with `WRITE_OUT`."""

    content: bytes
    status: str
    media_type: str
    accept: str
    accept_encoding: str


@dataclass(frozen=True)
class Refused:
    """A request that the data server refuses."""

    path: str
    fields: tuple[str, ...]
    content: bytes
    status: str
    accept: str = ""
    accept_encoding: str = ""


REFUSED = {
    "JSON sent as text": Refused(
        FROM_JSON, ("Content-Type: text/plain",), JSON, "415", accept=JSON_TYPE,
    ),
    "JSON sent as CBOR": Refused(
        FROM_CBOR, (f"Content-Type: {JSON_TYPE}",), JSON, "415", accept=CBOR_TYPE,
    ),
    "a content coding": Refused(
        FROM_JSON, (f"Content-Type: {JSON_TYPE}", "Content-Encoding: gzip"), JSON,
        "415", accept_encoding="identity",
    ),
    "a repeated member name": Refused(
        FROM_JSON, (f"Content-Type: {JSON_TYPE}",), b'{"a":1,"a":2}', "400",
    ),
    "truncated CBOR": Refused(
        FROM_CBOR, (f"Content-Type: {CBOR_TYPE}",), CBOR[:-1], "400",
    ),
    "repeated CBOR keys": Refused(
        FROM_CBOR, (f"Content-Type: {CBOR_TYPE}",), b"\xa2\x01\x00\x01\x00", "400",
    ),
    "content over the limit": Refused(
        FROM_JSON, (f"Content-Type: {JSON_TYPE}",), b" " * LIMIT + b"1", "413",
    ),
}


def split_answer(output: bytes) -> Answer:
    """Split curl's output into the content and the `WRITE_OUT` lines."""
    parts = output.rsplit(b"\n", 4)
    if len(parts) != 5:
        return Answer(output, "", "", "", "")
    return Answer(parts[0], *(part.decode("latin-1").strip() for part in parts[1:]))


def check_cbor(answer: Answer) -> str | None:
    """Check the data server's answer to `JSON`."""
    if (answer.status, answer.media_type) != ("200", CBOR_TYPE):
        return f"{answer.status} {answer.media_type!r}, expected 200 {CBOR_TYPE!r}"
    if answer.content != CBOR:
        return f"content {answer.content.hex()}, expected {CBOR.hex()}"
    return None


def check_json(answer: Answer) -> str | None:
    """Check the data server's answer to `CBOR`."""
    if (answer.status, answer.media_type) != ("200", JSON_TYPE):
        return f"{answer.status} {answer.media_type!r}, expected 200 {JSON_TYPE!r}"
    try:
        value = json.loads(answer.content)
    except ValueError as error:
        return f"content {answer.content!r}: {error}"
    # `repr` tells `1` from `1.0` and `True`, and has the members in order.
    if repr(value) != repr(json.loads(JSON)):
        return f"content {answer.content!r}, expected {JSON!r}"
    return None


def check_refused(refused: Refused, answer: Answer) -> str | None:
    """Check the data server's answer to a request it must refuse."""
    got = (answer.status, answer.accept, answer.accept_encoding)
    expected = (refused.status, refused.accept, refused.accept_encoding)
    if got != expected:
        return f"status, accept and accept-encoding {got}, expected {expected}"
    return None


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in HTTP:
            continue
        names += [
            f"whitetext -> {suite} ({protocol}, JSON and CBOR)",
            f"whitetext -> whitetext ({protocol}, JSON and CBOR)",
            f"curl -> whitetext ({protocol}, JSON to CBOR)",
            f"curl -> whitetext ({protocol}, CBOR to JSON)",
            f"curl -> whitetext ({protocol}, refused JSON and CBOR)",
        ]
    return names


def docker(*args: str, content: bytes = b"") -> subprocess.CompletedProcess:
    """Run docker with `content` as its input; its output as bytes."""
    return subprocess.run(
        ["docker", *args], check=False, capture_output=True, input=content,
    )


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
    """Run the JSON and CBOR scenarios of a suite; return the failures.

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

    def curl(spec: Any, url: str, *args: str, content: bytes = b"") -> Answer | str:
        """The answer to curl's request, or why there is none."""
        done = docker(
            "run", "--rm", "--interactive", *current.options,
            client_image, "--silent", "--show-error", "--max-time", "10",
            "--cacert", "/pki/ca.crt", *spec.curl_flags, "--output", "-", "--write-out", WRITE_OUT, *args, url,
            content=content,
        )
        if done.returncode != 0:
            error = done.stderr.decode("utf-8", "replace").strip()
            return f"curl exited with {done.returncode}: {error}"
        return split_answer(done.stdout)

    def post(
        spec: Any, url: str, fields: tuple[str, ...], content: bytes,
        check: Callable[[Answer], str | None],
    ) -> str | None:
        headers = [arg for field in fields for arg in ("--header", field)]
        answer = curl(spec, url, *headers, "--data-binary", "@-", content=content)
        return answer if isinstance(answer, str) else check(answer)

    def client(base: str, spec: Any, mode: str) -> str | None:
        done = docker(
            "run", "--rm", *current.options, image,
            "data-client", spec.capability, base, mode,
        )
        if done.returncode == 0:
            return None
        return (done.stdout + b" " + done.stderr).decode("utf-8", "replace").strip()

    for protocol in ports:
        if protocol not in HTTP:
            continue
        spec = protocols[protocol]
        names = scenario_names(suite, [protocol])
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        suite_base = f"{spec.scheme}://server:{ports[protocol]}"
        result(names[0], client(suite_base, spec, "store"))

        host = f"data-{protocol}"
        try:
            current.start_server(image, host, "data-server", spec.capability, str(PORT))
        except subprocess.CalledProcessError as error:
            for name in names[1:]:
                result(name, f"the data server did not start: {error}")
            continue
        base = f"{spec.scheme}://{host}:{PORT}"
        deadline = time.monotonic() + READY_TIMEOUT
        ready = curl(spec, f"{base}/")
        while isinstance(ready, str) and time.monotonic() < deadline:
            time.sleep(1)
            ready = curl(spec, f"{base}/")
        if isinstance(ready, str):
            for name in names[1:]:
                result(name, f"no answer from the data server within {READY_TIMEOUT} s: {ready}")
            continue
        result(names[1], client(base, spec, "convert"))
        json_field = (f"Content-Type: {JSON_TYPE}",)
        result(names[2], post(spec, base + FROM_JSON, json_field, JSON, check_cbor))
        cbor_field = (f"Content-Type: {CBOR_TYPE}",)
        result(names[3], post(spec, base + FROM_CBOR, cbor_field, CBOR, check_json))
        wrong = []
        for what, refused in REFUSED.items():
            failure = post(
                spec, base + refused.path, refused.fields, refused.content,
                lambda answer, refused=refused: check_refused(refused, answer),
            )
            if failure is not None:
                wrong.append(f"{what}: {failure}")
        result(names[4], "; ".join(wrong) or None)
    return failures
