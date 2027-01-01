"""Internet-Draft scenarios of the Docker end-to-end matrix: resumable
uploads (draft-ietf-httpbis-resumable-upload-16), `Unencoded-Digest`
(draft-ietf-httpbis-unencoded-digest-05), `No-Vary-Search`
(draft-ietf-httpbis-no-vary-search-11), 419 (Purpose Declined,
draft-ietf-httpbis-pre-denied-01), the problem types of digest fields
(draft-ietf-httpapi-digest-fields-problem-types-06) and `Idempotency-Key`
(draft-ietf-httpapi-idempotency-key-header-09), over TCP and TLS:

- `whitetext -> whitetext`: `whitetext-e2e drafts-client ... all` against
  `whitetext-e2e drafts-server` (`crates/whitetext-e2e/src/drafts.rs`),
  reachable as `whitetext-drafts-<protocol>` on `PORT`: optimistic and careful
  uploads of 256 KiB, a prefetch declined with 419, `Unencoded-Digest` in
  both directions, digests that the server refuses, a cache serving an
  equivalent URI, and an order that is placed once although the client gives
  up its first tries;
- `curl -> whitetext`: curl requests to the same server, one scenario per
  entry of `CURL_CHECKS`; the upload creation must show the 104 (Upload
  Resumption Supported) response with the upload resource;
- `whitetext -> <suite> -> whitetext` and `curl -> <suite> -> whitetext`
  (HTTP/1.1): the same uploads and orders through the suite's reverse proxy on
  `SUITE_PROXY_PORT` (`peer/nginx.conf`, `peer/httpd.conf`): httpd passes
  the 104 response on, nginx hides the interop version so that none is
  sent (`PROXY_INTERIM`); the uploads must complete either way. curl also
  gets the answer to a wrong digest through the proxy.

`e2e.py run` calls `run()` after the authentication scenarios.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import time
from typing import Any, Callable

from semantics import WRITE_OUT, CurlCheck, check_curl, parse_curl

# The body of the plain resources, the same as the other scenarios'.
BODY = "whitetext-e2e\n"
# The drafts server's port, and the suites' reverse proxy to the HTTP/1.1
# one.
PORT = 8092
SUITE_PROXY_PORT = 8084
# The HTTP protocols, which run the scenarios.
HTTP = ("http1", "h2c", "http1-tls", "h2")
# How long the drafts server may take to answer, in seconds.
READY_TIMEOUT = 60


def host(protocol: str) -> str:
    """The network alias of the drafts server of `protocol`."""
    return f"whitetext-drafts-{protocol}"


def checksum(data: bytes) -> int:
    """The checksum of `/files` (`drafts.rs`): the byte sum modulo 2^32."""
    return sum(data) % (1 << 32)


def files_answer(data: str) -> str:
    raw = data.encode()
    return f"{len(raw)} bytes {checksum(raw)}\n"


def sha256(data: str) -> str:
    """A Structured Field Byte Sequence of the SHA-256 of `data`."""
    return ":" + base64.b64encode(hashlib.sha256(data.encode()).digest()).decode() + ":"


def problem(name: str, title: str, member: str, entry: dict[str, str]) -> str:
    """The problem details of a problem type of digest fields."""
    return json.dumps({
        "type": f"https://iana.org/assignments/http-problem-types#digest-{name}",
        "status": 400,
        "title": title,
        member: [entry],
    }, separators=(",", ":"))


def problem_check(name: str, field: str, body: str, want: str | None = None) -> CurlCheck:
    """A request with BODY and `field` that must get the problem `body`, and
    in the `Want-*` field `want` the supported algorithms."""
    fields = [("content-type", "application/problem+json")]
    if want is not None:
        fields.append((want, "sha-512=10, sha-256=10, md5=0"))
    return CurlCheck(
        f"digest {name}", "/problems", ("--header", field, "--data-binary", BODY),
        400, body, tuple(fields),
    )


MISMATCHED = problem_check(
    "mismatched", f"Repr-Digest: sha-256={sha256('other')}",
    problem("mismatched-values", "Mismatched digest values", "mismatched_digests", {
        "algorithm": "sha-256", "provided_digest": sha256("other"), "header": "Repr-Digest",
    }),
)

UPLOAD_FIELDS = (
    "--header", "Upload-Complete: ?1", "--header", "Upload-Draft-Interop-Version: 11",
    "--data-binary", BODY,
)

# The documentation that the refusals of `/orders` link to
# (`crates/whitetext-e2e/src/idempotency.rs`).
ORDER_DOCUMENTATION = "https://api.example.com/docs/idempotency"


def order_checks(way: str, key: str) -> tuple[CurlCheck, ...]:
    """The checks of `/orders`, in order: each works on what those before it
    left behind. `way` and the UUID `key` keep the orders of the server's
    clients apart."""
    order = f"order {way}"

    def check(
        name: str, field: str | None, status: int, content: str = order, account: str = "curl",
    ) -> CurlCheck:
        args = ("--data-binary", content, "--header", f"X-Account: {account}")
        if field is not None:
            args += ("--header", f"Idempotency-Key: {field}")
        name = f"idempotency-key {name}"
        if status == 201:
            return CurlCheck(
                name, "/orders", args, status, f"order 1 of {content} for {account}\n",
            )
        return CurlCheck(
            name, "/orders", args, status,
            fields=(("content-type", "application/problem+json"),
                    ("link", f'<{ORDER_DOCUMENTATION}>; rel="describedby"')),
            contains=('"title":"Idempotency-Key is ', f'"type":"{ORDER_DOCUMENTATION}"'),
        )

    return (
        check("missing", None, 400),
        check("without quotes", key, 400),
        check("not a UUID", '"order-1"', 400),
        check("first", f'"{key}"', 201),
        check("retry", f'"{key}"', 201),
        check("reused", f'"{key}"', 422, content=f"another {way}"),
        check("of another client", f'"{key}"', 201, account="other"),
    )


# Each curl check with the texts its whole output (interim responses
# included, lowercase) must contain.
CURL_CHECKS: tuple[tuple[CurlCheck, tuple[str, ...]], ...] = (
    (CurlCheck(
        "upload", "/files", UPLOAD_FIELDS, 201, files_answer(BODY),
        (("upload-complete", "?1"),),
    ), (" 104", "location: /uploads/", "upload-draft-interop-version: 11")),
    (CurlCheck(
        "upload without interop version", "/files",
        ("--header", "Upload-Complete: ?1", "--data-binary", BODY), 201, files_answer(BODY),
        absent=("upload-complete",),
    ), ()),
    (CurlCheck(
        "upload creation", "/files",
        ("--header", "Upload-Complete: ?0", "--header", "Upload-Length: 14",
         "--data-binary", BODY[:4]),
        201, "", (("upload-complete", "?0"), ("location", "/uploads/"), ("upload-offset", "4")),
    ), ()),
    (CurlCheck(
        "upload limits", "/files", ("--request", "OPTIONS"), 204, "",
        (("upload-limit", "max-size="),),
    ), ()),
    (CurlCheck(
        "upload resource unknown", "/uploads/" + "0" * 32, ("--head",), 404,
        fields=(("cache-control", "no-store"),),
    ), ()),
    (CurlCheck(
        "prefetch", "/", ("--header", "Sec-Purpose: prefetch;prerender"), 419, "",
        (("cache-control", "no-store"),),
    ), ()),
    (CurlCheck("not a prefetch", "/", ("--header", "Sec-Purpose: preview"), 200, BODY), ()),
    (CurlCheck(
        "unencoded-digest", "/digest", ("--header", "Want-Unencoded-Digest: sha-256=5"),
        200, BODY, (("unencoded-digest", f"sha-256={sha256(BODY)}"),),
    ), ()),
    (CurlCheck(
        "digest intact", "/problems",
        ("--header", f"Content-Digest: sha-256={sha256(BODY)}", "--data-binary", BODY),
        200, "intact\n",
    ), ()),
    (MISMATCHED, ()),
    (problem_check(
        "invalid", f"Content-Digest: sha-512={sha256(BODY)}",
        problem("invalid-values", "Invalid digest values", "invalid_digests", {
            "algorithm": "sha-512", "header": "Content-Digest",
            "reason": "digest value is not 64 bytes long",
        }),
    ), ()),
    (problem_check(
        "unsupported", "Unencoded-Digest: md5=:Uwq9xB4MJtDTknVOSEE1WA==:",
        problem("unsupported-algorithms", "Unsupported hashing algorithms",
                "unsupported_algorithms", {"algorithm": "md5", "header": "Unencoded-Digest"}),
        "want-unencoded-digest",
    ), ()),
    (problem_check(
        "preference unsupported", "Want-Repr-Digest: md5=10",
        problem("unsupported-algorithms", "Unsupported hashing algorithms",
                "unsupported_algorithms", {"algorithm": "md5", "header": "Want-Repr-Digest"}),
        "want-repr-digest",
    ), ()),
    (CurlCheck(
        "no-vary-search", "/search?q=e2e&utm=x", (), 200, None,
        (("no-vary-search", 'params=("utm")'), ("cache-control", "max-age=60")),
    ), ()),
    *((check, ()) for check in order_checks("direct", "8e03978e-40d5-43e8-bc93-6894a57f9324")),
)

# The checks through the suites' reverse proxy, with whether a 104 response
# is on the way.
PROXY_CURL_CHECKS: tuple[tuple[CurlCheck, bool], ...] = (
    (CurlCheck("upload", "/files", UPLOAD_FIELDS, 201, files_answer(BODY)), True),
    (MISMATCHED, False),
    *(
        (check, False)
        for check in order_checks("proxied", "5d0b2ab0-9f3c-4a49-8a1c-3f4f6b1f0c7e")
    ),
)
# The checks of the whitetext client that run through the proxy too.
PROXY_CLIENT_CHECKS = ("upload", "idempotency")
# The texts each suite's proxy passes on from the 104 response: httpd
# forwards interim responses; nginx forwards none but 100 and 103, so it
# hides the interop version and the server sends no 104 (`peer/nginx.conf`).
PROXY_INTERIM: dict[str, tuple[str, ...]] = {
    "nginx": (),
    "httpd": (" 104", "location: /uploads/", "upload-draft-interop-version: 11"),
}


def check_interim(output: str, texts: tuple[str, ...]) -> str | None:
    """Whether curl's whole output has each of `texts`; the failure, or
    None."""
    lowered = output.lower()
    for text in texts:
        if text not in lowered:
            return f"the output lacks {text!r}"
    return None


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in HTTP:
            continue
        names.append(f"whitetext -> whitetext ({protocol}, drafts)")
        names.extend(
            f"curl -> whitetext ({protocol}, {check.name})" for check, _ in CURL_CHECKS
        )
        if protocol == "http1":
            names.extend(
                f"whitetext -> {suite} -> whitetext (http1, {checks})"
                for checks in PROXY_CLIENT_CHECKS
            )
            names.extend(
                f"curl -> {suite} -> whitetext (http1, {check.name})"
                for check, _ in PROXY_CURL_CHECKS
            )
    return names


def docker(*args: str) -> subprocess.CompletedProcess:
    """Run docker; its output as text with CRLF kept."""
    done = subprocess.run(["docker", *args], check=False, capture_output=True)
    done.stdout = done.stdout.decode("utf-8", "replace")
    done.stderr = done.stderr.decode("utf-8", "replace")
    return done


def client_failure(done: subprocess.CompletedProcess) -> str | None:
    if done.returncode == 0:
        return None
    return f"{done.stdout.strip()} {done.stderr.strip()}".strip()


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
    """Run the Internet-Draft scenarios of a suite; return the failures.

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

    def curl(spec: Any, base: str, path: str, *args: str) -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", *current.options, client_image,
            "--silent", "--show-error", "--max-time", "20",
            "--cacert", "/pki/ca.crt", *spec.curl_flags,
            "--include", "--write-out", WRITE_OUT, *args, f"{base}{path}",
        )

    def curl_check(
        spec: Any, base: str, name: str, check: CurlCheck, interim: tuple[str, ...]
    ) -> None:
        done = curl(spec, base, check.path, *check.args)
        if done.returncode != 0:
            result(name, f"curl exited with {done.returncode}: {done.stderr.strip()}")
            return
        result(name, check_curl(check, parse_curl(done.stdout))
               or check_interim(done.stdout, interim))

    for protocol in ports:
        spec = protocols[protocol]
        if protocol not in HTTP:
            continue
        names = iter(scenario_names(suite, [protocol]))
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        alias = host(protocol)
        base = f"{spec.scheme}://{alias}:{PORT}"
        failure = start(current, image, alias, spec, base, curl)
        if failure is not None:
            for name in names:
                result(name, failure)
            continue
        client = docker(
            "run", "--rm", *current.options, image,
            "drafts-client", spec.capability, base, "all",
        )
        result(next(names), client_failure(client))
        for check, interim in CURL_CHECKS:
            curl_check(spec, base, next(names), check, interim)
        if protocol != "http1":
            continue
        # Through the suite's reverse proxy, which speaks HTTP/1.1 to this
        # server.
        proxied = f"http://server:{SUITE_PROXY_PORT}"
        for checks in PROXY_CLIENT_CHECKS:
            client = docker(
                "run", "--rm", *current.options, image,
                "drafts-client", spec.capability, proxied, checks,
            )
            result(next(names), client_failure(client))
        for check, interim in PROXY_CURL_CHECKS:
            texts = PROXY_INTERIM[suite] if interim else ()
            curl_check(spec, proxied, next(names), check, texts)
    return failures


def start(
    current: Any, image: str, alias: str, spec: Any, base: str,
    curl: Callable[..., subprocess.CompletedProcess],
) -> str | None:
    """Start the drafts server as `alias` and wait until it answers; the
    failure, or None."""
    try:
        current.start_server(image, alias, "drafts-server", spec.capability, str(PORT))
    except subprocess.CalledProcessError as error:
        return f"the drafts server did not start: {error}"
    deadline = time.monotonic() + READY_TIMEOUT
    ready = curl(spec, base, "/")
    while ready.returncode != 0 and time.monotonic() < deadline:
        time.sleep(1)
        ready = curl(spec, base, "/")
    if ready.returncode != 0:
        return (f"the drafts server did not answer within {READY_TIMEOUT} s: "
                f"{ready.stderr.strip()}")
    return None
