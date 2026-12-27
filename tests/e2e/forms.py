"""Form and `multipart` scenarios of the Docker end-to-end matrix
(RFC 7578, RFC 2046), for the cleartext protocols whitetext has.

`whitetext-e2e form-server` (`crates/whitetext-e2e/src/forms.rs`) answers
a form sent to `/forms/echo` with a line per field: its name, file name
(`-` without one), media type and content, escaped, or the length and the
sum of the bytes of long content. `/forms/small` takes small forms only.

- `curl -> whitetext`: curl sends the forms of `CURL_FORMS`, a file of
  several megabytes, which makes it wait for 100 (Continue), and content
  that must be refused.
- `whitetext -> <suite>`: `whitetext-e2e form-client` reads two ranges of
  `/e2e.txt` from a `multipart/byteranges` response. httpd also reads a
  form of the client with `mod_lua` (`peer/forms.lua`).
- `whitetext -> whitetext`: forms in memory and streamed, refusals, and a
  `multipart/alternative` response.

`e2e.py run` calls `run()` after the cookie scenarios.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable

PORT = 8093
CLEARTEXT = ("http1", "h2c")
READY_TIMEOUT = 60

ECHO = "/forms/echo"
SMALL = "/forms/small"


@dataclass(frozen=True)
class CurlForm:
    """What curl sends and the lines the whitetext server answers."""

    name: str
    args: tuple[str, ...]
    lines: tuple[str, ...]


CURL_FORMS = (
    CurlForm(
        "fields and a file",
        (
            "--form", "user=Zo\u00eb",
            "--form", "empty=",
            "--form", "page=1<p>;type=text/html;filename=p 1.html",
        ),
        (
            r"user|-|text/plain|Zo\xc3\xab",
            "empty|-|text/plain|",
            "page|p 1.html|text/html|1<p>",
        ),
    ),
    # Without `type`, curl sends no media type here: `text/plain` is the
    # default (RFC 7578 §4.4). It writes a quote as %22 like browsers, or as
    # \" with --form-escape.
    CurlForm(
        "quoted names",
        ("--form", 'a"b=1;filename="c\\"d"'),
        ("a%22b|c%22d|text/plain|1",),
    ),
    CurlForm(
        "escaped names",
        ("--form-escape", "--form", 'a"b=1;filename="c\\"d"'),
        (r'a\"b|c\"d|text/plain|1',),
    ),
    # Deprecated, and still to be read (RFC 7578 §4.3, §4.7).
    CurlForm(
        "nested files",
        (
            "--form", "files=(;type=multipart/mixed",
            "--form", "=one;filename=1.txt;type=text/plain",
            "--form", "=two;filename=2.bin;type=application/octet-stream",
            "--form", "=)",
            "--form", "last=x",
        ),
        (
            "files|1.txt|text/plain|one",
            "files|2.bin|application/octet-stream|two",
            "last|-|text/plain|x",
        ),
    ),
    CurlForm(
        "transfer encodings",
        (
            "--form", "q=1 = \u20ac;encoder=quoted-printable",
            "--form", "b=1 = \u20ac;encoder=base64",
            "--form", "n=plain;encoder=7bit",
        ),
        (
            r"q|-|text/plain|1 = \xe2\x82\xac",
            r"b|-|text/plain|1 = \xe2\x82\xac",
            "n|-|text/plain|plain",
        ),
    ),
)

LARGE = b"\r\n--\x00\xff\r" * 400_000
LARGE_LINE = (
    f"file|large.bin|image/png|{len(LARGE)} bytes, sum {sum(LARGE)}"
)

# curl's arguments, and the status that /forms/small must answer with.
REFUSED = (
    (("--data", "a=1"), "415"),
    (("--form", "a=" + "a" * 1000), "413"),
    (
        ("--header", "Content-Type: multipart/form-data; boundary=b",
         "--data-binary", "--b\r\n\r\n\r\n--b--"),
        "400",
    ),
)


def check_lines(output: str, lines: tuple[str, ...]) -> str | None:
    """Check the answer of the whitetext server to a form."""
    expected = "".join(f"{line}\n" for line in lines)
    if output == expected:
        return None
    return f"{output!r}, expected {expected!r}"


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in CLEARTEXT:
            continue
        names += [
            f"whitetext -> {suite} ({protocol}, multipart)",
            f"whitetext -> whitetext ({protocol}, forms)",
            *(f"curl -> whitetext ({protocol}, form: {form.name})" for form in CURL_FORMS),
            f"curl -> whitetext ({protocol}, form: large file)",
            f"curl -> whitetext ({protocol}, form: refusals)",
        ]
    return names


def docker(*args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    """Run docker; its output as text with CRLF kept."""
    done = subprocess.run(
        ["docker", *args], check=False, capture_output=True, input=stdin,
    )
    done.stdout = done.stdout.decode("utf-8", "replace")
    done.stderr = done.stderr.decode("utf-8", "replace")
    return done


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
    """Run the form scenarios of a suite; return the failures.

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

    def curl(spec: Any, *args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", "--interactive", "--network", current.network, client_image,
            "--silent", "--show-error", "--max-time", "30", *spec.curl_flags,
            *args, stdin=stdin,
        )

    def client(base: str, spec: Any, server: str) -> str | None:
        done = docker(
            "run", "--rm", "--network", current.network, image,
            "form-client", spec.capability, base, server,
        )
        if done.returncode == 0:
            return None
        return f"{done.stdout.strip()} {done.stderr.strip()}".strip()

    def form(
        spec: Any, url: str, args: tuple[str, ...], lines: tuple[str, ...],
    ) -> str | None:
        done = curl(spec, *args, url)
        if done.returncode != 0:
            return f"curl exited with {done.returncode}: {done.stderr.strip()}"
        return check_lines(done.stdout, lines)

    def large_file(protocol: str, spec: Any, base: str) -> str | None:
        """A large form is asked for with 100 (Continue) and, where it is
        too large, refused before curl sends any of it. curl waits for
        that over HTTP/1.1 only."""
        sent = ("--form", "file=@-;filename=large.bin;type=image/png")
        done = curl(spec, "--dump-header", "/dev/stderr", *sent, f"{base}{ECHO}",
                    stdin=LARGE)
        if done.returncode != 0:
            return f"curl exited with {done.returncode}: {done.stderr.strip()}"
        if protocol == "http1" and "HTTP/1.1 100 Continue" not in done.stderr:
            return f"no 100 (Continue): {done.stderr!r}"
        failure = check_lines(done.stdout, (LARGE_LINE,))
        if failure is not None:
            return failure
        done = curl(spec, "--output", "/dev/null", "--write-out",
                    "%{http_code} %{size_upload}", *sent, f"{base}{SMALL}", stdin=LARGE)
        status, _, uploaded = done.stdout.partition(" ")
        if status != "413" or (protocol == "http1" and uploaded != "0"):
            return (f"too large: {done.stdout!r} (curl {done.returncode}: "
                    f"{done.stderr.strip()}), expected 413 without an upload")
        return None

    def refusals(spec: Any, url: str) -> str | None:
        for args, status in REFUSED:
            done = curl(
                spec, "--output", "/dev/null", "--write-out", "%{http_code}", *args, url,
            )
            if done.returncode != 0 or done.stdout != status:
                return (
                    f"{args[0]} {args[1][:40]}: {done.stdout} (curl {done.returncode}: "
                    f"{done.stderr.strip()}), expected {status}"
                )
        return None

    for protocol in ports:
        if protocol not in CLEARTEXT:
            continue
        spec = protocols[protocol]
        names = scenario_names(suite, [protocol])
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        suite_base = f"{spec.scheme}://server:{ports[protocol]}"
        result(names[0], client(suite_base, spec, suite))

        host = f"forms-{protocol}"
        try:
            current.start_server(image, host, "form-server", spec.capability, str(PORT))
        except subprocess.CalledProcessError as error:
            for name in names[1:]:
                result(name, f"the form server did not start: {error}")
            continue
        base = f"{spec.scheme}://{host}:{PORT}"
        deadline = time.monotonic() + READY_TIMEOUT
        ready = curl(spec, f"{base}/")
        while ready.returncode != 0 and time.monotonic() < deadline:
            time.sleep(1)
            ready = curl(spec, f"{base}/")
        if ready.returncode != 0:
            for name in names[1:]:
                result(name, "the form server did not answer within "
                             f"{READY_TIMEOUT} s: {ready.stderr.strip()}")
            continue
        result(names[1], client(base, spec, "whitetext"))
        for name, sent in zip(names[2:], CURL_FORMS):
            result(name, form(spec, f"{base}{ECHO}", sent.args, sent.lines))
        result(names[-2], large_file(protocol, spec, base))
        result(names[-1], refusals(spec, f"{base}{SMALL}"))
    return failures
