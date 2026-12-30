"""Transport security scenarios of the Docker end-to-end matrix: HTTP
Strict Transport Security (RFC 6797), credentials in cleartext (RFC 10095)
and Client Hints (RFC 8942), for the protocols over TLS and the same HTTP
versions in cleartext:

- `whitetext -> whitetext`: `whitetext-e2e strict-client` against
  `whitetext-e2e strict-server` (`crates/whitetext-e2e/src/strict.rs`),
  reachable as `strict-<protocol>` on ports 80 and 443: the client learns
  the policy, keeps it in a file, and then asks over TLS at once; it sends no
  token in cleartext, and one that is sent anyway is refused and revoked;
  and it sends a hint once the server asked for it, until it is told to
  forget who asked;
- `curl -> whitetext`: curl requests to the same server, one scenario per
  entry of `CURL_CHECKS`, and curl's own HSTS store (`HSTS`);
- `whitetext -> <suite>`: `whitetext-e2e hsts-client` against `/hsts` of
  the suite's server (`peer/nginx.conf`, `peer/httpd.conf`), which has the
  field over TLS and, although it should not, in cleartext; and
  `whitetext-e2e hint-client` against `/client-hints`, which asks for a hint
  over both and says which one it got.

`e2e.py run` calls `run()` after the Internet-Draft scenarios.
"""

from __future__ import annotations

import subprocess
import time
from typing import Any, Callable

from drafts import client_failure, docker
from semantics import WRITE_OUT, CurlCheck, check_curl, parse_curl

# The body of the plain resources, the same as the other scenarios'.
BODY = "whitetext-e2e\n"
# The ports of the strict server: those that `http` and `https` URIs without
# a port mean, since an upgrade changes only the port 80 (RFC 6797 §8.3).
PORT = 80
TLS_PORT = 443
# The protocols that run the scenarios, with the one of the suite's
# cleartext port.
PROTOCOLS = {"http1-tls": "http1", "h2": "h2c"}
# Where the whitetext client keeps its hosts: a tmpfs, since the image is
# read-only to its user.
HSTS_DIR = "/hsts"
# How long the strict server may take to answer, in seconds.
READY_TIMEOUT = 60

# What the whitetext server tells a client that sent credentials in cleartext
# (`crates/whitetext/src/server/credentials.rs`).
REFUSAL = "Credentials were sent over an insecure channel. Use https.\n"
POLICY = "max-age=3600; includeSubDomains"


def host(protocol: str) -> str:
    """The network alias of the strict server of `protocol`."""
    return f"strict-{protocol}"


def refused(name: str, path: str, *args: str) -> tuple[str, CurlCheck]:
    """A cleartext request with credentials."""
    return ("http", CurlCheck(
        name, path, args, 403, REFUSAL, (("cache-control", "no-store"),),
        absent=("location", "strict-transport-security"),
    ))


# Each curl check with the scheme of its request. The order counts: a token
# is good until it was sent in cleartext.
CURL_CHECKS: tuple[tuple[str, CurlCheck], ...] = (
    ("https", CurlCheck(
        "policy", "/", (), 200, BODY, (("strict-transport-security", POLICY),),
    )),
    ("http", CurlCheck(
        "redirect", "/a?b=c", (), 308, "", (("location", "https://"),),
        absent=("strict-transport-security",),
    )),
    ("http", CurlCheck("redirect followed", "/a?b=c", ("--location",), 200, BODY, redirects=1)),
    ("https", CurlCheck("good token", "/api", ("--oauth2-bearer", "valid-curl"), 200, BODY)),
    refused("exposed token", "/api", "--oauth2-bearer", "valid-curl"),
    ("https", CurlCheck("revoked token", "/api", ("--oauth2-bearer", "valid-curl"), 401)),
    refused("unknown token", "/api", "--oauth2-bearer", "other"),
    refused("cookie", "/", "--cookie", "sid=1"),
    refused("API key", "/", "--header", "X-Api-Key: 0a1b2c"),
    refused("token in the query", "/?access_token=valid-query"),
)
# The scenario of curl's HSTS store: two requests for an `http` URI in one
# run, the first one redirected, the second over TLS at once.
HSTS = "hsts"
# The scenario of the suite's server that asks for a Client Hint.
HINTS = "client hints"


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in PROTOCOLS:
            continue
        names.append(f"whitetext -> whitetext ({protocol}, transport security)")
        names.extend(
            f"curl -> whitetext ({protocol}, {check.name})" for _, check in CURL_CHECKS
        )
        names.append(f"curl -> whitetext ({protocol}, {HSTS})")
        names.append(f"whitetext -> {suite} ({protocol}, {HSTS})")
        names.append(f"whitetext -> {suite} ({protocol}, {HINTS})")
    return names


def check_hsts(output: str, alias: str) -> str | None:
    """Check curl's `%{url_effective} %{num_redirects}` lines of the `HSTS`
    scenario; the failure, or None."""
    expected = [f"https://{alias}/ 1", f"https://{alias}/ 0"]
    lines = output.split("\n")[:-1]
    return None if lines == expected else f"{lines}, expected {expected}"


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
    """Run the transport security scenarios of a suite; return the failures.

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

    def curl(spec: Any, *args: str) -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", *current.options, client_image,
            "--silent", "--show-error", "--max-time", "20",
            "--cacert", "/pki/ca.crt", *spec.curl_flags, *args,
        )

    for protocol in ports:
        if protocol not in PROTOCOLS:
            continue
        spec = protocols[protocol]
        names = iter(scenario_names(suite, [protocol]))
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        alias = host(protocol)
        failure = start(current, image, alias, spec, curl)
        if failure is not None:
            for name in names:
                result(name, failure)
            continue
        client = docker(
            "run", "--rm", *current.options, "--tmpfs", f"{HSTS_DIR}:mode=1777", image,
            "strict-client", spec.capability, f"http://{alias}", f"https://{alias}",
            f"{HSTS_DIR}/hosts",
        )
        result(next(names), client_failure(client))
        for scheme, check in CURL_CHECKS:
            done = curl(
                spec, "--include", "--write-out", WRITE_OUT, *check.args,
                f"{scheme}://{alias}{check.path}",
            )
            failure = f"curl exited with {done.returncode}: {done.stderr.strip()}"
            if done.returncode == 0:
                failure = check_curl(check, parse_curl(done.stdout))
            result(next(names), failure)
        done = curl(
            spec, "--location", "--hsts", "/tmp/hsts", "--write-out",
            "%{url_effective} %{num_redirects}\n",
            "--output", "/dev/null", f"http://{alias}/",
            "--output", "/dev/null", f"http://{alias}/",
        )
        failure = f"curl exited with {done.returncode}: {done.stderr.strip()}"
        if done.returncode == 0:
            failure = check_hsts(done.stdout, alias)
        result(next(names), failure)
        for command in ("hsts-client", "hint-client"):
            client = docker(
                "run", "--rm", *current.options, image, command, spec.capability,
                f"http://server:{ports['http1']}", f"https://server:{ports[protocol]}",
            )
            result(next(names), client_failure(client))
    return failures


def start(
    current: Any, image: str, alias: str, spec: Any,
    curl: Callable[..., subprocess.CompletedProcess],
) -> str | None:
    """Start the strict server as `alias` and wait until it answers on both
    ports; the failure, or None."""
    try:
        current.start_server(
            image, alias, "strict-server", spec.capability, str(PORT), str(TLS_PORT)
        )
    except subprocess.CalledProcessError as error:
        return f"the strict server did not start: {error}"
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        # Follows the redirect of the cleartext port to the other one.
        ready = curl(spec, "--location", "--fail", f"http://{alias}/")
        if ready.returncode == 0:
            return None
        if time.monotonic() >= deadline:
            return (f"the strict server did not answer within {READY_TIMEOUT} s: "
                    f"{ready.stderr.strip()}")
        time.sleep(1)
