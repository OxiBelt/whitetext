"""TLS early data scenarios of the Docker end-to-end matrix: requests in
0-RTT (RFC 8470), over the protocols with TLS.

The servers are two of the nginx suite (`peer/nginx-early-data.conf`), which
take each other's TLS sessions: one accepts early data, the other declines
it. Their answers say whether nginx got the request in early data and whether
the connection resumed a session.

nginx reads early data and the end of the handshake at once if both have
arrived, as on a busy machine without a network between the containers, and
then says that a request was not early although it was. So the clients reach
nginx through `whitetext-e2e relay` (`crates/whitetext-e2e/src/relay.rs`),
which holds what nginx sends for a while: a client cannot finish the
handshake before nginx had the time to read the early data.

- `curl -> nginx`: curl's own early data (`--tls-earlydata`) checks the
  servers, over HTTP/1.1, where curl can be made to open a connection per
  request: the second request comes early, and the third gets the 425 (Too
  Early) that nginx has for it, which curl does not retry;
- `whitetext -> nginx`: `whitetext-e2e early-data-client`
  (`crates/whitetext-e2e/src/early_data.rs`): the request that opens a
  connection goes out early, but no `POST` and nothing after it; one that
  gets a 425 is sent again, unless it has an `Early-Data` field; and so is
  one whose early data the server declines.

httpd has no early data and the whitetext server does not accept it, so the
scenarios run in the jobs of one suite (`SUITE`).

`e2e.py run` calls `run()` after the transport security scenarios.
"""

from __future__ import annotations

import subprocess
from typing import Any, Callable

from drafts import client_failure, docker

SUITE = "nginx"
# The ports of the servers in the suite's container.
PORT = 8447
DECLINING_PORT = 8448
# The network alias of the relay to them, on the same ports.
RELAY = "early-data"
PROTOCOLS = ("http1-tls", "h2")
CURL_PROTOCOL = "http1-tls"

# What curl prints: the body and the status of each answer. The first
# connection has no session yet; nginx sends no content with a 425.
CURL_PATHS = ("/", "/", "/too-early")
CURL_OUTPUT = "early= reused=.\n200\nearly=1 reused=r\n200\n425\n"


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    if suite != SUITE:
        return []
    names = []
    for protocol in protocols:
        if protocol == CURL_PROTOCOL:
            names.append(f"curl -> {suite} ({protocol}, early data)")
        if protocol in PROTOCOLS:
            names.append(f"whitetext -> {suite} ({protocol}, early data)")
    return names


def start_relay(current: Any, image: str, client_image: str) -> str | None:
    """Start the relay and wait until nginx answers through it; the failure,
    or None."""
    try:
        current.start_server(
            image, RELAY, "relay", "server", str(PORT), str(DECLINING_PORT)
        )
    except subprocess.CalledProcessError as error:
        return f"the relay did not start: {error}"
    for port in (PORT, DECLINING_PORT):
        ready = docker(
            "run", "--rm", *current.options, client_image,
            "--silent", "--show-error", "--fail", "--cacert", "/pki/ca.crt",
            "--retry", "30", "--retry-delay", "1", "--retry-all-errors",
            "--max-time", "20", "--output", "/dev/null", f"https://{RELAY}:{port}/",
        )
        if ready.returncode != 0:
            return f"no answer through the relay: {ready.stderr.strip()}"
    return None


def check_curl(status: int, output: str, errors: str) -> str | None:
    """Check the result of curl; the failure, or None."""
    if status != 0:
        return f"curl exited with {status}: {errors.strip()}"
    return None if output == CURL_OUTPUT else f"{output!r}, expected {CURL_OUTPUT!r}"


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
    """Run the early data scenarios if `suite` is `SUITE`; return the
    failures.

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

    if suite != SUITE:
        return 0
    failure = start_relay(current, image, client_image)
    if failure is not None:
        for name in scenario_names(suite, list(ports)):
            result(name, failure)
        return failures
    base = f"https://{RELAY}:{PORT}"
    for protocol in ports:
        names = iter(scenario_names(suite, [protocol]))
        spec = protocols[protocol]
        for name in names:
            if name.startswith("curl"):
                done = docker(
                    "run", "--rm", *current.options, client_image,
                    "--silent", "--show-error", "--max-time", "20",
                    "--cacert", "/pki/ca.crt", *spec.curl_flags, "--tls-earlydata",
                    "--header", "Connection: close", "--write-out", "%{http_code}\n",
                    *(f"{base}{path}" for path in CURL_PATHS),
                )
                result(name, check_curl(done.returncode, done.stdout, done.stderr))
            elif spec.capability not in capabilities:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            else:
                client = docker(
                    "run", "--rm", *current.options, image, "early-data-client",
                    spec.capability, base, f"https://{RELAY}:{DECLINING_PORT}",
                )
                result(name, client_failure(client))
    return failures
