"""Quota scenarios of the Docker end-to-end matrix: the `RateLimit` fields
(draft-ietf-httpapi-ratelimit-headers-12), over TCP and TLS:

- `whitetext -> whitetext`: `whitetext-e2e quota-client` against
  `whitetext-e2e quota-server` (`crates/whitetext-e2e/src/quotas.rs`),
  reachable as `quota-<protocol>` on `PORT`: a client that ignores the fields
  is refused with 429, one that heeds them waits, and gives up if it would
  have to wait for too long;
- `curl -> whitetext`: curl requests to the same server, one scenario per
  entry of `CURL_CHECKS`;
- `whitetext -> <suite>`: `whitetext-e2e quota-suite-client` against
  `/quota` and `/busy` of the suite's server (`peer/nginx.conf`,
  `peer/httpd.conf`), which ask for a wait of two seconds with `RateLimit` and
  with `Retry-After`.

`e2e.py run` calls `run()` after the transport security scenarios.
"""

from __future__ import annotations

import subprocess
import time
from typing import Any, Callable

from drafts import client_failure, docker
from semantics import WRITE_OUT, CurlCheck, check_curl, parse_curl

# The body of the plain resources, the same as the other scenarios'.
BODY = "whitetext-e2e\n"
# The quota server's port.
PORT = 8096
# The HTTP protocols, which run the scenarios.
HTTP = ("http1", "h2c", "http1-tls", "h2")
# How long the quota server may take to answer, in seconds.
READY_TIMEOUT = 60

POLICY = '"user";q=2;w=3600'
FIELDS = ("ratelimit", "ratelimit-policy", "ratelimit-partition")


def host(protocol: str) -> str:
    """The network alias of the quota server of `protocol`."""
    return f"quota-{protocol}"


def user(name: str, user_name: str, limit: str) -> CurlCheck:
    """A request of `user_name` that is answered with `limit`."""
    return CurlCheck(
        name, "/user", ("--header", f"X-User: {user_name}"), 200, BODY,
        (("ratelimit", limit), ("ratelimit-policy", POLICY),
         ("ratelimit-partition", '"user";user_id')),
        absent=("retry-after",),
    )


# The order counts: the quotas do not come back while the scenarios run.
CURL_CHECKS: tuple[CurlCheck, ...] = (
    CurlCheck("no quota", "/", (), 200, BODY, absent=FIELDS),
    user("quota", "alice", '"user";a=1;w=1800;pk=:YWxpY2U=:;c=1'),
    user("quota used up", "alice", '"user";a=0;w='),
    CurlCheck(
        "over the quota", "/user", ("--header", "X-User: alice"), 429, None,
        (("content-type", "application/problem+json"), ("retry-after", "1"),
         ("ratelimit", '"user";a=0;w=')),
        contains=("http-problem-types#quota-exceeded", '"violated-policies":["user"]'),
    ),
    user("quota of another user", "bob", '"user";a=1;w=1800;pk=:Ym9i:;c=1'),
    CurlCheck("hidden quota", "/hidden", (), 200, BODY, absent=(*FIELDS, "retry-after")),
    CurlCheck(
        "over the hidden quota", "/hidden", (), 429, None, (("retry-after", "3"),),
        absent=FIELDS,
    ),
)


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in HTTP:
            continue
        names.append(f"whitetext -> whitetext ({protocol}, quotas)")
        names.extend(f"curl -> whitetext ({protocol}, {check.name})" for check in CURL_CHECKS)
        names.append(f"whitetext -> {suite} ({protocol}, quotas)")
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
    """Run the quota scenarios of a suite; return the failures.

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
        if protocol not in HTTP:
            continue
        spec = protocols[protocol]
        names = iter(scenario_names(suite, [protocol]))
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        base = f"{spec.scheme}://{host(protocol)}:{PORT}"
        failure = start(current, image, protocol, spec, base, curl)
        if failure is not None:
            for name in names:
                result(name, failure)
            continue
        client = docker(
            "run", "--rm", *current.options, image, "quota-client", spec.capability, base,
        )
        result(next(names), client_failure(client))
        for check in CURL_CHECKS:
            done = curl(
                spec, "--include", "--write-out", WRITE_OUT, *check.args, f"{base}{check.path}",
            )
            failure = f"curl exited with {done.returncode}: {done.stderr.strip()}"
            if done.returncode == 0:
                failure = check_curl(check, parse_curl(done.stdout))
            result(next(names), failure)
        client = docker(
            "run", "--rm", *current.options, image, "quota-suite-client", spec.capability,
            f"{spec.scheme}://server:{ports[protocol]}",
        )
        result(next(names), client_failure(client))
    return failures


def start(
    current: Any, image: str, protocol: str, spec: Any, base: str,
    curl: Callable[..., subprocess.CompletedProcess],
) -> str | None:
    """Start the quota server of `protocol` and wait until it answers; the
    failure, or None."""
    try:
        current.start_server(image, host(protocol), "quota-server", spec.capability, str(PORT))
    except subprocess.CalledProcessError as error:
        return f"the quota server did not start: {error}"
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        # A resource without a quota.
        ready = curl(spec, "--fail", f"{base}/")
        if ready.returncode == 0:
            return None
        if time.monotonic() >= deadline:
            return (f"the quota server did not answer within {READY_TIMEOUT} s: "
                    f"{ready.stderr.strip()}")
        time.sleep(1)
