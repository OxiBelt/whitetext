"""Delta encoding scenarios of the Docker end-to-end matrix (RFC 3229):
`vcdiff` (RFC 3284), `gdiff` and `diffe`, between whitetext and other
implementations of the formats.

Their peer is the delta image (`peer/delta.Dockerfile`,
`peer/delta_peer.py`): a client on curl and a server on Python's standard
library, which use xdelta3 for `vcdiff`, GNU diff and ed for `diffe`, and
code of their own for `gdiff`. The scenarios are the same on every suite, so
they run in the jobs of one suite (`SUITE`), once per architecture:

- `python -> python`: a baseline of the image and the script, over HTTP/1.1
  with and without TLS (the server has no HTTP/2);
- `python -> whitetext`: the client against `whitetext-e2e delta-server`
  (`server::DeltaEncode`). The other implementations apply the deltas, some
  of them compressed with gzip. Content that a coding cannot express, a
  coding that nobody knows and a request without `A-IM` get a 200;
- `whitetext -> python`: `whitetext-e2e delta-client`
  (`client::MemoryCache::deltas`) against the server;
- `whitetext -> whitetext`: the same client against `delta-server`.

`e2e.py run` calls `run()` after the WebSocket compression scenarios.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Any, Callable

from wsinterop import wait

# The suite whose jobs run the scenarios.
SUITE = "nginx"
DOCKERFILE = "delta.Dockerfile"
IMAGE = "whitetext-e2e-peer:delta"
SCRIPT = "/opt/whitetext-e2e/delta_peer.py"
PORT = 8095
# The protocols of the scenarios, and those that the Python server has.
PROTOCOLS = ("http1", "h2c", "http1-tls", "h2")
PYTHON_PROTOCOLS = ("http1", "http1-tls")
# The host of each server, by protocol.
HOSTS = {"whitetext": "delta-{}", "python": "delta-python-{}"}
# How many checks each client makes, each with a `PASS` line: every coding
# with both resources, and for the Python client two more.
CHECKS = {"whitetext": 6, "python": 8}


@dataclass(frozen=True)
class Scenario:
    protocol: str
    # "python" or "whitetext", both.
    client: str
    server: str

    @property
    def name(self) -> str:
        return f"{self.client} -> {self.server} ({self.protocol}, delta encoding)"


def scenarios(protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`, in the order `run()` runs
    them."""
    return [
        Scenario(protocol, client, server)
        for protocol in protocols if protocol in PROTOCOLS
        for server in ("python", "whitetext")
        if server == "whitetext" or protocol in PYTHON_PROTOCOLS
        for client in ("python", "whitetext")
    ]


def check(client: str, status: int, output: str, errors: str) -> str | None:
    """The failure of a client's result, or None on success."""
    lines = output.strip().splitlines()
    failed = [line.removeprefix("FAIL ") for line in lines if not line.startswith("PASS ")]
    if failed:
        return "; ".join(failed)
    if status != 0:
        return f"{client} exited with {status}: {errors.strip()}"
    if len(lines) != CHECKS[client]:
        return f"{len(lines)} checks, expected {CHECKS[client]}"
    return None


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
) -> int:
    """Run the scenarios if `suite` is `SUITE`; return the failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table and `image` the `whitetext-e2e` image.
    """
    if suite != SUITE:
        return 0
    failures = 0
    # The failure of each server that was started, or None.
    started: dict[str, str | None] = {}

    def start(server: str, protocol: str, base: str) -> str | None:
        """Start a server; the failure, or None."""
        spec = protocols[protocol]
        host = HOSTS[server].format(protocol)
        try:
            if server == "python":
                tls = ("tls",) if spec.scheme == "https" else ()
                current.start_server(IMAGE, host, "python3", SCRIPT, "server", str(PORT), *tls)
            else:
                current.start_server(image, host, "delta-server", spec.capability, str(PORT))
            wait(current, protocol, f"{base}/")
        except (subprocess.CalledProcessError, RuntimeError) as error:
            return f"the {server} server did not start: {error}"
        return None

    for scenario in scenarios(list(ports)):
        spec = protocols[scenario.protocol]
        if "whitetext" in (scenario.client, scenario.server) \
                and spec.capability not in capabilities:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{spec.description} yet")
            continue
        host = HOSTS[scenario.server].format(scenario.protocol)
        base = f"{spec.scheme}://{host}:{PORT}"
        if host not in started:
            started[host] = start(scenario.server, scenario.protocol, base)
        failure = started[host]
        if failure is None:
            if scenario.client == "python":
                command = (IMAGE, "python3", SCRIPT, "client", scenario.protocol, base)
            else:
                command = (image, "delta-client", spec.capability, base)
            failure = check(scenario.client, *current.client(*command))
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
