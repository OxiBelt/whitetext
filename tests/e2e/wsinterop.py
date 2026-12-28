"""WebSocket compression scenarios of the Docker end-to-end matrix:
permessage-deflate (RFC 7692) between whitetext and an implementation of
its own, the websockets library on zlib.

curl cannot decompress, and the suites' proxies pass messages through
without looking at them, so without these scenarios only whitetext would
read what whitetext compresses. Their peer is the websockets image
(`peer/websockets.Dockerfile`, `peer/websockets_peer.py`). They are the
same on every suite, so they run in the jobs of one suite (`SUITE`), once
per architecture, over `ws` and `wss` (HTTP/1.1; websockets has no
HTTP/2):

- `python -> websockets`: the Python client against the Python server, a
  baseline of the image and the script;
- `python -> whitetext`: the Python client against the WebSocket server
  of `whitetext-e2e server`, with each offer of `OFFERS`: the defaults, a
  1 KiB window for the server's messages that the server starts over for
  each message (`window`), and the same window with context takeover
  (`window-takeover`). The client checks which echoes came compressed:
  the whitetext compressor has a 32 KiB window, so under a smaller one it
  compresses only messages that fit the window on their own, and sends
  the others uncompressed (docs/Architecture.md);
- `whitetext -> websockets`: the client of `whitetext-e2e client` against
  the Python server, which closes the connection with 1008 when a
  message of 1 KiB or more comes uncompressed. The Python server limits
  its own window to 4 KiB without being asked (RFC 7692 §7.1.2.1); the
  whitetext client offers no `client_max_window_bits` (its compressor has
  no smaller window), so no scenario has it compress within one.

`e2e.py run` calls `run()` after the groupware scenarios.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable

# The suite whose jobs run the scenarios.
SUITE = "nginx"
DOCKERFILE = "websockets.Dockerfile"
IMAGE = "whitetext-e2e-peer:websockets"
SCRIPT = "/opt/whitetext-e2e/websockets_peer.py"
# The port of the Python server, reachable as `websockets-<protocol>`.
PORT = 8094
# The protocols of the scenarios and the HTTP protocol that shows that a
# Python server is ready (any answer to a plain request will do).
PROTOCOLS = {"ws": "http1", "wss": "http1-tls"}
# The client's offers (`OFFERS` of `peer/websockets_peer.py`); the other
# pairs use the first.
OFFERS = ("default", "window", "window-takeover")
# The greeting of every server (`e2e.BODY`).
GREETING = "whitetext-e2e"
EXTENSION = "permessage-deflate"
# How long a server may take to answer, in seconds.
READY_TIMEOUT = 60


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "python" or "whitetext".
    client: str
    # "websockets" or "whitetext".
    server: str
    # One of OFFERS; the Python client's.
    offer: str = OFFERS[0]

    def capabilities(self, protocols: dict[str, Any]) -> set[str]:
        """The `whitetext-e2e` capabilities the scenario needs."""
        if "whitetext" not in (self.client, self.server):
            return set()
        return {protocols[self.protocol].capability}


def scenarios(protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`, in the order `run()` runs
    them."""
    result = []
    for protocol in PROTOCOLS:
        if protocol not in protocols:
            continue
        result.append(Scenario(
            f"python -> websockets ({protocol})", protocol, "python", "websockets",
        ))
        offers = OFFERS if protocol == "ws" else OFFERS[:1]
        for offer in offers:
            label = "" if offer == OFFERS[0] else f", {offer}"
            result.append(Scenario(
                f"python -> whitetext ({protocol}{label})", protocol, "python",
                "whitetext", offer,
            ))
        result.append(Scenario(
            f"whitetext -> websockets ({protocol})", protocol, "whitetext", "websockets",
        ))
    return result


def check(scenario: Scenario, status: int, output: str, errors: str) -> str | None:
    """The failure of a client's result, or None on success: the client
    prints the greeting and then the agreed extension (Python) or the
    HTTP version (whitetext)."""
    if status != 0:
        reason = errors.strip().splitlines()[-1] if errors.strip() else "no message"
        return f"{scenario.client} exited with {status}: {reason}"
    greeting, _, rest = output.partition("\n")
    rest = rest.strip()
    if greeting != GREETING:
        return f"greeting {greeting!r}, expected {GREETING!r}"
    if scenario.client == "whitetext" and rest != "1.1":
        return f"HTTP/{rest}, expected HTTP/1.1"
    if scenario.client == "python" and not rest.startswith(EXTENSION):
        return f"agreed {rest!r}, expected {EXTENSION}"
    return None


def wait(
    current: Any, protocol: str, url: str,
    timeout: float = READY_TIMEOUT, sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Waits until curl gets an answer from `url`."""
    deadline = time.monotonic() + timeout
    while True:
        status, _, errors = current.curl_with(protocol, "--output", "/dev/null", url)
        if status == 0:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"{url} did not answer within {timeout:.0f} s: {errors}")
        sleep(1)


class Servers:
    """The Python servers, started when the first scenario needs them."""

    def __init__(self, current: Any, protocols: dict[str, Any]) -> None:
        self.current = current
        self.protocols = protocols
        # Host by protocol, or None for a server that did not start.
        self.hosts: dict[str, str | None] = {}

    def url(self, protocol: str) -> str:
        """The URL of the Python server of `protocol`; raises RuntimeError
        when it does not answer."""
        if protocol not in self.hosts:
            self.hosts[protocol] = None
            host = f"websockets-{protocol}"
            tls = ("tls",) if protocol == "wss" else ()
            try:
                self.current.start_server(
                    IMAGE, host, "python", SCRIPT, "server", str(PORT), *tls,
                )
            except subprocess.CalledProcessError as error:
                raise RuntimeError(f"the websockets server did not start: {error}") from error
            probe = PROTOCOLS[protocol]
            wait(self.current, probe, f"{self.protocols[probe].scheme}://{host}:{PORT}/")
            self.hosts[protocol] = host
        host = self.hosts[protocol]
        if host is None:
            raise RuntimeError(f"the websockets server of {protocol} did not start")
        return f"{protocol}://{host}:{PORT}/"


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
    whitetext: Callable[[str], str],
) -> int:
    """Run the scenarios if `suite` is `SUITE`; return the failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table, `image` the `whitetext-e2e` image and `whitetext` gives the URL
    of the whitetext WebSocket server of a protocol, starting it if need
    be (raising RuntimeError if it does not start).
    """
    if suite != SUITE:
        return 0
    failures = 0
    servers = Servers(current, protocols)
    for scenario in scenarios(list(ports)):
        missing = scenario.capabilities(protocols) - capabilities
        if missing:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(missing))} yet")
            continue
        try:
            if scenario.server == "whitetext":
                url = whitetext(scenario.protocol)
            else:
                url = servers.url(scenario.protocol)
            if scenario.client == "python":
                status, output, errors = current.client(
                    IMAGE, "python", SCRIPT, "client", scenario.offer, url,
                )
            else:
                capability = protocols[scenario.protocol].capability
                status, output, errors = current.client(image, "client", capability, url)
        except RuntimeError as error:
            status, output, errors = -1, "", str(error)
        failure = check(scenario, status, output, errors)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
