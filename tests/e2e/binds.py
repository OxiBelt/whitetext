"""The bound UDP proxying scenarios of the Docker end-to-end matrix
(draft-ietf-masque-connect-udp-listen-16): `Client::bind_udp` and
`server::UdpProxy::bind`, with each other and with a client and a proxy that
share no code with whitetext (`peer/bind_peer.py`).

Every tunnel ends at the UDP peer of `bind_peer.py`, in a container of its
own, `HOST`. It answers each datagram from two ports and tells which address
it saw, so the clients check that peers see the proxy's public address,
which contexts carry the answers, and that only the peer they opened a
context for reaches them once the uncompressed context is closed (§8.1).
`crates/whitetext-e2e/src/binds.rs` and `bind_peer.py` describe the checks.

- whitetext with its own proxy (`whitetext-e2e proxy-server`), over
  HTTP/1.1 and HTTP/2, in cleartext and over TLS, and over HTTP/1.1 through
  the suite's proxy, which passes `Upgrade: connect-udp` on;
- the whitetext client with the Python proxy, and the Python client with
  the whitetext proxy, over HTTP/1.1, in cleartext and over TLS. The Python
  proxy opens contexts of its own.

`e2e.py run` calls `run()` after the IP proxying scenarios.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

import proxy
import tunnels

# The Python client, proxy and UDP peer: only the standard library.
IMAGE = tunnels.IMAGE
SCRIPT = "/opt/whitetext-e2e/bind_peer.py"
HOST = "bind-peer"
# The names that the servers' certificate needs.
NAMES = (HOST,)
PEER = f"{HOST}:7000"
# The ports of the Python proxy.
PYTHON_PORTS = {"http1": 8080, "http1-tls": 8443}
WHITETEXT_CHECKS = ("bound", "uncompressed", "compressed", "closed", "refused", "target")
PYTHON_CHECKS = (
    "bound", "compressed", "uncompressed", "closed", "refused", "aborted", "target", "half",
)
READY_TIMEOUT = 60


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "whitetext" or "python".
    client: str
    # "whitetext", "python", or "suite": whitetext behind the suite's proxy.
    server: str


def scenarios(suite: str, protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`."""
    result = []
    for protocol in protocols:
        if protocol not in proxy.PROTOCOLS:
            continue
        pairs = [("whitetext", "whitetext")]
        if protocol in proxy.SUITE_PROXY_PORTS:
            pairs.append(("whitetext", "suite"))
        if protocol in PYTHON_PORTS:
            pairs += [("whitetext", "python"), ("python", "whitetext")]
        for client, server in pairs:
            path = f"{client} -> {server}".replace("suite", f"{suite} -> whitetext")
            result.append(Scenario(
                f"{path} ({protocol}, connect-udp-bind)", protocol, client, server
            ))
    return result


def check(client: str, version: str, status: int, output: str, errors: str) -> str | None:
    """Check a client's result; the failure, or None."""
    lines = (*WHITETEXT_CHECKS, version) if client == "whitetext" else PYTHON_CHECKS
    if status != 0:
        passed = ", ".join(output.split()) or "nothing"
        return f"the client exited with {status} after {passed}: {errors.strip()}"
    if output != "\n".join(lines) + "\n":
        return f"read {output!r}, expected {lines!r}"
    return None


def start_host(current: Any, sleep: Callable[[float], None] = time.sleep) -> None:
    """Start the Python peer and wait until its proxy answers; raises
    RuntimeError when it does not."""
    current.start_server(IMAGE, HOST, "python", SCRIPT, "host")
    deadline = time.monotonic() + READY_TIMEOUT
    url = f"http://{HOST}:{PYTHON_PORTS['http1']}/"
    while True:
        status, _, errors = current.curl_with("http1", "--output", "/dev/null", url)
        if status == 0:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(
                f"{HOST} did not answer within {READY_TIMEOUT} s: {errors.strip()}"
            )
        sleep(1)


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
    proxy_host: Callable[[str], str],
) -> int:
    """Run the bound UDP proxying scenarios of a suite; return the failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table, `image` the `whitetext-e2e` image and `proxy_host` gives the host
    of the whitetext proxy of a protocol, which it starts if need be.
    """
    own = scenarios(suite, list(ports))
    try:
        start_host(current)
    except RuntimeError as error:
        log(f"FAIL connect-udp-bind: {error}")
        return 1
    failures = 0
    for scenario in own:
        spec = protocols[scenario.protocol]
        backend = proxy.BACKEND if scenario.server == "suite" else scenario.protocol
        missing = {spec.capability, protocols[backend].capability} - capabilities
        if missing:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(missing))} yet")
            continue
        try:
            if scenario.server == "python":
                host, port = HOST, PYTHON_PORTS[scenario.protocol]
            else:
                host, port = proxy_host(backend), proxy.WHITETEXT_PORT
            if scenario.server == "suite":
                host, port = "server", proxy.SUITE_PROXY_PORTS[scenario.protocol]
            base = f"{spec.scheme}://{host}:{port}"
            if scenario.client == "whitetext":
                result = current.client(
                    image, "bind-client", spec.capability, base + proxy.TEMPLATE_PATH, PEER
                )
            else:
                result = current.client(IMAGE, "python", SCRIPT, "client", base, PEER)
            failure = check(scenario.client, spec.version, *result)
        except RuntimeError as error:
            failure = str(error)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
