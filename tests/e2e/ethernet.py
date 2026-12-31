"""The Ethernet proxying scenarios of the Docker end-to-end matrix
(draft-ietf-masque-connect-ethernet-18): `Client::connect_ethernet_with`
and `server::EthernetProxy` between two hosts with TAP interfaces of the
kernel.

They are built like the IP proxying scenarios (`tunnels.py`), with
`peer/ethernet_stack.py` as the hosts and
`crates/whitetext-e2e/src/ethernet.rs` as the ends of the tunnel:

    source (TAP) - ethernet-client = HTTP over TLS = ethernet-server - target (TAP)

The client first asks for a segment that the proxy does not have and gets
403 with `Proxy-Status: whitetext-e2e; error=http_request_denied`. Then the
source, which is on one segment with the target through the tunnel:

- `udp` and `tcp`: get an echo from the target with the kernel's sockets,
  for each IP version, after the kernels resolved each other's addresses
  with ARP broadcasts and Neighbor Discovery multicasts;
- `neighbor`: tells the address that ARP found for the target;
- `got`: sends frames of an experimental EtherType, and the target tells
  which came and how. A broadcast, a frame with an 802.1Q tag and one with
  the largest payload that the proxy takes get there as they were. One
  that is a byte larger and one with another source address do not, and do
  not end the tunnel;
- `answer`: tells how the target's answer came, a tagged broadcast.

IPv6 is left out where the kernel of the Docker host has none.

The tunnels run over HTTP/1.1 and HTTP/2 with TLS, which Ethernet proxying
requires, and over HTTP/1.1 through the suite's proxy, which ends TLS and
passes `Upgrade: connect-ethernet` on in cleartext (`peer/nginx.conf`,
`peer/httpd.conf`).

`e2e.py run` calls `run()` after the IP proxying scenarios.
"""

from __future__ import annotations

from typing import Any, Callable

import tunnels

SCRIPT = "/opt/whitetext-e2e/ethernet_stack.py"
TEMPLATE_PATH = "/.well-known/masque/ethernet/{segment}/"
REFUSAL = "403 http_request_denied"
SOURCE = "02:00:00:00:00:01"
TARGET = "02:00:00:00:00:fe"
# The results of the source, but for the echoes.
RESULTS = (
    f"neighbor: {TARGET}",
    f"got: broadcast {SOURCE} broadcast 46",
    f"got: tagged {SOURCE} unicast tag 8100/5/42 1400",
    f"got: largest {SOURCE} unicast 1400",
    f"answer: {TARGET} broadcast tag 8100/3/7",
)


def scenarios(suite: str, protocols: list[str]) -> list[tunnels.Scenario]:
    """The scenarios of the suite's `protocols`."""
    result = [
        tunnels.Scenario(
            f"whitetext -> whitetext ({protocol}, connect-ethernet)", protocol,
            f"ethernet-{protocol}", tunnels.PORT, f"ethernet-source-{protocol}",
        )
        for protocol in tunnels.PROTOCOLS if protocol in protocols
    ]
    if tunnels.SUITE_PROTOCOL in protocols:
        result.append(tunnels.Scenario(
            f"whitetext -> {suite} -> whitetext "
            f"({tunnels.SUITE_PROTOCOL}, connect-ethernet)",
            tunnels.SUITE_PROTOCOL, "server", tunnels.SUITE_PROXY_PORT,
            "ethernet-source-suite",
        ))
    return result


def expected(version: str, ipv6: bool) -> str:
    """The output of the client."""
    lines = [REFUSAL, version]
    for ip in (4, 6) if ipv6 else (4,):
        lines += [f"{ip} udp: echo:whitetext-e2e", f"{ip} tcp: echo"]
    return "\n".join([*lines, *RESULTS]) + "\n"


def check(version: str, ipv6: bool, status: int, output: str, errors: str) -> str | None:
    """Check a client's result; the failure, or None."""
    if status != 0:
        return f"ethernet-client exited with {status}: {errors.strip()}"
    if output != expected(version, ipv6):
        return f"read {output!r}, expected {expected(version, ipv6)!r}"
    return None


def start_servers(
    current: Any, image: str, protocols: dict[str, Any], names: list[str],
    options: tuple[str, ...],
) -> None:
    """Start the Ethernet proxies of `names`, each with a target on its
    segment, and wait until they answer; raises RuntimeError when one does
    not."""
    for name in names:
        target = f"ethernet-target-{name}"
        current.start_server(
            tunnels.IMAGE, target, "python", SCRIPT, "target", options=options
        )
        current.start_server(
            image, f"ethernet-{name}", "ethernet-server", protocols[name].capability,
            str(tunnels.PORT), f"{target}:{tunnels.STACK_PORT}",
        )
    tunnels.wait_for_servers(current, "ethernet", protocols, names)


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
) -> int:
    """Run the Ethernet proxying scenarios of a suite; return the failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table and `image` the `whitetext-e2e` image.
    """
    own = scenarios(suite, list(ports))
    names = tunnels.servers(list(ports))
    missing = {protocols[name].capability for name in names} - capabilities
    if missing:
        for scenario in own:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(missing))} yet")
        return 0
    try:
        ipv6 = tunnels.kernel_has_ipv6(current)
        if not ipv6:
            log("connect-ethernet: IPv4 only, the kernel has no IPv6")
        options = tunnels.STACK_OPTIONS + (tunnels.IPV6_OPTIONS if ipv6 else ())
        start_servers(current, image, protocols, names, options)
    except RuntimeError as error:
        log(f"FAIL connect-ethernet: {error}")
        return 1
    failures = 0
    for scenario in own:
        spec = protocols[scenario.protocol]
        current.start_server(
            tunnels.IMAGE, scenario.source, "python", SCRIPT, "source", options=options
        )
        result = current.client(
            image, "ethernet-client", spec.capability,
            f"https://{scenario.host}:{scenario.port}{TEMPLATE_PATH}",
            f"{scenario.source}:{tunnels.STACK_PORT}",
        )
        failure = check(spec.version, ipv6, *result)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
