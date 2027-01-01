"""The IP proxying scenarios of the Docker end-to-end matrix (RFC 9484):
`Client::connect_ip` and `server::IpProxy` between two hosts with network
interfaces of the kernel.

whitetext opens no interface itself, so each end has a container with a
TUN interface (`peer/ip_stack.py`), and passes packets on to it in UDP
datagrams (`crates/whitetext-e2e/src/stack.rs`):

    source (TUN) - ip-client = HTTP over TLS = ip-server - target (TUN)

The client first asks for a target that the proxy does not route and gets
502 with `Proxy-Status: whitetext-e2e; error=destination_ip_prohibited`.
Then the source takes the addresses that the proxy assigned, and with the
kernel's sockets, for each IP version:

- `udp`: gets `echo:` and its datagram back from the target;
- `unused`: has the target send to an address that the proxy did not
  lease; the target gets Destination Unreachable, and tells;
- `too big`: sends a packet over the proxy's MTU that must not be
  fragmented, and gets the ICMP error with that MTU;
- `expired`: has the target answer with a hop limit of one, which ends at
  the tunnel; the target gets Time Exceeded, and tells;
- `tcp`: gets some 256 KiB back over a TCP connection.

The kernels check every packet and ICMP message that whitetext made or
changed. IPv6 is left out where the kernel of the Docker host has none.

The tunnels run over HTTP/1.1 and HTTP/2 with TLS, which IP proxying
requires, and over HTTP/1.1 through the suite's proxy, which ends TLS and
passes `Upgrade: connect-ip` on in cleartext (`peer/nginx.conf`,
`peer/httpd.conf`). Neither proxy passes on HTTP/2 extended `CONNECT`.

`e2e.py run` calls `run()` after the client identity scenarios.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

# The image of the hosts with an interface.
DOCKERFILE = "tunnels.Dockerfile"
IMAGE = "whitetext-e2e-peer:tunnels"
SCRIPT = "/opt/whitetext-e2e/ip_stack.py"
STACK_PORT = 7000
# What an interface takes, and with IPv6 in the kernel, which Docker turns
# off in networks without it.
STACK_OPTIONS = ("--device", "/dev/net/tun", "--cap-add", "NET_ADMIN")
IPV6_OPTIONS = (
    "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
    "--sysctl", "net.ipv6.conf.default.disable_ipv6=0",
)
# The protocols of the tunnels, and that of the proxy behind the suite's.
PROTOCOLS = ("http1-tls", "h2")
BACKEND = "http1"
PORT = 8080
# The port of the suites' proxy over TLS (`proxy.SUITE_PROXY_PORTS`).
SUITE_PROXY_PORT = 8445
SUITE_PROTOCOL = "http1-tls"
TEMPLATE_PATH = "/.well-known/masque/ip/{target}/{ipproto}/"
REFUSAL = "502 destination_ip_prohibited"
# What each check gives, by IP version: the type and code of ICMP errors.
RESULTS = {
    4: {
        "udp": "echo:whitetext-e2e", "unused": "3/1", "too big": "3/4 mtu 1400",
        "expired": "11/0", "tcp": "echo",
    },
    6: {
        "udp": "echo:whitetext-e2e", "unused": "1/3", "too big": "2/0 mtu 1400",
        "expired": "3/0", "tcp": "echo",
    },
}
READY_TIMEOUT = 60


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # Where the client finds the proxy.
    host: str
    port: int
    # The host of the client's interface.
    source: str


def scenarios(suite: str, protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`."""
    result = [
        Scenario(f"whitetext -> whitetext ({protocol}, connect-ip)", protocol,
                 f"ip-{protocol}", PORT, f"ip-source-{protocol}")
        for protocol in PROTOCOLS if protocol in protocols
    ]
    if SUITE_PROTOCOL in protocols:
        result.append(Scenario(
            f"whitetext -> {suite} -> whitetext ({SUITE_PROTOCOL}, connect-ip)",
            SUITE_PROTOCOL, "server", SUITE_PROXY_PORT, "ip-source-suite",
        ))
    return result


def servers(protocols: list[str]) -> list[str]:
    """The protocols of the IP proxies that the scenarios need."""
    used = [protocol for protocol in PROTOCOLS if protocol in protocols]
    return used + ([BACKEND] if SUITE_PROTOCOL in protocols else [])


def expected(version: str, ipv6: bool) -> str:
    """The output of the client."""
    lines = [REFUSAL, version]
    for ip in (4, 6) if ipv6 else (4,):
        lines += [f"{ip} {check}: {result}" for check, result in RESULTS[ip].items()]
    return "\n".join(lines) + "\n"


def check(version: str, ipv6: bool, status: int, output: str, errors: str) -> str | None:
    """Check a client's result; the failure, or None."""
    if status != 0:
        return f"ip-client exited with {status}: {errors.strip()}"
    if output != expected(version, ipv6):
        return f"read {output!r}, expected {expected(version, ipv6)!r}"
    return None


def start_servers(
    current: Any, image: str, protocols: dict[str, Any], names: list[str],
    options: tuple[str, ...], sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Start the IP proxies of `names`, each with a target behind it, and
    wait until they answer; raises RuntimeError when one does not."""
    for name in names:
        target = f"ip-target-{name}"
        current.start_server(IMAGE, target, "python", SCRIPT, "target", options=options)
        current.start_server(
            image, f"ip-{name}", "ip-server", protocols[name].capability, str(PORT),
            f"{target}:{STACK_PORT}",
        )
    wait_for_servers(current, "ip", protocols, names, sleep)


def wait_for_servers(
    current: Any, kind: str, protocols: dict[str, Any], names: list[str],
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Wait until the `<kind>-<name>` proxies answer; raises RuntimeError
    when one does not."""
    deadline = time.monotonic() + READY_TIMEOUT
    for name in names:
        url = f"{protocols[name].scheme}://{kind}-{name}:{PORT}/"
        while True:
            status, _, errors = current.curl_with(name, "--output", "/dev/null", url)
            if status == 0:
                break
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"{kind}-{name} did not answer within {READY_TIMEOUT} s: {errors.strip()}"
                )
            sleep(1)


def kernel_has_ipv6(current: Any) -> bool:
    """Whether the kernel of the Docker host has IPv6; raises RuntimeError
    without an answer."""
    status, answer, errors = current.client(IMAGE, "python", SCRIPT, "ipv6")
    if status != 0 or answer.strip() not in ("yes", "no"):
        raise RuntimeError(f"no answer about IPv6: {answer!r} {errors.strip()}")
    return answer.strip() == "yes"


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
) -> int:
    """Run the IP proxying scenarios of a suite; return the failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table and `image` the `whitetext-e2e` image.
    """
    own = scenarios(suite, list(ports))
    names = servers(list(ports))
    missing = {protocols[name].capability for name in names} - capabilities
    if missing:
        for scenario in own:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(missing))} yet")
        return 0
    try:
        ipv6 = kernel_has_ipv6(current)
        if not ipv6:
            log("connect-ip: IPv4 only, the kernel has no IPv6")
        options = STACK_OPTIONS + (IPV6_OPTIONS if ipv6 else ())
        start_servers(current, image, protocols, names, options)
    except RuntimeError as error:
        log(f"FAIL connect-ip: {error}")
        return 1
    failures = 0
    for scenario in own:
        spec = protocols[scenario.protocol]
        current.start_server(
            IMAGE, scenario.source, "python", SCRIPT, "source", options=options
        )
        result = current.client(
            image, "ip-client", spec.capability,
            f"https://{scenario.host}:{scenario.port}{TEMPLATE_PATH}",
            f"{scenario.source}:{STACK_PORT}",
        )
        failure = check(spec.version, ipv6, *result)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
