"""A network interface for the IP proxying scenarios (tests/e2e/tunnels.py):
a TUN interface of the kernel, joined to a whitetext peer by UDP datagrams
on `PORT`, as `crates/whitetext-e2e/src/tunnels.rs` describes.

- `target`: the network behind the proxy, `HOSTS`. It echoes UDP and TCP on
  port `ECHO`, with `echo:` in front. A UDP datagram `EXPIRE` is answered
  with a hop limit of one, and `UNUSED` has it send to an address that the
  proxy did not lease; both are then answered with the ICMP error that this
  gets. It is also the nameserver for `INTERNAL_HOST`.
- `source`: a client's host. It takes the addresses that the tunnel was
  assigned, and the nameservers and search domains for the C library's
  resolver, uses the target through it, and sends the results to the peer:
  a line for each check, `<IP version> <check>: <result>`.
- `ipv6`: prints whether the kernel has IPv6, `yes` or `no`.

The checks leave the packets, checksums and ICMP messages of whitetext to
the kernel at both ends.
"""

from __future__ import annotations

import errno
import fcntl
import os
import select
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable

PORT = 7000
ECHO = 7
EXPIRE = b"expire"
UNUSED = b"unused"
INTERFACE = b"wt0"
# The addresses of the target, and ones that the proxy has for clients but
# does not lease in a run.
HOSTS = {4: "192.0.2.254", 6: "2001:db8::1:0:0:fe"}
UNLEASED = {4: "192.0.2.100", 6: "2001:db8::100"}
# The name that the target resolves to its addresses, and the first label,
# to which the source's resolver adds the search domain.
INTERNAL_HOST = "host.internal.corp.example"
INTERNAL_LABEL = "host"
DNS = 53
DNS_TYPES = {1: 4, 28: 6}
RESOLV_CONF = Path("/etc/resolv.conf")
# The prefix length and the netmask of the interface's network.
PREFIX_V6 = 64
NETMASK_V4 = "255.255.255.0"
# The source sends packets over the proxy's 1400 bytes.
MTU = {"target": 1400, "source": 1500}
TOO_BIG = 1450
MESSAGE = b"whitetext-e2e"
TCP_PAYLOAD = bytes(range(251)) * 1024
TIMEOUT = 5

# linux/if_tun.h, linux/sockios.h, linux/in.h, linux/in6.h.
TUNSETIFF = 0x400454CA
IFF_TUN_NO_PI = 0x1001
SIOCGIFFLAGS, SIOCSIFFLAGS = 0x8913, 0x8914
SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFMTU, SIOCGIFINDEX = 0x8916, 0x891C, 0x8922, 0x8933
IFF_UP = 1
# The options that report ICMP errors and set don't-fragment, by version.
RECVERR = {4: (socket.IPPROTO_IP, 11), 6: (socket.IPPROTO_IPV6, 25)}
MTU_DISCOVER = {4: (socket.IPPROTO_IP, 10), 6: (socket.IPPROTO_IPV6, 23)}
PMTUDISC_DO = 2
HOP_LIMIT = {
    4: (socket.IPPROTO_IP, socket.IP_TTL),
    6: (socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS),
}
FAMILY = {4: socket.AF_INET, 6: socket.AF_INET6}
HEADERS = {4: 28, 6: 48}


def has_ipv6() -> bool:
    return Path("/proc/net/if_inet6").exists()


def wait_until_usable(address: str) -> None:
    """Waits until sockets can use an IPv6 address that was just added. The
    kernel finishes adding it in the background, and until then a bind gives
    EADDRNOTAVAIL."""
    deadline = time.monotonic() + TIMEOUT
    while True:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            try:
                probe.bind((address, 0))
                return
            except OSError as error:
                if error.errno != errno.EADDRNOTAVAIL or time.monotonic() > deadline:
                    raise
        time.sleep(0.01)


class Interface:
    """The TUN interface and the datagrams that join it to the peer."""

    def __init__(self, mtu: int) -> None:
        self.tun = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(self.tun, TUNSETIFF, struct.pack("16sH22x", INTERFACE, IFF_TUN_NO_PI))
        self.control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.request(SIOCSIFMTU, struct.pack("i", mtu))
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("0.0.0.0", PORT))
        self.peer: tuple[str, int] | None = None
        # The addresses that the peer gave the interface.
        self.addresses: list[str] = []
        self.nameservers: list[str] = []
        self.search: list[str] = []
        self.assigned = threading.Event()

    def request(self, code: int, value: bytes) -> bytes:
        """An ioctl on the interface with the value of a `struct ifreq`."""
        return fcntl.ioctl(self.control, code, struct.pack("16s24s", INTERFACE, value))[16:]

    def add(self, address: str) -> None:
        if ":" in address:
            index = struct.unpack("i", self.request(SIOCGIFINDEX, b"")[:4])[0]
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as control:
                fcntl.ioctl(control, SIOCSIFADDR, struct.pack(
                    "16sIi", socket.inet_pton(socket.AF_INET6, address), PREFIX_V6, index
                ))
            return
        for code, value in ((SIOCSIFADDR, address), (SIOCSIFNETMASK, NETMASK_V4)):
            self.request(code, struct.pack("HH4s", socket.AF_INET, 0, socket.inet_aton(value)))

    def bring_up(self, addresses: list[str]) -> None:
        for address in addresses:
            if ":" not in address:
                self.add(address)
        flags = struct.unpack("H", self.request(SIOCGIFFLAGS, b"")[:2])[0]
        self.request(SIOCSIFFLAGS, struct.pack("H", flags | IFF_UP))
        for address in addresses:
            if ":" in address and has_ipv6():
                self.add(address)
                wait_until_usable(address)

    def join(self) -> None:
        """Carries packets between the interface and the peer, forever."""
        while True:
            for ready in select.select([self.tun, self.socket], [], [])[0]:
                if ready is self.socket:
                    self.receive()
                    continue
                packet = os.read(self.tun, 65535)
                if self.peer is not None:
                    self.socket.sendto(packet, self.peer)

    def receive(self) -> None:
        data, peer = self.socket.recvfrom(65535)
        self.peer = peer
        if data[0] >> 4 in (4, 6):
            try:
                os.write(self.tun, data)
            except OSError as error:
                print(f"the kernel refused a packet: {error}", file=sys.stderr, flush=True)
        elif data[:1] == b"s":
            if not self.assigned.is_set():
                self.addresses, self.nameservers, self.search = (
                    part.split() for part in data[1:].decode().split("|")
                )
                self.bring_up(self.addresses)
                self.assigned.set()
            self.socket.sendto(b"w", peer)


def icmp_error(sock: socket.socket, version: int) -> str:
    """The ICMP error that a datagram of `sock` got, as `<type>/<code>`,
    with the MTU if it has one."""
    poll = select.poll()
    poll.register(sock, 0)
    if not poll.poll(TIMEOUT * 1000):
        return "none"
    ancillary = sock.recvmsg(2048, 512, socket.MSG_ERRQUEUE)[1]
    for level, kind, data in ancillary:
        if (level, kind) == RECVERR[version]:
            _, _, icmp_type, code, _, info, _ = struct.unpack("=IBBBBII", data[:16])
            return f"{icmp_type}/{code}" + (f" mtu {info}" if info else "")
    return "none"


def udp(version: int) -> socket.socket:
    sock = socket.socket(FAMILY[version], socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    sock.setsockopt(*RECVERR[version], 1)
    return sock


def echo_udp(version: int) -> None:
    with udp(version) as sock:
        sock.settimeout(None)
        sock.bind((HOSTS[version], ECHO))
        while True:
            data, peer = sock.recvfrom(65535)
            if data not in (EXPIRE, UNUSED):
                sock.sendto(b"echo:" + data, peer)
                continue
            with udp(version) as failing:
                if data == EXPIRE:
                    failing.setsockopt(*HOP_LIMIT[version], 1)
                    failing.sendto(data, peer)
                else:
                    failing.sendto(data, (UNLEASED[version], ECHO))
                error = icmp_error(failing, version)
            sock.sendto(error.encode(), peer)


def answer_dns(query: bytes) -> bytes:
    """The answer to a query with one question (RFC 1035 §4): the address of
    `INTERNAL_HOST` for A and AAAA, and no such name for other names."""
    labels = []
    at = 12
    while length := query[at]:
        labels.append(query[at + 1:at + 1 + length].decode().lower())
        at += 1 + length
    question = query[12:at + 5]
    version = DNS_TYPES.get(struct.unpack("!H", query[at + 1:at + 3])[0])
    known = ".".join(labels) == INTERNAL_HOST
    record = b""
    if known and version is not None:
        address = socket.inet_pton(FAMILY[version], HOSTS[version])
        # The name of the question, its type and class, and a TTL of 0.
        record = b"\xc0\x0c" + question[-4:] + struct.pack("!IH", 0, len(address)) + address
    # An answer with recursion, and the code NOERROR or NXDOMAIN.
    flags = 0x8180 | (0 if known else 3)
    return query[:2] + struct.pack("!5H", flags, 1, bool(record), 0, 0) + question + record


def serve_dns(version: int) -> None:
    with udp(version) as sock:
        sock.settimeout(None)
        sock.bind((HOSTS[version], DNS))
        while True:
            query, peer = sock.recvfrom(65535)
            sock.sendto(answer_dns(query), peer)


def echo_tcp(version: int) -> None:
    with socket.create_server((HOSTS[version], ECHO), family=FAMILY[version]) as server:
        while True:
            connection = server.accept()[0]
            threading.Thread(target=echo_connection, args=(connection,), daemon=True).start()


def echo_connection(connection: socket.socket) -> None:
    with connection:
        connection.sendall(b"echo:")
        while data := connection.recv(65536):
            connection.sendall(data)


def check_echo(version: int) -> str:
    with udp(version) as sock:
        sock.sendto(MESSAGE, (HOSTS[version], ECHO))
        return sock.recv(2048).decode()


def ask(version: int, command: bytes) -> str:
    """The error of the target for a datagram that the proxy drops."""
    with udp(version) as sock:
        sock.connect((HOSTS[version], ECHO))
        sock.send(command)
        return sock.recv(2048).decode()


def check_expired(version: int) -> str:
    return ask(version, EXPIRE)


def check_unused(version: int) -> str:
    return ask(version, UNUSED)


def check_too_big(version: int) -> str:
    with udp(version) as sock:
        sock.setsockopt(*MTU_DISCOVER[version], PMTUDISC_DO)
        sock.connect((HOSTS[version], ECHO))
        sock.send(bytes(TOO_BIG - HEADERS[version]))
        return icmp_error(sock, version)


def check_tcp(version: int) -> str:
    with socket.create_connection((HOSTS[version], ECHO), TIMEOUT) as connection:
        def send() -> None:
            connection.sendall(TCP_PAYLOAD)
            connection.shutdown(socket.SHUT_WR)

        sending = threading.Thread(target=send, daemon=True)
        sending.start()
        received = b""
        while data := connection.recv(65536):
            received += data
        sending.join()
    return "echo" if received == b"echo:" + TCP_PAYLOAD else f"{len(received)} other bytes"


def check_names(version: int, nameservers: list[str], search: list[str]) -> str:
    """Has the C library resolve a short name at the nameservers of one IP
    version."""
    lines = [f"nameserver {n}" for n in nameservers if (":" in n) == (version == 6)]
    lines += [f"search {' '.join(search)}", f"options timeout:{TIMEOUT} attempts:1"]
    RESOLV_CONF.write_text("\n".join(lines) + "\n")
    found = socket.getaddrinfo(INTERNAL_LABEL, None, FAMILY[version], socket.SOCK_DGRAM)
    return " ".join(sorted({entry[4][0] for entry in found}))


CHECKS = {
    "udp": check_echo,
    "unused": check_unused,
    "too big": check_too_big,
    "expired": check_expired,
    "tcp": check_tcp,
}


def results(addresses: list[str], nameservers: list[str], search: list[str]) -> str:
    checks: dict[str, Callable[[int], str]] = {
        "names": lambda version: check_names(version, nameservers, search), **CHECKS,
    }
    lines = []
    for address in addresses:
        version = 6 if ":" in address else 4
        if version == 6 and not has_ipv6():
            continue
        for name, check in checks.items():
            try:
                result = check(version)
            except OSError as error:
                result = f"failed, {error}"
            lines.append(f"{version} {name}: {result}\n")
    return "".join(lines)


def run(role: str) -> None:
    interface = Interface(MTU[role])
    if role == "target":
        interface.bring_up(list(HOSTS.values()))
        for version in (4, 6) if has_ipv6() else (4,):
            for server in (echo_udp, echo_tcp, serve_dns):
                threading.Thread(target=server, args=(version,), daemon=True).start()
        interface.join()
    threading.Thread(target=interface.join, daemon=True).start()
    interface.assigned.wait()
    result = results(
        interface.addresses, interface.nameservers, interface.search
    ).encode()
    print(result.decode(), file=sys.stderr, flush=True)
    # Until the harness stops the container, should one get lost.
    while True:
        assert interface.peer is not None
        interface.socket.sendto(b"r" + result, interface.peer)
        time.sleep(1)


def main(arguments: list[str]) -> int:
    if arguments == ["ipv6"]:
        print("yes" if has_ipv6() else "no")
        return 0
    if arguments not in (["target"], ["source"]):
        print("usage: ip_stack.py <target | source | ipv6>", file=sys.stderr)
        return 2
    run(arguments[0])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
