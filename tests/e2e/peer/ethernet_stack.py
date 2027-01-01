"""A network interface for the Ethernet proxying scenarios
(tests/e2e/ethernet.py): a TAP interface of the kernel, joined to a
whitetext peer as the TUN interface of `ip_stack.py` is.

- `target`: a host of the proxy's segment. It echoes UDP and TCP like the
  target of `ip_stack.py`, and notes the frames of `ETHERTYPE` that it gets
  until one with the payload `REPORT`, which it answers with the list of
  them, in a tagged broadcast.
- `source`: the client's host, on the same segment through the tunnel. It
  sends the results of its checks to the peer: a line for each,
  `<check>: <result>`.

The kernels resolve each other's addresses (ARP, Neighbor Discovery) and
check the frames, packets and checksums that the tunnel carried.
"""

from __future__ import annotations

import ctypes
import socket
import struct
import sys
import threading
from pathlib import Path

import ip_stack

# linux/if_tun.h, linux/sockios.h, linux/if_arp.h, linux/if_packet.h.
IFF_TAP_NO_PI = 0x1002
SIOCSIFHWADDR = 0x8924
ARPHRD_ETHER = 1
ETH_P_ALL = 3
SO_ATTACH_FILTER = 26
SOL_PACKET, PACKET_AUXDATA = 263, 8
TP_STATUS_VLAN_VALID = 1 << 4

# Locally administered addresses, and one that no host has.
ADDRESSES = {"target": "02:00:00:00:00:fe", "source": "02:00:00:00:00:01"}
FORGED = "02:00:00:00:00:66"
BROADCAST = "ff:ff:ff:ff:ff:ff"
# IEEE Std 802 - Local Experimental Ethertype 1, and that of 802.1Q tags.
ETHERTYPE = 0x88B5
VLAN = 0x8100
REPORT = b"report"
# The payload that the proxy takes, and the least of a frame.
MTU = 1400
MINIMUM = 46


def binary(address: str) -> bytes:
    return bytes.fromhex(address.replace(":", ""))


class Interface(ip_stack.Interface):
    """The TAP interface."""

    KIND = IFF_TAP_NO_PI

    def __init__(self, role: str) -> None:
        super().__init__(ip_stack.MTU[role])
        self.request(SIOCSIFHWADDR, struct.pack("H6s", ARPHRD_ETHER, binary(ADDRESSES[role])))


class Frames:
    """The frames of `ETHERTYPE` that the interface sends and receives."""

    def __init__(self, role: str) -> None:
        self.address = ADDRESSES[role]
        # The kernel takes the tag out of a frame, and tells only sockets for
        # any protocol of it. The filter keeps other frames out of the
        # queue: accept those whose half-word at 12 is `ETHERTYPE`.
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        program = ctypes.create_string_buffer(b"".join(
            struct.pack("=HBBI", *instruction) for instruction in (
                (0x28, 0, 0, 12), (0x15, 0, 1, ETHERTYPE), (0x06, 0, 0, 0xFFFF), (0x06, 0, 0, 0)
            )
        ))
        self.socket.setsockopt(
            socket.SOL_SOCKET, SO_ATTACH_FILTER,
            struct.pack("@HP", 4, ctypes.addressof(program)),
        )
        self.socket.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        self.socket.bind((ip_stack.INTERFACE.decode(), ETH_P_ALL))

    def send(
        self, destination: str, payload: bytes, size: int = MINIMUM,
        source: str | None = None, tag: int | None = None,
    ) -> None:
        """Sends `payload`, filled up to `size` bytes."""
        header = binary(destination) + binary(source or self.address)
        if tag is not None:
            header += struct.pack("!HH", VLAN, tag)
        header += struct.pack("!H", ETHERTYPE)
        self.socket.send(header + payload.ljust(size, b"\0"))

    def receive(self) -> tuple[str, bytes, str]:
        """The source and the payload of the next frame from the tunnel, and
        what it was: its destination and tag, if any, and size."""
        while True:
            data, ancillary, _, address = self.socket.recvmsg(65535, 256)
            # Not one that this host sent.
            if address[2] != socket.PACKET_OUTGOING:
                break
        words = ["broadcast" if data[:6] == binary(BROADCAST) else "unicast"]
        for level, kind, value in ancillary:
            if (level, kind) == (SOL_PACKET, PACKET_AUXDATA):
                status, _, _, _, _, tag, protocol = struct.unpack("=IIIHHHH", value[:20])
                if status & TP_STATUS_VLAN_VALID:
                    words.append(f"tag {protocol:04x}/{tag >> 13}/{tag & 0xFFF}")
        words.append(str(len(data) - 14))
        return data[6:12].hex(":"), data[14:].rstrip(b"\0"), " ".join(words)


def note_frames(frames: Frames) -> None:
    seen: list[str] = []
    while True:
        source, payload, kind = frames.receive()
        if payload != REPORT:
            seen.append(f"{payload.decode()} {source} {kind}")
            continue
        frames.send(BROADCAST, "\n".join(seen).encode(), tag=3 << 13 | 7)
        seen.clear()


def check_neighbor() -> str:
    """The address that ARP found for the target."""
    for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[0] == ip_stack.HOSTS[4]:
            return fields[3]
    return "none"


def check_frames() -> list[str]:
    """What the target got of a broadcast, a tagged frame, the largest one,
    one that is too large and one with a forged source, and how its answer
    came."""
    frames = Frames("source")
    frames.socket.settimeout(ip_stack.TIMEOUT)
    target = ADDRESSES["target"]
    frames.send(BROADCAST, b"broadcast")
    frames.send(target, b"tagged", MTU, tag=5 << 13 | 42)
    frames.send(target, b"largest", MTU)
    frames.send(target, b"too large", MTU + 1)
    frames.send(target, b"forged", source=FORGED)
    frames.send(target, REPORT)
    source, answer, kind = frames.receive()
    return [f"got: {line}" for line in answer.decode().split("\n")] + [
        f"answer: {source} {kind.rpartition(' ')[0]}"
    ]


def results(interface: Interface) -> str:
    text = ""
    for address in interface.addresses:
        version = 6 if ":" in address else 4
        if version == 6 and not ip_stack.has_ipv6():
            continue
        for name, check in (("udp", ip_stack.check_echo), ("tcp", ip_stack.check_tcp)):
            text += f"{version} {name}: {attempt(check, version)}\n"
    text += f"neighbor: {attempt(check_neighbor)}\n"
    lines = attempt(check_frames)
    return text + "".join(f"{line}\n" for line in ([lines] if isinstance(lines, str) else lines))


def attempt(check, *arguments):
    try:
        return check(*arguments)
    except OSError as error:
        return f"failed, {error}"


def main(arguments: list[str]) -> int:
    if arguments not in (["target"], ["source"]):
        print("usage: ethernet_stack.py <target | source>", file=sys.stderr)
        return 2
    role = arguments[0]
    interface = Interface(role)
    if role == "target":
        interface.bring_up(list(ip_stack.HOSTS.values()))
        ip_stack.serve_echo()
        threading.Thread(target=note_frames, args=(Frames(role),), daemon=True).start()
        interface.join()
    threading.Thread(target=interface.join, daemon=True).start()
    interface.assigned.wait()
    ip_stack.report(interface, results(interface))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
