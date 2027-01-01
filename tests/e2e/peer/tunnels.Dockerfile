# Python peer of the IP and the Ethernet proxying scenarios
# (tests/e2e/tunnels.py, tests/e2e/ethernet.py): ip_stack.py and
# ethernet_stack.py, which join a TUN or a TAP interface of the container's
# kernel to a whitetext peer. It needs only the standard library. The
# harness gives it /dev/net/tun and NET_ADMIN, which take root in the
# container.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY ip_stack.py ethernet_stack.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp
