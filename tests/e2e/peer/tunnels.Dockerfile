# Python peers of the IP proxying scenarios (tests/e2e/tunnels.py):
# ip_stack.py, which joins a TUN interface of the container's kernel to a
# whitetext peer, and of the bound UDP proxying ones (tests/e2e/binds.py):
# bind_peer.py. They need only the standard library. The harness gives
# ip_stack.py /dev/net/tun and NET_ADMIN, which take root in the container.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY bind_peer.py ip_stack.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp
