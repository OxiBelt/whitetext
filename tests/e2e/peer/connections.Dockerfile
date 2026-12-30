# Node.js peer of the connection scenarios (tests/e2e/connections.py): the
# HTTP/2 client and server of connections_peer.mjs, which need no package.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
COPY connections_peer.mjs /opt/whitetext-e2e/
USER 65532:65532
WORKDIR /tmp
# Node.js as the first process does not end on signals by itself; the
# harness kills its servers.
CMD ["node", "--version"]
