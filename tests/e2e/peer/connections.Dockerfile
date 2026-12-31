# Node.js peer of the connection scenarios (tests/e2e/connections.py): the
# HTTP/2 client and server of connections_peer.mjs, which need no package.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
COPY connections_peer.mjs /opt/whitetext-e2e/
USER 65532:65532
WORKDIR /tmp
# Node.js as the first process does not end on signals by itself; the
# harness kills its servers.
CMD ["node", "--version"]
