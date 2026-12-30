# Peer of the delta encoding scenarios (tests/e2e/deltas.py): delta_peer.py,
# a client on curl and a server on Python's standard library, which make and
# apply `vcdiff` with xdelta3 and `diffe` with GNU diff and ed. The packages
# are not pinned: Ubuntu keeps only the current ones of the release.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
    && apt-get install --yes --no-install-recommends curl diffutils ed python3 xdelta3 \
    && rm -rf /var/lib/apt/lists/*
COPY delta_peer.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
