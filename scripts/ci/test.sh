#!/usr/bin/env bash
# Run the unit tests of the Rust workflow's test jobs: the whole workspace
# with every feature, then the feature sets that the workspace build does
# not cover (each crate with no default features and with single features).
#
# The toolchain is whatever `cargo` selects (rust-toolchain.toml or
# RUSTUP_TOOLCHAIN, see scripts/ci/install-rust.sh), and the target is the
# host's unless CARGO_BUILD_TARGET names another.
#
# Every feature set links the more than 100 test binaries of `whitetext`
# again (about 800 MB on x86-64), and no later run uses them. All sets
# together can fill the disk of a runner, which the linker reports as SIGBUS,
# so the build output of `whitetext` is removed after each run. The
# dependencies stay built.
set -euo pipefail

run() {
  echo "+ cargo test $*" >&2
  cargo test "$@"
  # Only frees space: a failure here (such as a file still open on Windows)
  # is no test failure.
  cargo clean -p whitetext --locked ||
    echo "warning: the build output of whitetext was not removed" >&2
}

run --workspace --all-features --locked
run -p whitetext-h2 --no-default-features --locked
run -p whitetext-h2 --no-default-features --features webtransport --locked
run -p whitetext --no-default-features --locked
run -p whitetext --no-default-features --features h1 --locked
run -p whitetext --no-default-features --features h2 --locked
run -p whitetext --no-default-features --features secondary-certificates --locked
run -p whitetext --no-default-features --features h1,secondary-certificates --locked
run -p whitetext --no-default-features --features h1,ws --locked
run -p whitetext --features ws --locked
run -p whitetext --no-default-features --features h1,query --locked
run -p whitetext --no-default-features --features h1,incremental --locked
run -p whitetext --no-default-features --features h1,immutable --locked
run -p whitetext --no-default-features --features h1,stale-content --locked
run -p whitetext --no-default-features --features h1,cache,cache-status --locked
run -p whitetext --no-default-features --features h1,targeted-cache-control --locked
run -p whitetext --no-default-features --features h1,cache-groups --locked
run -p whitetext --no-default-features --features h1,live-ranges --locked
run -p whitetext --no-default-features --features h1,memento --locked
run -p whitetext --no-default-features --features h1,forwarded --locked
run -p whitetext --no-default-features --features h1,proxy-status --locked
run -p whitetext --no-default-features --features h1,cdn-loop --locked
run -p whitetext --no-default-features --features h1,client-cert --locked
run -p whitetext --no-default-features --features h1,client-cert,tls --locked
run -p whitetext --no-default-features --features h1,well-known --locked
run -p whitetext --no-default-features --features h1,capsule --locked
run -p whitetext --no-default-features --features h1,connect-udp --locked
run -p whitetext --no-default-features --features h1,connect-udp-ecn-dscp --locked
run -p whitetext --no-default-features --features h1,connect-tcp --locked
run -p whitetext --no-default-features --features h1,connect-ip --locked
run -p whitetext --no-default-features --features h1,datagram-compression --locked
run -p whitetext --no-default-features --features h1,connect-udp,datagram-compression --locked
run -p whitetext --no-default-features --features h1,connect-ip,datagram-compression --locked
run -p whitetext --no-default-features --features webtransport --locked
run -p whitetext --no-default-features --features h1,webtransport --locked
run -p whitetext --no-default-features --features h1,bhttp --locked
run -p whitetext --no-default-features --features h1,webdav --locked
run -p whitetext --no-default-features --features h1,webdav-sync --locked
run -p whitetext --no-default-features --features h1,caldav --locked
run -p whitetext --no-default-features --features h1,carddav --locked
run -p whitetext --no-default-features --features h1,caldav-scheduling --locked
run -p whitetext --no-default-features --features h1,pre-denied --locked
run -p whitetext --no-default-features --features h1,no-vary-search --locked
run -p whitetext --no-default-features --features h1,resumable-upload --locked
run -p whitetext --no-default-features --features h1,cookie --locked
run -p whitetext --no-default-features --features h1,hsts --locked
run -p whitetext --no-default-features --features h1,credential-protection --locked
run -p whitetext --no-default-features --features h1,client-hints,tls --locked
run -p whitetext --no-default-features --features h1,json,cbor --locked
run -p whitetext-core --no-default-features --features delta-codings --locked
run -p whitetext --no-default-features --features h1,delta-codings --locked
run -p whitetext --no-default-features --features h1,cache,delta-codings --locked
run -p whitetext --no-default-features --features h1,cache,cache-status,stale-content,no-vary-search,delta-codings,gzip,deflate --locked
run -p whitetext --no-default-features --features h1,h2,delta-codings,gzip,deflate,unencoded-digest,rustcrypto --locked
run -p whitetext --no-default-features --features h1,json-patch,json-merge-patch --locked
run -p whitetext --no-default-features --features h1,tls --locked
run -p whitetext --no-default-features --features h1,tls,alt-svc --locked
run -p whitetext --no-default-features --features h1,tls,early-data --locked
run -p whitetext --features tls --locked
run -p whitetext --no-default-features --features h1,multipart --locked
run -p whitetext --no-default-features --features multipart --locked
run -p whitetext --no-default-features --features h1,form-data --locked
run -p whitetext --no-default-features --features form-data --locked
run -p whitetext --no-default-features --features h1,basic --locked
run -p whitetext --no-default-features --features h1,bearer --locked
run -p whitetext --no-default-features --features h1,digest-auth,rustcrypto --locked
run -p whitetext --no-default-features --features h1,concealed,rustcrypto --locked
run -p whitetext --no-default-features --features h1,scram,rustcrypto --locked
run -p whitetext --no-default-features --features h1,mutual,rustcrypto --locked
run -p whitetext --no-default-features --features h1,hoba,rustcrypto --locked
run -p whitetext --no-default-features --features h1,ece,rustcrypto --locked
run -p whitetext --no-default-features --features h1,signatures,rustcrypto --locked
run -p whitetext --no-default-features --features h1,tls,web-bot-auth,rustcrypto --locked
run -p whitetext --no-default-features --features h1,digest-fields,rustcrypto --locked
run -p whitetext --no-default-features --features h1,unencoded-digest,rustcrypto --locked
run -p whitetext --no-default-features --features h1,digest-problem-types,rustcrypto --locked
run -p whitetext --no-default-features --features h1,gzip,zstd --locked
run -p whitetext --no-default-features --features h1,gzip,compression-dictionary --locked
run -p whitetext-compression --no-default-features --locked
run -p whitetext-compression --no-default-features --features gzip --locked
run -p whitetext-compression --no-default-features --features deflate --locked
run -p whitetext-compression --no-default-features --features brotli --locked
run -p whitetext-compression --no-default-features --features zstd --locked
run -p whitetext-compression --no-default-features --features dictionary --locked
run -p whitetext-security --no-default-features --locked
run -p whitetext-security --no-default-features --features basic --locked
run -p whitetext-security --no-default-features --features bearer --locked
run -p whitetext-security --no-default-features --features concealed --locked
run -p whitetext-security --no-default-features --features digest-auth --locked
run -p whitetext-security --no-default-features --features digest-fields --locked
run -p whitetext-security --no-default-features --features unencoded-digest,rustcrypto --locked
run -p whitetext-security --no-default-features --features digest-problem-types --locked
run -p whitetext-security --no-default-features --features digest-problem-types,rustcrypto --locked
run -p whitetext-security --no-default-features --features ece --locked
run -p whitetext-security --no-default-features --features precis --locked
run -p whitetext-security --no-default-features --features signatures --locked
run -p whitetext-security --no-default-features --features scram --locked
run -p whitetext-security --no-default-features --features hoba --locked
run -p whitetext-security --no-default-features --features mutual --locked
run -p whitetext-security --no-default-features --features jwk --locked
run -p whitetext-security --no-default-features --features web-bot-auth --locked
