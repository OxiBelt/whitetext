# whitetext-compression

The HTTP content codings (RFC 9110 §8.4.1) of whitetext, without I/O.
Applications normally use them through the
[`whitetext`](https://crates.io/crates/whitetext) crate.

The formats come from
[`titanium-press`](https://crates.io/crates/titanium-press). This crate adds
what HTTP needs: a decoder for one coding or for all those of a
`Content-Encoding`, with a limit on the decoded size, an encoder, and the
choice of a response's coding from the request's `Accept-Encoding`, with the
changes to the response's fields that follow from it.

| Feature | Coding | Format |
|---|---|---|
| `gzip` | `gzip`, `x-gzip` | RFC 1952 |
| `deflate` | `deflate` | zlib (RFC 1950) around DEFLATE (RFC 1951) |
| `brotli` | `br` | RFC 7932 |
| `zstd` | `zstd` | RFC 8878, windows of at most 8 MB (RFC 9659) |

The feature `dictionary`, off by default, adds Compression Dictionary
Transport (RFC 9842): the fields that negotiate a dictionary, a client's
store of dictionaries and the decoders of the codings `dcz` and, with
`brotli`, `dcb`. Encoding them is not supported.

The codings are on by default, and so is `std`, which finds the processor's
instructions at run time. Without `std` the crate is `no_std` with `alloc`.
The `compress` coding (LZW) is not supported. See the
[project README](https://github.com/OxiBelt/whitetext#readme).

On x86-64, the x86-64-v3 CPU level is required (AVX2, BMI2 and FMA, among
others; Intel Haswell, AMD Excavator and later): the crates do not compile
for x86-64 below it. Add `-C target-cpu=x86-64-v3` to the rustc flags of
x86-64 builds, for example in the application's `.cargo/config.toml`:

```toml
[target.'cfg(target_arch = "x86_64")']
rustflags = ["-C", "target-cpu=x86-64-v3"]
```

Rust 1.101.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/whitetext/blob/main/LICENSE).
