# kyberlib-simd

> Last Updated: 2026-12-16

SIMD kernels for [kyberlib](https://crates.io/crates/kyberlib), the
pure-Rust FIPS 203 ML-KEM library.

kyberlib itself is `#![forbid(unsafe_code)]`. Choosing vector code at
run time needs `unsafe` in Rust, so that code lives here, behind a safe
API: each function either does its work and returns `true`, or does
nothing and returns `false`, and the caller runs its own scalar code.
kyberlib's tests check that both give the same bytes.

| Kernel                                | x86_64                 | aarch64          | Elsewhere |
|---------------------------------------|------------------------|------------------|-----------|
| Keccak-f[1600], four states           | AVX-512VL, else AVX2   | NEON + FEAT_SHA3 | declines  |
| NTT and inverse NTT                   | AVX2                   | NEON             | declines  |
| Basemul, summed over the module rank  | AVX2                   | NEON             | declines  |
| Keccak-f[1600], one state             | AVX-512VL              | NEON + FEAT_SHA3 | declines  |
| Matrix rejection sampling             | AVX2                   | NEON             | declines  |
| CBD with eta = 2 (secret noise)       | AVX2                   | NEON             | declines  |
| CBD with eta = 3 (secret noise)       | declines               | NEON             | declines  |
| Compress and pack, d = 10 or 11       | AVX2                   | NEON             | declines  |

kyberlib uses this crate through its `simd` feature, on by default. For
a build with no `unsafe` code in kyberlib's own crates, turn it off:

```toml
kyberlib = { version = "0.0.27", default-features = false, features = ["std"] }
```

With `std`, the CPU's features are detected at run time. Without it, a
kernel runs only when the build targets its features (for example
`-C target-feature=+avx2`). On aarch64, NEON is part of the base
architecture, and Apple targets also enable FEAT_SHA3.

The rules for the `unsafe` code are in `src/lib.rs`: a vector function
runs only after detection says the CPU and OS support every feature it
uses, memory is touched only through references to fixed-size arrays,
and no branch or memory index depends on the data.

## Licence

Dual-licensed under [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT),
at your option.
