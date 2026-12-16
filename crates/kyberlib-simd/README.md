# kyberlib-simd

> Last Updated: 2026-12-16

SIMD kernels for [kyberlib](https://crates.io/crates/kyberlib), the
pure-Rust FIPS 203 ML-KEM library.

kyberlib itself is `#![forbid(unsafe_code)]`. Choosing vector code at
run time needs `unsafe` in Rust, so that code lives here, behind a safe
API: each function either does its work and returns `true`, or does
nothing and returns `false`, and the caller runs its own scalar code.
kyberlib's tests check that both give the same bytes.

| Kernel                          | x86_64 with AVX2 | Elsewhere |
|---------------------------------|------------------|-----------|
| Keccak-f[1600], four states     | yes              | declines  |

kyberlib uses this crate through its `simd` feature, on by default. For
a build with no `unsafe` code in kyberlib's own crates, turn it off:

```toml
kyberlib = { version = "0.0.25", default-features = false, features = ["std"] }
```

With `std`, AVX2 is detected at run time. Without it, AVX2 is used only
when the build targets it (`-C target-feature=+avx2`).

The rules for the `unsafe` code are in `src/lib.rs`: an AVX2 function
runs only after detection says the CPU and OS support it, memory is
touched only through references to fixed-size arrays, and no branch or
memory index depends on the data.

## Licence

Dual-licensed under [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT),
at your option.
