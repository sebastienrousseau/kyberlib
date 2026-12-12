# Wire-format specification

> Last Updated: 2026-12-12

Byte-accurate description of every wire-format string this
crate emits and consumes. Originally written against
[`draft-ietf-tls-ecdhe-mlkem-04`][draft] (Feb 2026), which has
since been published as **[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)**.

## RFC 10024 reconciliation

Checked clause by clause against RFC 10024 (August 2026, Standards
Track) on 2026-12-12. The RFC has six normative statements, all in
§4.2 and §4.3, and no test vectors. kyberlib-hybrid returns errors; the
TLS stack that uses it sends the alert. The table gives the error each
check returns and the alert the RFC asks for.

| RFC 10024 | Requirement | kyberlib-hybrid | Error → alert | Test |
| :--- | :--- | :--- | :--- | :--- |
| §4.1, §7.1–§7.3 | Codepoints `0x11EC`, `0x11EB`, `0x11ED`; share layout and order | Constants and layouts below | — | `smoke.rs`, `lib.rs` unit tests; `rustls_interop.rs` for all three groups |
| §4.2 ¶4 | Server MUST run the FIPS 203 §7.2 check on the client's encapsulation key | `Server::encapsulate` | `InvalidKey` → `illegal_parameter` | `input_checks.rs::server_rejects_unreduced_mlkem_key`; `secp_input_checks.rs::{p256,p384}::server_rejects_unreduced_mlkem_key` |
| §4.2 ¶5 | Client MUST check the ciphertext length | `Client::decapsulate` checks the whole server share length, which fixes the ciphertext length | `InvalidInput` → `illegal_parameter` | `round_trip.rs::client_decapsulate_rejects_wrong_length_server_share`; `secp_input_checks.rs::{p256,p384}::client_rejects_bad_point_and_length` |
| §4.2 ¶5 | Any other ML-KEM decapsulation failure MUST abort with `internal_error` | Pure Rust: decapsulation cannot fail (implicit rejection). `fips`: an AWS-LC failure is returned, never replaced by the pure-Rust result | `Decapsulation` → `internal_error` | `secp.rs::tests::p384_backend_failure_is_decapsulation` (run by the CI job "FIPS backend (aws-lc-rs)") |
| §4.2 ¶6 | Both peers MUST process the ECDHE share with all validity checks (RFC 9846 §4.3.8.2) | P-256 / P-384: uncompressed SEC 1 encoding only; off-curve points and the identity refused. X25519: 32-byte share | `InvalidKey` (bad point) or `InvalidInput` (bad length) → `illegal_parameter` | `secp_input_checks.rs::{p256,p384}::{server_rejects_off_curve_point, server_rejects_compressed_or_identity_encoding, client_rejects_bad_point_and_length}` |
| §4.3 ¶4 | Both peers MUST reject an all-zero X25519 shared secret | `was_contributory()` on both sides | `InvalidKey` → `illegal_parameter` | `input_checks.rs::{server,client}_rejects_low_order_x25519_share` |

Every `InvalidInput` and `InvalidKey` maps to `illegal_parameter`, and
`Decapsulation` and `RandomBytesGeneration` map to `internal_error`. On
the client, ML-KEM failures are converted to `Decapsulation`, so a
backend failure can never be read as a bad peer share.

What the RFC leaves open, and what this crate does:

- **No test vectors in the RFC.** X25519MLKEM768 and SecP256r1MLKEM768
  are checked against rustls 0.23 (aws-lc-rs) hybrids. rustls has no
  SecP384r1MLKEM1024, so its fixtures combine rustls's `SECP384R1` and
  `MLKEM1024` groups in the RFC layout: each component is checked
  against an independent implementation, the concatenation against the
  RFC text.
- **Client-side encapsulation-key check.** The RFC asks only the server
  to check. The client generated its own key, so there is nothing to
  check.
- **Randomness.** The RFC's lower-case "should" on RNGs (§6) is met by
  taking a caller-supplied `CryptoRng`.
- **Codepoints `0x6399` and `0x639A`** (the Kyber drafts, obsoleted by
  §7.4) are not implemented.

## X25519MlKem768 — codepoint `0x11EC`

### Client share (sent by client in `key_share` extension)

```text
client_share := ek_mlkem768   ‖  pk_x25519
             := 1184 B         ‖  32 B            = 1216 B
```

* `ek_mlkem768`: the ML-KEM-768 encapsulation key, raw,
  as produced by `MlKem768::generate(...).1.as_bytes()`.
* `pk_x25519`: the X25519 public key,
  `x25519_dalek::PublicKey::from(&sk).as_bytes()`.

### Server share (sent by server in `key_share` extension)

```text
server_share := ct_mlkem768   ‖  pk_x25519
             := 1088 B         ‖  32 B            = 1120 B
```

Both shares lead with the ML-KEM component. X25519MLKEM768 is
the one group in RFC 10024 that puts ML-KEM first (§4.1); the
`SecP*` groups put the ECDH share first. Verified against rustls 0.23 (aws-lc-rs) by
`tests/rustls_interop.rs`.

Both peers reject an all-zero X25519 shared secret
(RFC 10024 §4.3, citing RFC 9846 §7.4.2), and the server runs the
FIPS 203 §7.2 modulus check on the client's ML-KEM key (§4.2).

### Combined shared secret

```text
hybrid_ss := ss_mlkem768  ‖  ss_x25519
          := 32 B          ‖  32 B               = 64 B
```

Both halves are produced by their respective primitives
*before* concatenation. Neither half is HKDF'd or hashed
before the concat — TLS 1.3 will do its own HKDF-Extract.

## SecP256r1MlKem768 — codepoint `0x11EB`

The `SecP*` groups put the ECDH component first everywhere
(RFC 10024 §4.1–§4.3). Verified against rustls 0.23's
`SECP256R1MLKEM768` by `tests/rustls_interop.rs`.

```text
client_share := pk_p256_uncompressed  ‖  ek_mlkem768
             := 65 B                    ‖  1184 B  = 1249 B
server_share := pk_p256_uncompressed  ‖  ct_mlkem768
             := 65 B                    ‖  1088 B  = 1153 B
hybrid_ss    := ss_p256               ‖  ss_mlkem768
             := 32 B                    ‖  32 B    = 64 B
```

* `pk_p256_uncompressed`: SEC 1 uncompressed point,
  `0x04 ‖ X ‖ Y`. Compressed points, off-curve points and the
  identity are rejected with `InvalidKey`.
* `ss_p256`: the X coordinate of the ECDH point, big-endian
  (RFC 10024 §4.3; RFC 9846 §7.4.2).

## SecP384r1MlKem1024 — codepoint `0x11ED`

```text
client_share := pk_p384_uncompressed  ‖  ek_mlkem1024
             := 97 B                    ‖  1568 B  = 1665 B
server_share := pk_p384_uncompressed  ‖  ct_mlkem1024
             := 97 B                    ‖  1568 B  = 1665 B
hybrid_ss    := ss_p384               ‖  ss_mlkem1024
             := 48 B                    ‖  32 B    = 80 B
```

rustls has no `SecP384r1MLKEM1024` group, so the interop vectors
for it combine rustls's `SECP384R1` and `MLKEM1024` groups in the
layout above: the components are checked against an independent
implementation, the concatenation against the RFC text.

## X-Wing — draft-connolly-cfrg-xwing-kem-11

A complete KEM rather than a TLS group: one 32-byte secret,
usable as the KEM in HPKE.

```text
decapsulation key := seed (32 B), expanded with SHAKE256 to
                     d (32) ‖ z (32) ‖ sk_X (32)
encapsulation key := pk_mlkem768 ‖ pk_x25519        = 1216 B
ciphertext        := ct_mlkem768 ‖ ct_x25519        = 1120 B
shared secret     := SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ 5c2e2f2f5e5c)
```

All three draft Appendix C vectors pass (`src/xwing.rs` tests).
