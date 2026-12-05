<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# C2SP CCTV ML-KEM vectors

From <https://github.com/C2SP/CCTV/tree/main/ML-KEM> at commit
`f086168f404dd08d093929bc45e5c25cd1fb1a05` (fetched 2026-12-05),
CC0 1.0. Used by `tests/test_cctv.rs` (WP-K8).

| File | Upstream | Contents |
| --- | --- | --- |
| `strcmp-ML-KEM-*.txt` | `ML-KEM/strcmp/ML-KEM-*.txt`, verbatim | Decapsulation with a ciphertext that a `strcmp()`-style compare would accept |
| `modulus-ML-KEM-*-base.hex` | derived from `ML-KEM/modulus/ML-KEM-*.txt.gz` | The base key of each modulus file (see below) |

## Modulus vectors

Upstream ships 775, 780 and 1,040 invalid encapsulation keys as
`.gz` files (1.2 to 3.3 MB uncompressed). Each line is one base key with
a single coefficient set to a value in `q..4096`, in the order
`modulus.go` writes them. Rather than vendor the files or add a gzip
dependency, the test regenerates every line from the base key and that
order, checks the SHA3-256 of the regenerated file against the digest
of the upstream file below, and requires encapsulation to refuse
every key (the FIPS 203 §7.2 modulus check).

| Set | Upstream `.gz` SHA-256 | Uncompressed SHA3-256 |
| --- | --- | --- |
| ML-KEM-512 | `4292314fd44bb211a27ef38273dcac32f602601c2f65b15a69773221227bf298` | `343050359c5b386ab3120fc4b18b7650374e2bd67d83581b5a8dbd8eb41a4162` |
| ML-KEM-768 | `22308df988866e2731c9b79bfa0ce754ea962a77b198436d56bde6481a526af7` | `932e167df08ca764cb68cb7248c7bd9629f2272b16415502daaf22c7cefa349d` |
| ML-KEM-1024 | `5792e788280ecdf5be7bfd2d8b66e18a0f9b9c80f4beb1d801fd27d20e882bf7` | `ff05ed361eaf9a155b862d4dff49d0d9e760c47bef6d628716e66b4582d70bf8` |

To refresh: download the three `.gz` files, take each coefficient's
most common value across the lines as the base, and confirm the test's
digests still match.

## Not vendored: draft-only vectors

Upstream's ML-KEM directory targets the FIPS 203 *initial public draft*
(its README says so). The draft derives `(rho, sigma) = G(d)`; final
FIPS 203 uses `G(d || k)`. Two upstream sets depend on that step and so
do not apply to final ML-KEM:

- `unluckysample/`: checked on 2026-12-05 with an independent Python
  key generation, every `ek` matches the draft rule and none matches
  the final one. Under the final rule the `d` values no longer force
  extra XOF reads, so there is nothing to test.
- The accumulated pq-crystals hashes (`845913ea…`, `f7db260e…`,
  `47ac888f…`) are draft hashes for the same reason.

`tests/test_cctv.rs` instead runs Go `crypto/mlkem`'s final-standard
`TestAccumulated` (ML-KEM-768, 100 and 10,000 tests), whose expected
hashes are taken from `src/crypto/mlkem/mlkem_test.go` at golang/go
commit `296a8a300c993908ea2ad2237f8f2c3db02981f8`. It needs no data
file; inputs come from SHAKE-128 with an empty input.
