<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Verifying Releases and Commits

Every `kyberlib` release produces signed `.crate` archives, CycloneDX 1.5 SBOMs, CycloneDX 1.6 CBOMs, SHA-256 / SHA-512 checksums, SLSA Level 3 build provenance attestations, and keyless Cosign bundles.

## 1. Download release assets

Replace `0.0.19` with the version you are verifying:

```bash
gh release download v0.0.19 -R sebastienrousseau/kyberlib \
  --pattern 'kyberlib-0.0.19.crate*' --pattern 'SHA256SUMS'
```

## 2. Verify SHA-256 checksums

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
```

## 3. Verify SLSA Level 3 provenance

```bash
gh attestation verify --owner sebastienrousseau kyberlib-0.0.19.crate
```

## 4. Verify Cosign keyless signature

```bash
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/sebastienrousseau/kyberlib/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle kyberlib-0.0.19.crate.cosign-bundle.json \
  kyberlib-0.0.19.crate
```

## 5. Verify Git commits and tags

Signed commits and tags can be verified against [`KEYS.asc`](../KEYS.asc) using Git's SSH `allowedSignersFile`:

```bash
git -c gpg.ssh.allowedSignersFile=KEYS.asc verify-tag v0.0.19
git -c gpg.ssh.allowedSignersFile=KEYS.asc log --show-signature -n 5
```
