# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Pinned by digest (Scorecard Pinned-Dependencies); Dependabot's docker
# entry keeps it current.
FROM mcr.microsoft.com/devcontainers/rust:1-1-bookworm@sha256:fc57fb865035c5395e85246c8842b071ced6e7cde727b3c98abbcc794eaf4759

RUN rustup component add clippy rustfmt llvm-tools-preview \
    && cargo install --locked cargo-deny cargo-machete
