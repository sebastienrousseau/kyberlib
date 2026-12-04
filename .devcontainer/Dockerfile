# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
FROM mcr.microsoft.com/devcontainers/rust:1-1-bookworm

RUN rustup component add clippy rustfmt llvm-tools-preview \
    && cargo install --locked cargo-deny cargo-machete
