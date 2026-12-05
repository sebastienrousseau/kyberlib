# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Pinned by digest (Scorecard Pinned-Dependencies); Dependabot's docker
# entry keeps it current.
FROM mcr.microsoft.com/devcontainers/rust:2.1-bookworm@sha256:99196945fec17043ebd2d802b01c9700a68e51722a009612fbc3ab31c1cf325d

RUN rustup component add clippy rustfmt llvm-tools-preview \
    && cargo install --locked cargo-deny cargo-machete
