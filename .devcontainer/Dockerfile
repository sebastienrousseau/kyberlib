# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Pinned by digest (Scorecard Pinned-Dependencies); Dependabot's docker
# entry keeps it current.
FROM mcr.microsoft.com/devcontainers/rust:2.1-bookworm@sha256:99196945fec17043ebd2d802b01c9700a68e51722a009612fbc3ab31c1cf325d

# cargo install runs as root and would leave a root-owned download cache
# in /usr/local/cargo that the `vscode` user cannot write; the base image
# has none, so drop it.
RUN rustup component add clippy rustfmt llvm-tools-preview \
    && cargo install --locked cargo-deny cargo-machete \
    && rm -rf /usr/local/cargo/registry /usr/local/cargo/git
