#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Installs what the M1 step 8 measurement needs on a fresh Ubuntu 24.04 server:
# the compilers corpus.sh uses, and Rust.
#
#   tools/measure/setup-ubuntu.sh
set -eu

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
    build-essential gcc-multilib g++-multilib clang lld llvm \
    libc6-dev-arm64-cross libgcc-13-dev-arm64-cross libstdc++-13-dev-arm64-cross \
    binutils-aarch64-linux-gnu \
    mingw-w64 golang-go \
    curl git unzip xz-utils perl pkg-config

if ! command -v cargo >/dev/null; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi

echo "done; open a new shell (or run: . ~/.cargo/env) so cargo is on PATH"
