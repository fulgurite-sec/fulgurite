#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Installs what the M1 step 8 measurement needs on a fresh Ubuntu 24.04 server:
# the compilers corpus.sh uses, Rust, and what bn-export.sh needs to run Binary
# Ninja Free on an invisible screen (Xvfb, xdotool, Qt's X libraries), and Ghidra
# 12.2 with the Java 25 it needs (ghidra-export.sh). Binary Ninja Free itself is
# not downloaded here: get it from binary.ninja and unpack it to
# /opt/binaryninja-free.
#
#   tools/measure/setup-ubuntu.sh
set -eu

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
    build-essential gcc-multilib g++-multilib clang lld llvm \
    libc6-dev-arm64-cross libgcc-13-dev-arm64-cross libstdc++-13-dev-arm64-cross \
    binutils-aarch64-linux-gnu \
    mingw-w64 golang-go \
    curl git unzip xz-utils perl pkg-config \
    xvfb xdotool imagemagick python3 \
    libgl1 libegl1 libfontconfig1 libdbus-1-3 libxkbcommon-x11-0 libxcb-cursor0 \
    libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-shape0 \
    libxcb-xinerama0 libxcb-xkb1 \
    openjdk-25-jdk-headless

# Ghidra, the official release, checked against the SHA-256 its release page
# gives. Installed to /opt/ghidra_12.2_PUBLIC, with /opt/ghidra pointing to it.
ghidra_zip=ghidra_12.2_PUBLIC_20261016.zip
ghidra_sha256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
if [ ! -x /opt/ghidra_12.2_PUBLIC/support/analyzeHeadless ]; then
    dl=$(mktemp -d)
    curl -sSfL -o "$dl/$ghidra_zip" \
        "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/$ghidra_zip"
    echo "$ghidra_sha256  $dl/$ghidra_zip" | sha256sum -c -
    sudo unzip -q "$dl/$ghidra_zip" -d /opt
    rm -rf "$dl"
fi
sudo ln -sfn /opt/ghidra_12.2_PUBLIC /opt/ghidra

if ! command -v cargo >/dev/null; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi

echo "done; open a new shell (or run: . ~/.cargo/env) so cargo is on PATH"
