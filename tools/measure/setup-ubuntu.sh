#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Installs what the M1 step 8 measurement needs on a fresh Ubuntu 24.04 server:
# the compilers corpus.sh uses, Rust, and what bn-export.sh needs to run Binary
# Ninja Free on an invisible screen (Xvfb, xdotool, Qt's X libraries), Ghidra
# 12.2 with the Java 25 it needs (ghidra-export.sh), angr 10.0.8 in a venv
# (angr-export.sh) and rizin 0.9.1 (rizin-export.sh). Binary Ninja Free itself
# is not downloaded here: get it from binary.ninja and unpack it to
# /opt/binaryninja-free.
#
#   tools/measure/setup-ubuntu.sh
set -eu

# Ubuntu's needrestart restarts services after every apt-get install, and with no
# terminal to ask it does so without asking. A measurement run started as a
# service (systemd-run) would be killed halfway through, losing the exports in
# progress. List what needs restarting instead, before the first install.
if [ -d /etc/needrestart ]; then
    sudo mkdir -p /etc/needrestart/conf.d
    echo "\$nrconf{restart} = 'l';" | sudo tee /etc/needrestart/conf.d/fulgurite.conf >/dev/null
fi

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
    build-essential gcc-multilib g++-multilib clang lld llvm \
    libc6-dev-arm64-cross libgcc-13-dev-arm64-cross libstdc++-13-dev-arm64-cross \
    binutils-aarch64-linux-gnu \
    mingw-w64 golang-go \
    curl git unzip xz-utils perl pkg-config m4 bison \
    xvfb xdotool imagemagick python3 \
    libgl1 libegl1 libfontconfig1 libdbus-1-3 libxkbcommon-x11-0 libxcb-cursor0 \
    libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-shape0 \
    libxcb-xinerama0 libxcb-xkb1 \
    openjdk-25-jdk-headless python3-venv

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

# angr, every package pinned with its hashes (tools/measure/angr/requirements.txt,
# made for Python 3.12 on x86-64 Linux, Ubuntu 24.04's Python). Two of them
# (arpy, mulpyplexer) are published only as source, so the build tools are
# pinned and hash-checked too (build-requirements.txt) and used without build
# isolation: nothing is fetched unchecked.
here=$(cd "$(dirname "$0")" && pwd)
if [ ! -x /opt/angr-venv/bin/python ]; then
    sudo python3 -m venv /opt/angr-venv
    sudo /opt/angr-venv/bin/pip install --quiet --require-hashes --no-deps \
        -r "$here/angr/build-requirements.txt"
    sudo /opt/angr-venv/bin/pip install --quiet --require-hashes --no-deps \
        --no-build-isolation -r "$here/angr/requirements.txt"
fi
/opt/angr-venv/bin/python -I -c 'import angr; print("angr", angr.__version__)'

# rizin, the official static build, checked against the SHA-256 its release
# page gives. Installed to /opt/rizin-v0.9.1, with /usr/local/bin/rizin pointing
# to it.
rizin_tar=rizin-v0.9.1-static-x86_64.tar.xz
rizin_sha256=9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf
if [ ! -d /opt/rizin-v0.9.1 ]; then
    dl=$(mktemp -d)
    curl -sSfL -o "$dl/$rizin_tar" \
        "https://github.com/rizinorg/rizin/releases/download/v0.9.1/$rizin_tar"
    echo "$rizin_sha256  $dl/$rizin_tar" | sha256sum -c -
    sudo mkdir -p /opt/rizin-v0.9.1
    sudo tar xJf "$dl/$rizin_tar" -C /opt/rizin-v0.9.1
    rm -rf "$dl"
fi
rizin_bin=$(find /opt/rizin-v0.9.1 -type f -name rizin -perm -u+x | head -n1)
[ -n "$rizin_bin" ] || { echo "error: no rizin executable in /opt/rizin-v0.9.1" >&2; exit 1; }
sudo ln -sfn "$rizin_bin" /usr/local/bin/rizin
rizin -v | head -n1

if ! command -v cargo >/dev/null; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi

echo "done; open a new shell (or run: . ~/.cargo/env) so cargo is on PATH"
