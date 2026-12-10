#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0
"""Turns a tool's raw function export into the measurement's list format, in the
file's own addresses. Used by ghidra-export.sh, angr-export.sh and
rizin-export.sh.

    rebase-list.py TOOL HEADER EXPORT BINARY > BINARY.<tool>.txt

EXPORT, written by the tool's exporter, has three kinds of lines:

    # version 12.2
    # block .text 0x102040        a loaded section, in the tool's addresses
    0x102480 main                 a function's entry, in the tool's addresses

A tool may load the binary at another base (Ghidra a position-independent ELF
at 0x100000, angr at 0x400000). The offset is the difference between the block
addresses in the export and the same sections in the file (llvm-objdump -h);
every section both list must agree on it, or nothing is written. An export
with no functions gives a list with none (the tool found nothing).

HEADER is the first comment line, with {version} replaced. Prints:

    # ghidra Ghidra 12.2, analyzeHeadless default analysis
    # ghidra offset 0x100000 subtracted
    0x2480 main
"""
import subprocess
import sys


def file_sections(binary):
    """Section name to address, from llvm-objdump -h, for allocated sections."""
    text = subprocess.run(
        ["llvm-objdump", "-h", binary], capture_output=True, text=True, check=True
    ).stdout
    out = {}
    for line in text.splitlines():
        # Idx Name Size VMA Type
        f = line.split()
        if len(f) >= 4 and f[0].isdigit():
            vma = int(f[3], 16)
            if vma:
                out.setdefault(f[1], vma)
    return out


def main():
    if len(sys.argv) != 5:
        sys.exit("usage: rebase-list.py TOOL HEADER EXPORT BINARY")
    tool, header, export, binary = sys.argv[1:]
    version = None
    blocks = {}
    functions = []
    with open(export, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("# version "):
                version = line[len("# version "):]
            elif line.startswith("# block "):
                _, _, name, start = line.split(" ", 3)
                blocks.setdefault(name, int(start, 16))
            elif line.startswith("0x"):
                addr, _, name = line.partition(" ")
                functions.append((int(addr, 16), name))
    if version is None:
        sys.exit("no version line in the export")
    if not functions:
        # Finding nothing is the tool's result, not a failure: an empty list,
        # which the scorer counts with nothing found.
        print(f"# {tool} {header.replace('{version}', version)}")
        print(f"# {tool} found no functions")
        return

    theirs = file_sections(binary)
    offsets = {blocks[s] - theirs[s] for s in blocks.keys() & theirs.keys()}
    if len(offsets) != 1:
        sys.exit(f"cannot work out the load offset (sections in common give {sorted(offsets)})")
    offset = offsets.pop()

    print(f"# {tool} {header.replace('{version}', version)}")
    print(f"# {tool} offset {offset:#x} subtracted")
    for va, name in sorted({(va - offset, name) for va, name in functions}):
        print(f"{va:#x} {name}".rstrip())


if __name__ == "__main__":
    main()
