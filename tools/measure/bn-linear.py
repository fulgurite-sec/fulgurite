#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0
"""Reads Binary Ninja's function list out of a linear-view export.

    bn-linear.py EXPORT BINARY VERSION > BINARY.bn.txt

EXPORT is the file "Export - Linear View" wrote, in the Disassembly view.
A function's header is the only line with exactly four spaces between the
address and the text (instructions and data have two; nested lines more):

    00402480    int32_t main(int32_t argc, char** argv, char** envp)

Imported functions have no header (they live in .extern), so they are not listed;
the scorer leaves them out anyway.

Binary Ninja may load the binary at another base (a position-independent ELF at
0x400000). The offset is the difference between the section addresses in the
export's "Sections:" table and the same sections in the file (llvm-objdump -h);
every section both list must agree on it, or nothing is written.

Prints one function per line, entry address first, in the file's addresses:

    # binja Binary Ninja Free 6.0.10905-Stable, linear-view export
    # binja offset 0x400000 subtracted
    0x2480 main
"""
import re
import subprocess
import sys

HEADER = re.compile(r"^([0-9a-f]+)    (\S.*)$")
SECTION = re.compile(r"^0x([0-9a-f]+)-0x[0-9a-f]+\s+(\S+)")


def name_of(prototype):
    """The function's name: the identifier before the parameter list, which is
    the parenthesis group that closes last on the line."""
    end = prototype.rfind(")")
    if end < 0:
        return ""
    depth = 0
    for i in range(end, -1, -1):
        c = prototype[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
            if depth == 0:
                m = re.search(r"([^\s*&()]+)\s*$", prototype[:i])
                return m.group(1) if m else ""
    return ""


def export_sections(lines):
    """Section name to start address, from the export's "Sections:" comment."""
    out = {}
    inside = False
    for line in lines:
        if line.startswith("Sections:"):
            inside = True
            continue
        if inside:
            m = SECTION.match(line)
            if not m:
                break
            out.setdefault(m.group(2), int(m.group(1), 16))
    return out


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
    if len(sys.argv) != 4:
        sys.exit("usage: bn-linear.py EXPORT BINARY VERSION")
    export, binary, version = sys.argv[1:]
    with open(export, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()

    ours = export_sections(lines)
    theirs = file_sections(binary)
    offsets = {ours[s] - theirs[s] for s in ours.keys() & theirs.keys()}
    if len(offsets) != 1:
        sys.exit(f"cannot work out the load offset (sections in common give {sorted(offsets)})")
    offset = offsets.pop()

    functions = []
    for line in lines:
        m = HEADER.match(line)
        if m:
            functions.append((int(m.group(1), 16) - offset, name_of(m.group(2))))
    if not functions:
        sys.exit("no function headers in the export")

    print(f"# binja Binary Ninja Free {version}, linear-view export")
    print(f"# binja offset {offset:#x} subtracted")
    for va, name in sorted(set(functions)):
        print(f"{va:#x} {name}".rstrip())


if __name__ == "__main__":
    main()
