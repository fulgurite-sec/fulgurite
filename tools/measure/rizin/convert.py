#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0
"""Turns rizin's output into the export format rebase-list.py reads, for
rizin-export.sh.

    convert.py RIZIN_OUTPUT VERSION > EXPORT

RIZIN_OUTPUT is what `rizin -c aaa -c iSj -c 'echo SPLIT' -c aflj` printed: the
sections as JSON, a line SPLIT, then the functions as JSON. Every function rizin
lists is written; imports sit in PLT or outside executable sections, where the
scorer leaves them out.
"""
import json
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: convert.py RIZIN_OUTPUT VERSION")
    path, version = sys.argv[1:]
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    sections_text, sep, functions_text = text.partition("SPLIT\n")
    if not sep:
        sys.exit("no SPLIT line in rizin's output")
    sections = json.loads(sections_text)
    functions = json.loads(functions_text or "[]")
    print(f"# version {version}")
    for s in sections:
        if s.get("name") and s.get("vaddr"):
            print(f"# block {s['name']} {s['vaddr']:#x}")
    for fn in functions:
        print(f"{fn['offset']:#x} {fn.get('name', '')}".rstrip())


if __name__ == "__main__":
    main()
