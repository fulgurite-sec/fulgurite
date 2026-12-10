# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0
"""Writes the functions angr finds, for angr-export.sh. Run with the measurement
venv's Python (angr pinned in requirements.txt):

    python -I export.py BINARY OUTPUT

angr's CFGFast runs with its default options on the binary alone (no shared
libraries loaded, no debug information loaded). OUTPUT gets angr's version,
the binary's sections (so rebase-list.py can work out the load offset) and one
line per function, entry address first, in angr's addresses.

Left out: functions outside the binary (SimProcedures and syscalls angr makes
up for imports) and the ones angr itself marks as alignment padding
(Function.is_alignment): angr's CFGFast makes a "function" of each run of
padding between functions, and says so. PLT stubs are kept; the scorer drops
them, as for every tool.

On any error it prints the exception and exits with 3, writing nothing.
"""
import logging
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: export.py BINARY OUTPUT")
    binary, output = sys.argv[1:]
    # angr logs a warning per oddity; the exporter's log only needs errors.
    logging.disable(logging.WARNING)
    try:
        import angr

        project = angr.Project(binary, auto_load_libs=False, load_debug_info=False)
        main_object = project.loader.main_object
        cfg = project.analyses.CFGFast()
        lines = [f"# version {angr.__version__}"]
        for section in main_object.sections:
            if section.name and section.vaddr:
                lines.append(f"# block {section.name} {section.vaddr:#x}")
        for function in cfg.kb.functions.values():
            if function.is_simprocedure or function.is_syscall or function.is_alignment:
                continue
            if not main_object.contains_addr(function.addr):
                continue
            lines.append(f"{function.addr:#x} {function.name}")
    except Exception as e:  # angr's own failure on this binary
        print(f"angr raised {type(e).__name__}: {e}".splitlines()[0][:300], file=sys.stderr)
        sys.exit(3)
    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
