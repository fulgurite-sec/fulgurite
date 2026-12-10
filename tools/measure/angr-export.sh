#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Exports angr's function list for many binaries, several at once: angr's
# CFGFast with its default options, on the binary alone (no shared libraries,
# no debug information), through angr/export.py.
#
# It writes <binary>.angr.txt next to the binary, one function per line, entry
# address first, in the binary's own addresses (angr loads a
# position-independent ELF at 0x400000; rebase-list.py works out the offset
# from the section addresses and subtracts it). Left out: functions angr makes
# up for imports and syscalls, and the runs of padding angr itself marks as
# alignment (see angr/export.py). PLT stubs are kept; the scorer leaves them out.
#
#   tools/measure/angr-export.sh FILE_OR_DIR...
#
# Environment:
#   ANGR_PYTHON=/opt/angr-venv/bin/python   Python of a venv with angr/requirements.txt
#   JOBS=2                                  angrs at once
#   TIMEOUT=1800                            seconds per binary, from starting Python to the list
#   FORCE=1                                 export again even if <binary>.angr.txt exists
#
# Timeouts, failures (an exception in angr, or the process killed, most likely
# for memory), the empty home and the debuginfod variables are handled as
# export-lib.sh describes, the same for every tool.
#
# The venv, as setup-ubuntu.sh makes it:
#   python3 -m venv /opt/angr-venv
#   /opt/angr-venv/bin/pip install --require-hashes -r tools/measure/angr/requirements.txt
set -u
. "$(dirname "$0")/export-lib.sh"

py=${ANGR_PYTHON:-/opt/angr-venv/bin/python}
version=$("$py" -I -c 'import angr; print(angr.__version__)' 2>/dev/null | tail -n1)
[ -n "$version" ] || { echo "error: $py cannot import angr (set ANGR_PYTHON)" >&2; exit 1; }
header="# angr angr $version, CFGFast default options"

export_one() {
    begin "$1" || return 0
    local raw=$home/functions.txt status
    isolated "$py" -I "$here/angr/export.py" "$bin" "$raw" > "$log" 2>&1
    status=$?
    if [ "$status" -ne 0 ] || [ ! -s "$raw" ]; then
        if [ "$status" -eq 3 ]; then
            miss "$(grep '^angr raised' "$log" | tail -n1)"
        else
            miss "$(why "$status" $((SECONDS - start)))"
        fi
        return 1
    fi
    finish "$raw" "angr {version}, CFGFast default options"
}

export_main angr .angr.txt "$@"
