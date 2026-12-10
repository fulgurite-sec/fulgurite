#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Exports Ghidra's function list for many binaries, several at once. Each
# binary is imported into a throwaway project by analyzeHeadless, analysed with
# Ghidra's default analysis options (nothing turned on or off), and
# ghidra/ExportFunctions.java writes the functions out; the project is then
# deleted.
#
# It writes <binary>.ghidra.txt next to the binary, one function per line,
# entry address first, in the binary's own addresses (Ghidra loads a
# position-independent ELF at 0x100000; rebase-list.py works out the offset
# from the section addresses and subtracts it). Imported functions are not
# listed; PLT thunks are, and the scorer leaves them out.
#
#   tools/measure/ghidra-export.sh FILE_OR_DIR...
#
# Environment:
#   GHIDRA=/opt/ghidra    Ghidra's install directory (the one with support/analyzeHeadless)
#   JOBS=2                Ghidras at once
#   TIMEOUT=1800          seconds per binary, from starting Ghidra to the list
#   MAXMEM=               Java heap per Ghidra, e.g. 3G (Ghidra's default is 2G)
#   FORCE=1               export again even if <binary>.ghidra.txt exists
#
# Timeouts, failures, the empty home and the debuginfod variables are handled
# as export-lib.sh describes, the same for every tool. Ghidra's DWARF analysis
# would otherwise fetch a stripped binary's debug file by its build ID
# (DEBUGINFOD_URLS, DEBUGINFOD_CLIENT_CACHE, ~/.cache/debuginfod_client) and get
# every function back; if Ghidra still reports loading an external debug file
# (for example from /usr/lib/debug), the binary gets no list.
#
# Needs Java 25 (Ghidra 12.2's minimum), python3 and llvm-objdump.
set -u
. "$(dirname "$0")/export-lib.sh"

ghidra=${GHIDRA:-/opt/ghidra}
headless=$ghidra/support/analyzeHeadless
version=$(sed -n 's/^application.version=//p' "$ghidra/Ghidra/application.properties" 2>/dev/null)
command -v java >/dev/null || { echo "error: java not found" >&2; exit 1; }
[ -x "$headless" ] || { echo "error: $headless not found" >&2; exit 1; }
if [ -n "${MAXMEM:-}" ]; then
    export GHIDRA_HEADLESS_MAXMEM=$MAXMEM
fi
header="# ghidra Ghidra $version, analyzeHeadless default analysis"

export_one() {
    begin "$1" || return 0
    local raw=$home/functions.txt status
    # Analysis is also told to stop at TIMEOUT; whichever comes first, the
    # result is the same: no list from an unfinished analysis.
    isolated env GHIDRA_HEADLESS_JAVA_OPTIONS="${GHIDRA_HEADLESS_JAVA_OPTIONS:-} -Duser.home=$home" \
        "$headless" "$home" p -import "$bin" -deleteProject \
        -analysisTimeoutPerFile "$timeout" \
        -scriptPath "$here/ghidra" -postScript ExportFunctions.java "$raw" \
        > "$log" 2>&1
    status=$?
    if grep -q 'External Debug File: found' "$log"; then
        fail "Ghidra loaded an external debug file; the list would not be Ghidra's own"
        return 1
    fi
    if [ ! -s "$raw" ]; then
        if grep -q 'analysis timed out' "$log"; then
            miss "did not finish in $timeout s"
        else
            miss "$(why "$status" $((SECONDS - start)))"
        fi
        return 1
    fi
    finish "$raw" "Ghidra {version}, analyzeHeadless default analysis"
}

export_main ghidra .ghidra.txt "$@"
