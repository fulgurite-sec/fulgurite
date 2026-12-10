#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Exports rizin's function list for many binaries, several at once: rizin's
# "aaa" (the analysis its documentation recommends; plain rizin analyses
# nothing until asked), then "aflj" for the functions, through rizin/convert.py.
#
# It writes <binary>.rizin.txt next to the binary, one function per line, entry
# address first, in the binary's own addresses (rebase-list.py checks the
# offset; rizin loads at the file's addresses). Every function rizin lists is
# written; imports sit in PLT or outside executable sections, where the scorer
# leaves them out.
#
#   tools/measure/rizin-export.sh FILE_OR_DIR...
#
# Environment:
#   RIZIN=rizin     the rizin executable
#   JOBS=2          rizins at once
#   TIMEOUT=1800    seconds per binary, from starting rizin to the list
#   FORCE=1         export again even if <binary>.rizin.txt exists
#
# Timeouts, failures, the empty home and the debuginfod variables are handled
# as export-lib.sh describes, the same for every tool. On top of that rizin runs
# with -N (no rizinrc files) and with its debug-file directory (by default
# /usr/lib/debug, searched by build ID) pointed at an empty directory, and
# debuginfod off (its default); debug information inside the binary is still
# read, as by default, and stripped binaries have none.
set -u
. "$(dirname "$0")/export-lib.sh"

rizin=${RIZIN:-rizin}
command -v "$rizin" >/dev/null || { echo "error: $rizin not found" >&2; exit 1; }
version=$("$rizin" -v | sed -n '1s/^rizin \([^ ]*\).*/\1/p')
header="# rizin rizin $version, aaa"

export_one() {
    begin "$1" || return 0
    local raw=$home/rizin.out status
    mkdir -p "$home/no-debug-files"
    isolated "$rizin" -N -q \
        -e "bin.dbginfo.debug_file_directory=$home/no-debug-files" \
        -e bin.dbginfo.debuginfod=false \
        -c aaa -c iSj -c 'echo SPLIT' -c aflj "$bin" > "$raw" 2> "$log"
    status=$?
    if [ "$status" -ne 0 ] || ! grep -q '^SPLIT$' "$raw"; then
        miss "$(why "$status" $((SECONDS - start)))"
        return 1
    fi
    if ! python3 "$here/rizin/convert.py" "$raw" "$version" > "$home/functions.txt" 2>> "$log"; then
        fail "could not read rizin's output"
        return 1
    fi
    finish "$home/functions.txt" "rizin {version}, aaa"
}

export_main rizin .rizin.txt "$@"
