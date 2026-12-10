# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# Shared by ghidra-export.sh, angr-export.sh and rizin-export.sh (sourced, not
# run). Each exporter defines export_one BINARY and then calls
#
#   export_main TOOL SUFFIX "$@"
#
# which collects the ELF and PE files among the arguments (directories are
# searched) and runs export_one on them, JOBS at a time.
#
# The rules every exporter follows, so the tools are measured alike:
#   - TIMEOUT (1800) seconds per binary, wall clock, from starting the tool to
#     its list being written;
#   - the tool's own failure (it did not finish in time, crashed, ran out of
#     memory) writes <binary><SUFFIX> holding only "# failed: REASON", which the
#     scorer counts as a binary where the tool found nothing (miss);
#   - a failure on this side (the export cannot be read, the load offset cannot
#     be worked out, debug information was loaded) writes no list (fail), and
#     the scorer leaves the binary out of that tool's totals;
#   - either way the binary is listed in <tool>-export-failed.txt, with the
#     tool's log kept as <tool>-export-<dir>-<name>.log;
#   - binaries with a list are skipped unless FORCE=1; failed ones are retried;
#   - the tool runs with an empty home directory of its own and without the
#     debuginfod variables, so neither the user's settings nor debug files
#     fetched by build ID reach it.

jobs=${JOBS:-2}
timeout=${TIMEOUT:-1800}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# True for the files this measurement gives the tools: ELF and PE.
supported() {
    case $(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n') in
        7f454c46 | 4d5a*) true ;;
        *) false ;;
    esac
}

# Runs "$@" with an empty home of its own ($home) and no debuginfod sources,
# killed after TIMEOUT seconds. Returns the command's status (124 or 137 when
# timeout stopped it).
isolated() {
    env -u DEBUGINFOD_URLS -u DEBUGINFOD_CLIENT_CACHE \
        HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" \
        timeout --kill-after=30 "$timeout" "$@"
}

# The reason a run that left no export failed, from its exit status and how
# long it took ($1 status, $2 seconds).
why() {
    local status=$1 took=$2
    if [ "$status" -eq 124 ] || { [ "$status" -eq 137 ] && [ "$took" -ge "$timeout" ]; }; then
        echo "did not finish in $timeout s"
    elif [ "$status" -eq 137 ]; then
        echo "killed after $took s (signal 9; most likely out of memory)"
    elif [ "$status" -gt 128 ]; then
        echo "died of signal $((status - 128)) after $took s"
    else
        echo "exited with status $status after $took s, no export"
    fi
}

# Sets up one binary for export_one: $name, $out, $home (empty) and the miss
# and fail functions. Returns 1 if the binary already has a list.
begin() {
    bin=$1
    name=$(basename "$(dirname "$bin")")-$(basename "$bin")
    out=$bin$suffix
    if [ -s "$out" ] && ! grep -q '^# failed:' "$out" && [ -z "${FORCE:-}" ]; then
        return 1
    fi
    rm -f "$out"
    home=$(mktemp -d "$work/home.XXXXXX")
    log=$home/tool.log
    start=$SECONDS
    return 0
}

say() { echo "[$name] $*"; }

# The tool's own failure: a list that says so ($header is the list's first line).
miss() {
    printf '%s\n# failed: %s\n' "$header" "$*" > "$out"
    fail "$@"
}

# A failure on this side: no list.
fail() {
    say "failed: $*"
    cp "$log" "$PWD/$tool-export-$name.log" 2>/dev/null
    echo "$bin  $*" >> "$failed"
    rm -rf "$home"
    return 1
}

# Writes $out from the raw export $1 with rebase-list.py ($2 is the header
# template, {version} filled in from the export).
finish() {
    if ! python3 "$here/rebase-list.py" "$tool" "$2" "$1" "$bin" > "$out.part" 2> "$home/list.err"; then
        cat "$home/list.err" >> "$log"
        rm -f "$out.part"
        fail "could not read the export: $(head -n1 "$home/list.err")"
        return 1
    fi
    mv "$out.part" "$out"
    rm -rf "$home"
    say "$(grep -vc '^#' "$out") functions in $((SECONDS - start)) s"
}

export_main() {
    tool=$1
    suffix=$2
    shift 2
    failed=$PWD/$tool-export-failed.txt
    for t in python3 llvm-objdump timeout; do
        command -v "$t" >/dev/null || { echo "error: $t not found" >&2; exit 1; }
    done

    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    # Ctrl+C stops every tool this script started (they share its process group).
    trap 'trap - INT TERM; rm -rf "$work"; echo "stopping"; kill 0' INT TERM

    local list=$work/list arg
    for arg in "$@"; do
        if [ -d "$arg" ]; then
            find "$arg" -type f ! -name '*.txt' ! -name '*.bndb' ! -name '*.log' -print0 |
                while IFS= read -r -d '' f; do
                    if supported "$f"; then realpath "$f"; fi
                done
        elif [ -f "$arg" ]; then
            if supported "$arg"; then realpath "$arg"; else echo "warning: $arg is not ELF or PE, skipped" >&2; fi
        else
            echo "warning: $arg does not exist, skipped" >&2
        fi
    done | sort -u > "$list"
    total=$(wc -l < "$list")
    [ "$total" -gt 0 ] || { echo "error: no ELF or PE files found" >&2; exit 1; }
    echo "$total binaries, $jobs at a time, $timeout s each at most"

    echo 0 > "$work/next"
    local i
    for i in $(seq 1 "$jobs"); do
        (
            while :; do
                n=$(
                    {
                        flock 9
                        n=$(($(cat "$work/next") + 1))
                        echo "$n" > "$work/next"
                        echo "$n"
                    } 9> "$work/lock"
                )
                [ "$n" -le "$total" ] || break
                echo "($n/$total)"
                export_one "$(sed -n "${n}p" "$list")"
            done
        ) &
    done
    wait
    if [ -s "$failed" ]; then
        echo "some binaries failed; see $failed"
    fi
}
