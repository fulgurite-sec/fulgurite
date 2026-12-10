#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Exports Ghidra's function list for many binaries, several at once. Each
# binary is imported into a throwaway project by analyzeHeadless, analysed with
# Ghidra's default analysis options (nothing turned on or off) in an empty home
# directory with no debug-information sources (no debuginfod), and
# ghidra/ExportFunctions.java writes the functions out; the project is then
# deleted.
#
# It writes <binary>.ghidra.txt next to the binary, one function per line,
# entry address first, in the binary's own addresses (Ghidra loads a
# position-independent ELF at 0x100000; the offset is taken from the section
# addresses and subtracted, see ghidra-list.py). Imported functions are not
# listed; PLT thunks are, and the scorer leaves them out.
#
#   tools/measure/ghidra-export.sh FILE_OR_DIR...
#
# Environment:
#   GHIDRA=/opt/ghidra    Ghidra's install directory (the one with support/analyzeHeadless)
#   JOBS=2                Ghidras at once
#   TIMEOUT=1800          seconds of analysis per binary (-analysisTimeoutPerFile)
#   MAXMEM=               Java heap per Ghidra, e.g. 8G (Ghidra's default is 2G)
#   FORCE=1               export again even if <binary>.ghidra.txt exists
#
# When Ghidra itself fails on a binary (analysis does not finish in TIMEOUT,
# Ghidra is killed or exits without an export), <binary>.ghidra.txt holds only
# "# failed: <reason>": the scorer counts that binary as found by Ghidra with no
# functions, never as a partial list. When the failure is on this side (Ghidra
# loaded an external debug file, or the load offset cannot be worked out), no
# list is written and the scorer leaves the binary out of Ghidra's totals.
# Either way the binary is listed in ghidra-export-failed.txt, with Ghidra's log
# kept as ghidra-export-<dir>-<name>.log. Run it again to retry failed binaries;
# finished ones are skipped.
#
# Needs Java 25 (Ghidra 12.2's minimum), python3 and llvm-objdump.
set -u

ghidra=${GHIDRA:-/opt/ghidra}
headless=$ghidra/support/analyzeHeadless
version=$(sed -n 's/^application.version=//p' "$ghidra/Ghidra/application.properties" 2>/dev/null)
jobs=${JOBS:-2}
timeout=${TIMEOUT:-1800}
failed=$PWD/ghidra-export-failed.txt
here=$(cd "$(dirname "$0")" && pwd)

for tool in java python3 llvm-objdump "$headless"; do
    command -v "$tool" >/dev/null || { echo "error: $tool not found" >&2; exit 1; }
done
if [ -n "${MAXMEM:-}" ]; then
    export GHIDRA_HEADLESS_MAXMEM=$MAXMEM
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Ctrl+C stops every Ghidra this script started (they share its process group).
trap 'trap - INT TERM; rm -rf "$work"; echo "stopping"; kill 0' INT TERM

# True for the files this measurement gives Ghidra: ELF and PE.
supported() {
    case $(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n') in
        7f454c46 | 4d5a*) true ;;
        *) false ;;
    esac
}

# Every input file, directories searched for ELF and PE files.
list=$work/list
for arg in "$@"; do
    if [ -d "$arg" ]; then
        find "$arg" -type f ! -name '*.txt' ! -name '*.bndb' -print0 |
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
echo "$total binaries, $jobs at a time"

# Exports one binary.
export_one() {
    local bin=$1 name out tmp project start
    name=$(basename "$(dirname "$bin")")-$(basename "$bin")
    log() { echo "[$name] $*"; }
    out=$bin.ghidra.txt
    if [ -s "$out" ] && ! grep -q '^# failed:' "$out" && [ -z "${FORCE:-}" ]; then
        return 0
    fi
    rm -f "$out"
    project=$(mktemp -d "$work/project.XXXXXX")
    tmp=$project/functions.txt
    # Ghidra's own failure: a list that says so, which the scorer counts as a miss.
    miss() {
        printf '# ghidra Ghidra %s, analyzeHeadless default analysis\n# failed: %s\n' \
            "$version" "$*" > "$out"
        fail "$@"
    }
    # A failure on this side: no list.
    fail() {
        log "failed: $*"
        cp "$project/ghidra.log" "$PWD/ghidra-export-$name.log" 2>/dev/null
        echo "$bin  $*" >> "$failed"
        rm -rf "$project"
        return 1
    }
    start=$SECONDS
    # Ghidra runs with an empty home of its own: none of the user's Ghidra
    # settings, and no debug-information sources. Ghidra's DWARF analysis
    # otherwise fetches a stripped binary's debug file by its build ID
    # (DEBUGINFOD_URLS, DEBUGINFOD_CLIENT_CACHE, ~/.cache/debuginfod_client) and
    # gets every function's name and address back.
    mkdir -p "$project/home"
    # -analysisTimeoutPerFile covers analysis only; the outer timeout also
    # covers import and the script, with 10 minutes to spare.
    env -u DEBUGINFOD_URLS -u DEBUGINFOD_CLIENT_CACHE \
        HOME="$project/home" XDG_CONFIG_HOME="$project/home/.config" \
        XDG_CACHE_HOME="$project/home/.cache" \
        GHIDRA_HEADLESS_JAVA_OPTIONS="${GHIDRA_HEADLESS_JAVA_OPTIONS:-} -Duser.home=$project/home" \
        timeout --kill-after=60 $((timeout + 600)) \
        "$headless" "$project" p -import "$bin" -deleteProject \
        -analysisTimeoutPerFile "$timeout" \
        -scriptPath "$here/ghidra" -postScript ExportFunctions.java "$tmp" \
        > "$project/ghidra.log" 2>&1
    local status=$?
    # Any debug file found anyway (for example under /usr/lib/debug) would turn
    # the list into a symbol dump: no list rather than a wrong one.
    if grep -q 'External Debug File: found' "$project/ghidra.log"; then
        fail "Ghidra loaded an external debug file; the list would not be Ghidra's own"
        return 1
    fi
    if [ ! -s "$tmp" ]; then
        if grep -q 'analysis timed out' "$project/ghidra.log"; then
            miss "analysis did not finish in $timeout s"
        elif [ $status -eq 124 ] || [ $status -eq 137 ]; then
            miss "killed after $((timeout + 600)) s"
        else
            miss "no export (analyzeHeadless exit $status)"
        fi
        return 1
    fi
    if ! python3 "$here/ghidra-list.py" "$tmp" "$bin" > "$out.part" 2> "$project/list.err"; then
        cat "$project/list.err" >> "$project/ghidra.log"
        rm -f "$out.part"
        fail "could not read the export: $(cat "$project/list.err")"
        return 1
    fi
    mv "$out.part" "$out"
    rm -rf "$project"
    log "$(grep -vc '^#' "$out") functions in $((SECONDS - start)) s"
}

# JOBS workers; each takes the next binary from the list.
next=$work/next
echo 0 > "$next"
take() {
    # Prints the next line number, under a lock.
    (
        flock 9
        n=$(( $(cat "$next") + 1 ))
        echo "$n" > "$next"
        echo "$n"
    ) 9>"$work/lock"
}
worker() {
    local n bin
    while :; do
        n=$(take)
        [ "$n" -le "$total" ] || break
        bin=$(sed -n "${n}p" "$list")
        echo "($n/$total)"
        export_one "$bin"
    done
}
for i in $(seq 1 "$jobs"); do
    worker "$i" &
done
wait
if [ -s "$failed" ]; then
    echo "some binaries failed; see $failed"
fi
