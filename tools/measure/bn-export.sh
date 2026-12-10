#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Exports Binary Ninja Free's function list for many binaries, several Binary
# Ninjas at once, with nobody at the keyboard. Binary Ninja Free has no API, no
# scripting and no headless mode, so each binary is opened in the GUI on an
# invisible X screen (Xvfb) and xdotool does what a person would:
#
#   1. Start on the "Welcome to Binary Ninja Free" notice (each run has its own
#      settings directory, with only the first-run theme picker marked as seen);
#   2. wait until analysis is finished (the process has used no CPU for IDLE
#      seconds);
#   3. command palette (Ctrl+P) "Disassembly", then "Export - Linear View" to a
#      temporary file;
#   4. read the function headers out of that file.
#
# It writes <binary>.bn.txt next to the binary, one function per line, entry
# address first, in the binary's own addresses (Binary Ninja loads a
# position-independent ELF at 0x400000; the offset is taken from the section
# addresses and subtracted), and closes Binary Ninja.
#
#   tools/measure/bn-export.sh FILE_OR_DIR...
#
# Environment:
#   BN=/opt/binaryninja-free/binaryninja   the Binary Ninja executable
#   JOBS=2                                 Binary Ninjas at once, each on its own screen
#   TIMEOUT=1800                           seconds per binary before it is killed
#   IDLE=10                                seconds without CPU use that mean "analysis done"
#   FORCE=1                                export again even if <binary>.bn.txt exists
#   BN_ONBOARDING=2                        first-run screen version to mark as seen
#
# Needs Xvfb, xdotool, python3 and llvm-objdump.
#
# When Binary Ninja itself fails on a binary (analysis does not finish in
# TIMEOUT, or Binary Ninja exits after opening it), <binary>.bn.txt holds only
# "# failed: <reason>": the scorer counts that binary as found by Binary Ninja
# with no functions, never as a partial list. When the failure is on this side
# (Binary Ninja does not start, a window or dialog does not come up, the export
# cannot be read), no list is written and the scorer leaves the binary out of
# Binary Ninja's totals. Either way the binary is listed in bn-export-failed.txt,
# with a screenshot (bn-export-<dir>-<name>.png) when ImageMagick is installed.
# Run it again to retry failed binaries; finished ones are skipped.
#
# Binary Ninja runs with its default analysis settings and with crash reporting
# off (BN_DISABLE_CRASH_REPORTING). Its own settings directory is never touched.
set -u

bn=${BN:-/opt/binaryninja-free/binaryninja}
jobs=${JOBS:-2}
timeout=${TIMEOUT:-1800}
idle=${IDLE:-10}
failed=$PWD/bn-export-failed.txt
here=$(cd "$(dirname "$0")" && pwd)

for tool in Xvfb xdotool python3 llvm-objdump "$bn"; do
    command -v "$tool" >/dev/null || { echo "error: $tool not found" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Ctrl+C stops every Binary Ninja and Xvfb this script started (they share its
# process group).
trap 'trap - INT TERM; rm -rf "$work"; echo "stopping"; kill 0' INT TERM

# True for the files this measurement gives Binary Ninja: ELF and PE.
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

# Waits until a visible window of process $1 whose name matches $2 exists;
# prints its id.
wait_window() {
    local pid=$1 pattern=$2 deadline=$((SECONDS + $3)) w
    while [ $SECONDS -lt $deadline ]; do
        kill -0 "$pid" 2>/dev/null || return 1
        for w in $(xdotool search --onlyvisible --pid "$pid" '' 2>/dev/null); do
            if xdotool getwindowname "$w" 2>/dev/null | grep -Eq -- "$pattern"; then
                echo "$w"
                return 0
            fi
        done
        sleep 1
    done
    return 1
}

# CPU time (user + system, in clock ticks) of process $1 and its threads.
cpu_ticks() {
    awk '{ print $14 + $15 }' "/proc/$1/stat" 2>/dev/null
}

# Waits until process $1 has used less than one tick a second for $2 seconds in
# a row: Binary Ninja's analysis has finished.
wait_idle() {
    local pid=$1 need=$2 deadline=$((SECONDS + $3)) quiet=0 before after
    before=$(cpu_ticks "$pid") || return 1
    while [ $SECONDS -lt $deadline ]; do
        sleep 1
        after=$(cpu_ticks "$pid") || return 1
        if [ $((after - before)) -le 1 ]; then
            quiet=$((quiet + 1))
            [ $quiet -ge "$need" ] && return 0
        else
            quiet=0
        fi
        before=$after
    done
    return 1
}

# Runs a command palette entry: Ctrl+P, the text $2, Return, in window $1.
palette() {
    xdotool windowfocus --sync "$1" key ctrl+p 2>/dev/null || return 1
    sleep 1
    xdotool type --delay 20 -- "$2"
    sleep 1
    xdotool key Return
    sleep 2
}

# Waits until file $1 exists and its size stops changing.
wait_file() {
    local f=$1 deadline=$((SECONDS + $2)) last=-1 size
    while [ $SECONDS -lt $deadline ]; do
        size=$(stat -c %s "$f" 2>/dev/null || echo -1)
        if [ "$size" -gt 0 ] && [ "$size" = "$last" ]; then
            return 0
        fi
        last=$size
        sleep 2
    done
    return 1
}

# Exports one binary on screen $1.
export_one() {
    local display=$1 bin=$2 name pid w main out tmp home start version=
    name=$(basename "$(dirname "$bin")")-$(basename "$bin")
    log() { echo "[$name] $*"; }
    out=$bin.bn.txt
    if [ -s "$out" ] && ! grep -q '^# failed:' "$out" && [ -z "${FORCE:-}" ]; then
        return 0
    fi
    rm -f "$out"
    home=$(mktemp -d "$work/home.XXXXXX")
    tmp=$home/linear.txt
    # Mark the first-run theme picker as seen: it opens before the binary does and
    # keeps it from loading.
    mkdir -p "$home/.config/Vector 35"
    printf '[ui]\nlastSeenOnboardingVersion=%s\n' "${BN_ONBOARDING:-2}" \
        > "$home/.config/Vector 35/Binary Ninja.conf"
    start=$SECONDS
    export DISPLAY=$display
    HOME=$home XDG_CONFIG_HOME=$home/.config BN_DISABLE_CRASH_REPORTING=1 \
        QT_QPA_PLATFORM=xcb "$bn" "$bin" >"$home/bn.log" 2>&1 &
    pid=$!
    # Binary Ninja's own failure: a list that says so, which the scorer counts as
    # a miss.
    miss() {
        printf '# binja Binary Ninja Free %s, linear-view export\n# failed: %s\n' \
            "$version" "$*" > "$out"
        fail "$@"
    }
    # Once the binary is open, Binary Ninja exiting by itself is its own failure.
    open_fail() {
        if kill -0 "$pid" 2>/dev/null; then
            fail "$@"
        else
            miss "Binary Ninja exited ($*)"
        fi
    }
    # A failure on this side: no list.
    fail() {
        log "failed: $*"
        if command -v magick >/dev/null; then
            xwd -root -silent 2>/dev/null | magick xwd:- "$PWD/bn-export-$name.png" 2>/dev/null
        fi
        echo "$bin  $*" >> "$failed"
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        rm -rf "$home"
        return 1
    }
    # The "Welcome to Binary Ninja Free" notice comes first, every time.
    w=$(wait_window "$pid" '^Binary Ninja Free$' 120) || { fail "no welcome notice"; return 1; }
    xdotool windowfocus --sync "$w" key Return 2>/dev/null
    # If a newer Binary Ninja shows its theme picker anyway, close it.
    sleep 3
    for w in $(xdotool search --onlyvisible --pid "$pid" '' 2>/dev/null); do
        if [ "$(xdotool getwindowname "$w" 2>/dev/null)" = "Binary Ninja" ]; then
            log "theme picker shown; closing it (set BN_ONBOARDING to the version it wants)"
            xdotool windowfocus --sync "$w" key Escape 2>/dev/null
        fi
    done
    main=$(wait_window "$pid" "^$(basename "$bin" | sed 's/[][\.*^$+?(){}|]/\\&/g') — Binary Ninja" 120) ||
        { fail "no main window"; return 1; }
    version=$(xdotool getwindowname "$main" | sed 's/.*Binary Ninja Free //')
    log "opened (Binary Ninja Free $version), analysing"
    if ! wait_idle "$pid" "$idle" "$((timeout - (SECONDS - start)))"; then
        if kill -0 "$pid" 2>/dev/null; then
            miss "analysis did not finish in $timeout s"
        else
            miss "Binary Ninja exited during analysis"
        fi
        return 1
    fi
    log "analysis done after $((SECONDS - start)) s, exporting"
    palette "$main" "disassembly" || { open_fail "palette"; return 1; }
    palette "$main" "export linear view" || { open_fail "palette"; return 1; }
    w=$(wait_window "$pid" '^Export linear view' 30) || { open_fail "no export dialog"; return 1; }
    xdotool windowfocus --sync "$w" key ctrl+a 2>/dev/null
    xdotool type --delay 5 -- "$tmp"
    xdotool key Return
    wait_file "$tmp" "$((timeout - (SECONDS - start)))" || { open_fail "export not written"; return 1; }
    # The dialog closes when the file is written; give it a moment.
    sleep 2
    if ! python3 "$here/bn-linear.py" "$tmp" "$bin" "$version" > "$out.part"; then
        rm -f "$out.part"
        fail "could not read the export"
        return 1
    fi
    mv "$out.part" "$out"
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rm -rf "$home"
    log "$(grep -vc '^#' "$out") functions in $((SECONDS - start)) s"
}

# One worker per screen; each takes the next binary from the list.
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
    local display=:$((90 + $1)) n bin
    Xvfb "$display" -screen 0 1600x1000x24 -nolisten tcp >/dev/null 2>&1 &
    local xvfb=$!
    sleep 2
    while :; do
        n=$(take)
        [ "$n" -le "$total" ] || break
        bin=$(sed -n "${n}p" "$list")
        echo "($n/$total)"
        export_one "$display" "$bin"
    done
    kill "$xvfb" 2>/dev/null
}
for i in $(seq 1 "$jobs"); do
    worker "$i" &
done
wait
if [ -s "$failed" ]; then
    echo "some binaries failed; see $failed"
fi
