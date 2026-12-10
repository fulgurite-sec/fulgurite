#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Decides whether a change needs the build and tests, for .github/workflows/ci.yml.
#
# The tests are skipped only when every changed file is on a short list of files
# that cannot affect the build:
#
#   - Markdown anywhere (*.md);
#   - docs/assets/ (the logo and other images);
#   - CITATION.cff, LICENSE, NOTICE;
#   - .github/ISSUE_TEMPLATE/.
#
# Anything else, including a file nobody thought of, runs them. So does a listed
# file whose name appears in an include_str!, include_bytes! or include! in the
# Rust sources (it is then part of the build). When the change cannot be worked
# out (no base commit, a missing commit, any git error) the answer is also "run".
#
# Writes code=true or code=false to $GITHUB_OUTPUT (or prints it).
# Environment: BASE (base commit; empty or all zeros when unknown), HEAD_SHA.
# Locally: BASE=main HEAD_SHA=HEAD tools/ci/changes.sh

set -u

answer() {
    echo "code=$1"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        echo "code=$1" >> "$GITHUB_OUTPUT"
    fi
    exit 0
}

run() {
    echo "build and tests run: $1"
    answer true
}

base=${BASE:-}
head=${HEAD_SHA:-HEAD}
if [ -z "$base" ] || [[ $base =~ ^0+$ ]]; then
    run "no base commit to compare with"
fi
if ! git cat-file -e "$base^{commit}" 2>/dev/null || ! git cat-file -e "$head^{commit}" 2>/dev/null; then
    run "base or head commit not available"
fi

# Every path added, changed, deleted or renamed (both names), NUL-separated.
files=$(mktemp)
if ! git diff --name-only --no-renames -z "$base...$head" > "$files"; then
    run "git diff failed"
fi
if [ ! -s "$files" ]; then
    run "no changed files found"
fi

# File names the Rust sources include at build time.
included=$(git ls-files -z -- '*.rs' |
    xargs -0 grep -hoE 'include(_str|_bytes)?!\s*\(\s*"[^"]+"' 2>/dev/null |
    sed -E 's/.*"([^"]+)"$/\1/' | xargs -r -n1 basename | sort -u)

while IFS= read -r -d '' path; do
    case $path in
        *.md | docs/assets/* | CITATION.cff | LICENSE | NOTICE | .github/ISSUE_TEMPLATE/*) ;;
        *) run "$path is not a documentation file" ;;
    esac
    if grep -qxF -- "$(basename "$path")" <<< "$included"; then
        run "$path is included by the Rust sources"
    fi
done < "$files"

echo "only documentation changed; build and tests skipped"
answer false
