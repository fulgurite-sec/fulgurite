#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Merges a pull request as soon as its last required check passes, run by
# .github/workflows/bot.yml when the ci or hygiene workflow finishes. GitHub's
# own auto-merge stays on as well; this only removes the wait when GitHub's
# trigger is slow or does not fire (PR #13 sat green for minutes).
#
# It merges only a pull request that
#   - is open and has auto-merge turned on (the bot does that for an admin's
#     pull request, or on "/merge" from an admin or maintainer);
#   - still has HEAD_SHA as its head commit;
#   - has every check the main branch's rules require passed (or skipped) on
#     HEAD_SHA.
# The merge is pinned to HEAD_SHA (--match-head-commit), so a commit pushed in
# the meantime is never merged unchecked, and GitHub still enforces every rule
# on the merge itself.
#
# main's rules require a branch to be up to date before it merges. If main has
# moved on since HEAD_SHA (another pull request merged while the checks ran),
# the pull request is updated with main instead (bot-lib.sh); CI runs again on
# the new commit and this script merges it when that finishes.
#
# Environment:
#   REPO        owner/name
#   HEAD_SHA    the commit the finished workflow ran on
#   READ_TOKEN  token to read pull requests, checks and rules
#   GH_TOKEN    token to merge and update with (the App's)
#   DRY_RUN=1   say what would happen, change nothing
set -euo pipefail

: "${HEAD_SHA:?}"
. "$(dirname "$0")/bot-lib.sh"

# Open pull requests whose head is this commit and that have auto-merge on.
prs=$(read_api "repos/$REPO/commits/$HEAD_SHA/pulls" \
    --jq ".[] | select(.state == \"open\" and .head.sha == \"$HEAD_SHA\" and .auto_merge != null) | .number")
if [ -z "$prs" ]; then
    echo "no open pull request with auto-merge on has $HEAD_SHA as its head"
    exit 0
fi

# The checks main's rules require, and how each one ended on this commit (the
# latest run of each name).
base=$(read_api "repos/$REPO" --jq .default_branch)
required=$(read_api "repos/$REPO/rules/branches/$base" \
    --jq '.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context')
if [ -z "$required" ]; then
    echo "::error::could not read the required checks of $base; not merging"
    exit 1
fi
runs=$(read_api --paginate "repos/$REPO/commits/$HEAD_SHA/check-runs?per_page=100" \
    --jq '.check_runs[] | [.name, .status, (.conclusion // ""), .started_at] | @tsv')

waiting=0
while IFS= read -r name; do
    latest=$(printf '%s\n' "$runs" | awk -F'\t' -v n="$name" '$1 == n' | sort -t$'\t' -k4 | tail -n1)
    status=$(printf '%s' "$latest" | cut -f2)
    conclusion=$(printf '%s' "$latest" | cut -f3)
    case "$status/$conclusion" in
        completed/success | completed/skipped | completed/neutral) ;;
        /)
            echo "required check '$name' has not started"
            waiting=1
            ;;
        completed/*)
            echo "required check '$name' ended $conclusion: not merging"
            exit 0
            ;;
        *)
            echo "required check '$name' is $status"
            waiting=1
            ;;
    esac
done <<< "$required"
if [ $waiting -ne 0 ]; then
    echo "not all required checks are done; the workflow that finishes last merges"
    exit 0
fi

for pr in $prs; do
    if [ "$(behind "$pr" "$HEAD_SHA")" -gt 0 ]; then
        echo "#$pr is green but behind its base branch"
        update "$pr" "$HEAD_SHA"
        continue
    fi
    if [ -n "${DRY_RUN:-}" ]; then
        echo "would merge #$pr at $HEAD_SHA"
        continue
    fi
    if gh pr merge "$pr" --repo "$REPO" --squash --match-head-commit "$HEAD_SHA"; then
        echo "merged #$pr"
    elif [ "$(read_api "repos/$REPO/pulls/$pr" --jq .merged)" = true ]; then
        echo "#$pr was merged already (GitHub's auto-merge got there first)"
    else
        echo "::error::merging #$pr failed"
        exit 1
    fi
done
