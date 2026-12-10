#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Run by .github/workflows/bot.yml after every push to main (a merge): every
# open pull request into main with auto-merge on that main has moved past is
# updated with main (bot-lib.sh), so its checks run again on an up-to-date
# commit and merge-on-green.sh can merge it. main's rules require a branch to
# be up to date before it merges; without this, each pull request would wait
# for someone to press "Update branch".
#
# Pull requests are updated one after another; each update starts its own CI
# run. Drafts and pull requests without auto-merge are left alone.
#
# Environment: REPO, READ_TOKEN, GH_TOKEN (the App's), DRY_RUN=1, and
# BASE (the branch pushed, main).
set -euo pipefail

: "${BASE:?}"
. "$(dirname "$0")/bot-lib.sh"

prs=$(read_api --paginate "repos/$REPO/pulls?state=open&base=$BASE&per_page=100" \
    --jq '.[] | select(.auto_merge != null and .draft == false) | "\(.number) \(.head.sha)"')
if [ -z "$prs" ]; then
    echo "no open pull request into $BASE with auto-merge on"
    exit 0
fi
while read -r pr sha; do
    n=$(behind "$pr" "$sha")
    if [ "$n" -gt 0 ]; then
        echo "#$pr is $n commit(s) behind $BASE"
        update "$pr" "$sha"
    else
        echo "#$pr is up to date with $BASE"
    fi
done <<< "$prs"
