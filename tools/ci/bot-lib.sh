# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# Shared by merge-on-green.sh and update-behind.sh (sourced, not run).
#
# Environment: REPO (owner/name), READ_TOKEN (to read), GH_TOKEN (the App's, to
# write), DRY_RUN=1 (say what would happen, change nothing).

: "${REPO:?}" "${READ_TOKEN:?}"
read_api() { GH_TOKEN=$READ_TOKEN gh api "$@"; }

# behind PR HEAD_SHA: how many commits of the pull request's base branch the
# commit HEAD_SHA lacks (0 when it is up to date). Asked of the compare API,
# not GitHub's merge state, which is worked out lazily and can read UNKNOWN.
behind() {
    local base
    base=$(read_api "repos/$REPO/pulls/$1" --jq .base.ref)
    read_api "repos/$REPO/compare/$base...$2" --jq .behind_by
}

# update PR HEAD_SHA: merges the base branch into the pull request, as the App
# (so CI runs on the new commit), only if its head is still HEAD_SHA. When
# that cannot be done (a conflict, or a fork that does not let maintainers
# edit), says so on the pull request once per head commit.
update() {
    local pr=$1 sha=$2 marker
    if [ -n "${DRY_RUN:-}" ]; then
        echo "would update #$pr (head $sha) with its base branch"
        return 0
    fi
    if gh api -X PUT "repos/$REPO/pulls/$pr/update-branch" \
        -f expected_head_sha="$sha" >/dev/null; then
        echo "updated #$pr with its base branch; CI runs again and the bot merges it when green"
        return 0
    fi
    marker="<!-- bot: update failed at $sha -->"
    if read_api --paginate "repos/$REPO/issues/$pr/comments" --jq '.[].body' | grep -qF "$marker"; then
        echo "#$pr could not be updated; already said so for $sha"
        return 0
    fi
    gh pr comment "$pr" --repo "$REPO" --body "$marker
This pull request is behind its base branch and the bot could not update it: the two change the same lines, or it comes from a fork that does not allow edits by maintainers. Update it by hand (rebase or merge the base branch, then push); the bot merges it once the checks pass."
    echo "#$pr could not be updated; commented"
}
