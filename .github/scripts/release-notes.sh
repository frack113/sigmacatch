#!/bin/sh
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
#
# Print the release notes of <version>: its hand-written `## [<version>]`
# section of docs/changelog.md, without the heading. Fails when the changelog
# has no such section, or only an empty one.
#
# Usage: release-notes.sh <version> [changelog]
set -eu

version="${1:?usage: release-notes.sh <version> [changelog]}"
changelog="${2:-docs/changelog.md}"

notes="$(awk -v head="## [${version}]" '
    index($0, head) == 1 { on = 1; next }
    on && (/^## \[/ || /^---$/) { exit }
    on { print }
' "$changelog")"

if ! printf '%s\n' "$notes" | grep -q '[^[:space:]]'; then
    echo "::error::${changelog} has no section for ${version}" >&2
    exit 1
fi
printf '%s\n' "$notes"
