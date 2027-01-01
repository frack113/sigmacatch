#!/bin/bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
# Score a diagnostics measurement round from the files a run left behind.
#
# Compares the rule set of a platform with the regression data written under
# regression_data/, and the counter of the diagnostics file with the files on
# disk. Read-only: run it from the directory sigmacatch ran in, after it stopped.
#
#   bash score.sh          # the platform of this host (macos on Darwin)
#   PLATFORM=linux bash score.sh
#
# Output: one line per rule that wrote nothing, the score Z/y (rules with
# regression data over rules of the set, the control rule excluded), the state
# of the control rule, and the comparison of files_written with the files.
set -euo pipefail

case "$(uname -s)" in
    Darwin) host_platform=macos ;;
    *) host_platform="$(uname -s | tr '[:upper:]' '[:lower:]')" ;;
esac
PLATFORM="${PLATFORM:-$host_platform}"
RULES="rules/$PLATFORM"
DATA="regression_data/rules/$PLATFORM"
DIAG="logs/diagnostics.jsonl"
CONTROL="control_never_fires"

if [ ! -d "$RULES" ]; then
    echo "no rule set for platform '$PLATFORM' under $RULES" >&2
    exit 2
fi

written=0
total=0
missing=0
control_written=0
# A rule is written when a directory of its name under the regression data
# holds an info.yml; the set may be split in subdirectories of any depth.
has_entry() {
    local dir
    while IFS= read -r dir; do
        if [ -f "$dir/info.yml" ]; then
            return 0
        fi
    done < <(find "$DATA" -type d -name "$1" 2>/dev/null)
    return 1
}
while IFS= read -r rule_file; do
    name="$(basename "$rule_file" .yml)"
    if [[ "$name" == *"$CONTROL"* ]]; then
        if has_entry "$name"; then
            control_written=1
        fi
        continue
    fi
    total=$((total + 1))
    if has_entry "$name"; then
        written=$((written + 1))
    else
        missing=$((missing + 1))
        echo "not written: $name"
    fi
done < <(find "$RULES" -name '*.yml' | sort)

files=0
if [ -d "$DATA" ]; then
    # The wc of macOS pads its count with spaces: keep the number only.
    files="$(find "$DATA" -type f | wc -l | tr -d '[:space:]')"
fi

session_rules="?"
if [ -f "$DIAG" ]; then
    session_rules="$(grep -oE '"loaded":[0-9]+' "$DIAG" | head -1 | cut -d: -f2)"
    counted="$(grep -oE '"files_written":[0-9]+' "$DIAG" | cut -d: -f2 | awk '{ total += $1 } END { print total + 0 }')"
fi

echo "platform: $PLATFORM, rules loaded at start: $session_rules"
echo "score: $written/$total"
echo "control rule: $([ "$control_written" = 1 ] && echo 'WROTE REGRESSION DATA' || echo 'active, nothing written')"
echo "files under $DATA: $files, files_written in the diagnostics file: ${counted:-0}"
if [ "${counted:-0}" != "$files" ]; then
    echo "the counter and the files on disk differ"
fi
[ "$control_written" = 0 ]
