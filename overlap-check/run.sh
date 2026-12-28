#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
#
# The overlap-check action: download overlapdata-check from a sigmacatch
# release, verify it, then replay each rule proposed by the pull request
# against the corpus regression_data. The tool's Markdown report is the only
# console output and is appended to the step summary. The tool never fails on
# an overlap; every failure here is a download, verification or input failure.
#
# Inputs (environment): OC_VERSION, OC_SHA256 (empty = verify the build
# provenance), OC_PATH, OC_RULES (one rule file per line or space separated),
# OC_MAX_EVENTS, OC_DIR (download directory), GH_TOKEN, GITHUB_STEP_SUMMARY.
# OC_BASE_URL only moves the download (tests); the verification is unchanged.
set -euo pipefail

repo="frack113/sigmacatch"
base_url="${OC_BASE_URL:-https://github.com/${repo}/releases/download}"

fail() {
    echo "::error title=overlap-check::$*"
    exit 1
}

[[ "${OC_VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] ||
    fail "version must be a release tag such as v0.12.0, got '${OC_VERSION}'"

expected=""
if [ -n "${OC_SHA256:-}" ]; then
    expected=$(printf '%s' "${OC_SHA256}" | tr 'A-F' 'a-f')
    [[ "${expected}" =~ ^[0-9a-f]{64}$ ]] ||
        fail "sha256 must be 64 hexadecimal characters, got '${OC_SHA256}'"
fi

rules=()
while IFS= read -r rule; do
    if [ -n "${rule}" ]; then
        rules+=("${rule}")
    fi
done < <(printf '%s\n' "${OC_RULES:-}" | tr -s ' \t' '\n')

# With no explicit rule list, take the rule files the pull request changes
# (the files endpoint skips removed files; rules* keeps regression_data and
# the other trees out).
if [ "${#rules[@]}" = 0 ]; then
    case "${GITHUB_EVENT_NAME:-}" in
        pull_request | pull_request_target)
            event_path="${GITHUB_EVENT_PATH:-}"
            [ -n "${event_path}" ] && [ -f "${event_path}" ] ||
                fail "GITHUB_EVENT_PATH is missing; pass rules explicitly"
            number=$(jq -r '.pull_request.number // .number // empty' "${event_path}")
            [ -n "${number}" ] ||
                fail "no pull request number in ${event_path}; pass rules explicitly"
            repo_slug="${GITHUB_REPOSITORY:-}"
            [ -n "${repo_slug}" ] ||
                fail "GITHUB_REPOSITORY is missing; pass rules explicitly"
            while IFS= read -r path; do
                if [ -n "${path}" ]; then
                    rules+=("${path}")
                fi
            done < <(gh api --paginate "repos/${repo_slug}/pulls/${number}/files" \
                --jq '.[] | select(.status != "removed") | .filename' |
                grep -E '^rules[^/]*/.*\.ya?ml$' || true)
            if [ "${#rules[@]}" = 0 ]; then
                echo "::notice title=overlap-check::no rule file changed in this pull request; nothing to check"
                exit 0
            fi
            ;;
        *)
            fail "rules is empty and the event is not a pull request (${GITHUB_EVENT_NAME:-none}); pass rules explicitly"
            ;;
    esac
fi

mkdir -p "${OC_DIR}"
bin="${OC_DIR}/overlapdata-check"

if [ -f "${bin}" ]; then
    echo "Using the cached ${bin}; it is verified like a fresh download." >&2
else
    url="${base_url}/${OC_VERSION}/overlapdata-check"
    echo "Downloading ${url}" >&2
    # --retry covers timeouts and 408/429/5xx; a 404 is final.
    status=$(curl -sSL --retry 5 --retry-connrefused --retry-delay 2 \
        -o "${bin}.part" -w '%{http_code}' "${url}") ||
        fail "download of ${url} failed"
    case "${status}" in
        200) mv "${bin}.part" "${bin}" ;;
        404)
            rm -f "${bin}.part"
            fail "release ${OC_VERSION} has no overlapdata-check (${url}): pin a published sigmacatch release tag"
            ;;
        *)
            rm -f "${bin}.part"
            fail "download of ${url} answered HTTP ${status}"
            ;;
    esac
fi

if [ -n "${expected}" ]; then
    actual=$(sha256sum "${bin}" | cut -d' ' -f1)
    if [ "${actual}" != "${expected}" ]; then
        rm -f "${bin}"
        fail "SHA-256 mismatch for overlapdata-check ${OC_VERSION}: expected ${expected}, got ${actual}"
    fi
    echo "SHA-256 verified: ${actual}" >&2
else
    if ! gh attestation verify "${bin}" \
        --repo "${repo}" \
        --signer-workflow "${repo}/.github/workflows/release.yml" \
        --source-ref "refs/tags/${OC_VERSION}" \
        --deny-self-hosted-runners >&2; then
        rm -f "${bin}"
        fail "the build provenance of overlapdata-check ${OC_VERSION} could not be verified"
    fi
fi

chmod +x "${bin}"
reported=$("${bin}" --version) || fail "overlapdata-check --version failed"
[ "${reported}" = "overlapdata-check ${OC_VERSION#v}" ] ||
    fail "the binary reports '${reported}', expected version ${OC_VERSION#v}"
echo "${reported}" >&2

for rule in "${rules[@]}"; do
    args=(--corpus "${OC_PATH}" --rule "${rule}" --format markdown)
    if [ -n "${OC_MAX_EVENTS:-}" ]; then
        args+=(--max-events "${OC_MAX_EVENTS}")
    fi
    # Warnings (dropped correlations, non-v4 ids) stay out of the report.
    report=$(RUST_LOG=error "${bin}" "${args[@]}") ||
        fail "overlapdata-check exited with an error on ${rule}"
    printf '%s\n\n' "${report}"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        printf '%s\n\n' "${report}" >> "${GITHUB_STEP_SUMMARY}"
    fi
done
