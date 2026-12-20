#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
#
# The regression-check action: download regressiondata-check from a sigmacatch
# release, verify it, then replay the regression data. Every failure exits 1;
# there is no path that runs an unverified binary.
#
# Inputs (environment): RC_VERSION, RC_SHA256 (empty = verify the build
# provenance), RC_PATH, RC_IGNORE, RC_DIR (download directory), GH_TOKEN.
# RC_BASE_URL only moves the download (tests); the verification is unchanged.
set -euo pipefail

repo="frack113/sigmacatch"
base_url="${RC_BASE_URL:-https://github.com/${repo}/releases/download}"

fail() {
    echo "::error title=regression-check::$*"
    exit 1
}

[[ "${RC_VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] ||
    fail "version must be a release tag such as v0.10.0, got '${RC_VERSION}'"

expected=""
if [ -n "${RC_SHA256:-}" ]; then
    expected=$(printf '%s' "${RC_SHA256}" | tr 'A-F' 'a-f')
    [[ "${expected}" =~ ^[0-9a-f]{64}$ ]] ||
        fail "sha256 must be 64 hexadecimal characters, got '${RC_SHA256}'"
fi

mkdir -p "${RC_DIR}"
bin="${RC_DIR}/regressiondata-check"

if [ -f "${bin}" ]; then
    echo "Using the cached ${bin}; it is verified like a fresh download."
else
    url="${base_url}/${RC_VERSION}/regressiondata-check"
    echo "Downloading ${url}"
    # --retry covers timeouts and 408/429/5xx; a 404 is final.
    status=$(curl -sSL --retry 5 --retry-connrefused --retry-delay 2 \
        -o "${bin}.part" -w '%{http_code}' "${url}") ||
        fail "download of ${url} failed"
    case "${status}" in
        200) mv "${bin}.part" "${bin}" ;;
        404)
            rm -f "${bin}.part"
            fail "release ${RC_VERSION} has no regressiondata-check (${url}): pin a published sigmacatch release tag"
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
        fail "SHA-256 mismatch for regressiondata-check ${RC_VERSION}: expected ${expected}, got ${actual}"
    fi
    echo "SHA-256 verified: ${actual}"
else
    if ! gh attestation verify "${bin}" \
        --repo "${repo}" \
        --signer-workflow "${repo}/.github/workflows/release.yml" \
        --source-ref "refs/tags/${RC_VERSION}" \
        --deny-self-hosted-runners; then
        rm -f "${bin}"
        fail "the build provenance of regressiondata-check ${RC_VERSION} could not be verified"
    fi
fi

chmod +x "${bin}"
reported=$("${bin}" --version) || fail "regressiondata-check --version failed"
[ "${reported}" = "regressiondata-check ${RC_VERSION#v}" ] ||
    fail "the binary reports '${reported}', expected version ${RC_VERSION#v}"
echo "${reported}"

args=(--github --path "${RC_PATH}")
if [ "${RC_IGNORE:-false}" = "true" ]; then
    args+=(--ignore)
fi
exec "${bin}" "${args[@]}"
