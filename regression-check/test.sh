#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
#
# Exercise regression-check/run.sh against a local release server: the
# verified path must pass, and every tampered or unverifiable path must fail.
#
# Usage: regression-check/test.sh <regressiondata-check binary> <sigma root>
# The local release server serves the binary under its own reported version.
# The action default must be a release tag: it stays on the latest published
# release and trails the workspace version until the release is cut. With
# GH_TOKEN set, the provenance path is also checked to fail closed.
set -euo pipefail

src_bin=$(realpath "$1")
sigma_root=$(realpath "$2")
here=$(cd "$(dirname "$0")" && pwd)
reported=$("${src_bin}" --version)
version="v${reported#regressiondata-check }"
action_version=$(sed -n '/^  version:/,/default:/s/^    default: //p' "${here}/action.yml")

work=$(mktemp -d)
server_pid=""
cleanup() {
    [ -n "${server_pid}" ] && kill "${server_pid}" 2>/dev/null || true
    rm -rf "${work}"
}
trap cleanup EXIT

mkdir -p "${work}/www/${version}" "${work}/empty/rules"
cp "${src_bin}" "${work}/www/${version}/regressiondata-check"
digest=$(sha256sum "${src_bin}" | cut -d' ' -f1)

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 -m http.server "${port}" --bind 127.0.0.1 --directory "${work}/www" >/dev/null 2>&1 &
server_pid=$!
for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:${port}/" && break
    sleep 0.1
done

failures=0
if [[ "${action_version}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
    echo "ok   action default is a release tag (${action_version})"
else
    echo "FAIL action default is not a release tag: '${action_version}'"
    failures=$((failures + 1))
fi
# run <name> <expected exit> <expected output fragment> [VAR=value ...]
run() {
    local name=$1 want=$2 fragment=$3
    shift 3
    rm -rf "${work}/dl"
    local out code=0
    out=$(env RC_VERSION="${version}" RC_SHA256="${digest}" RC_PATH="${sigma_root}" \
        RC_DIR="${work}/dl" RC_BASE_URL="http://127.0.0.1:${port}" \
        GITHUB_STEP_SUMMARY=/dev/null "$@" "${here}/run.sh" 2>&1) || code=$?
    if [ "${code}" = "${want}" ] && grep -qF -- "${fragment}" <<<"${out}"; then
        echo "ok   ${name}"
    else
        echo "FAIL ${name}: exit ${code} (want ${want}), output:"
        echo "${out}" | tail -5
        failures=$((failures + 1))
    fi
}

run "verified binary replays the lot" 0 "0 failed"
run "uppercase digest is accepted" 0 "0 failed" RC_SHA256="${digest^^}"
run "wrong digest fails" 1 "SHA-256 mismatch" RC_SHA256="$(printf '0%.0s' $(seq 64))"
run "malformed digest fails" 1 "64 hexadecimal" RC_SHA256="abc"
run "malformed version fails" 1 "release tag" RC_VERSION="latest"
run "unpublished release fails with a pin hint" 1 "pin a published" RC_VERSION="v99.0.0"
run "empty corpus fails" 1 "No regression entries" RC_PATH="${work}/empty"

# A tampered binary already in the download directory (a poisoned cache).
run_tampered() {
    mkdir -p "${work}/dl"
    cp "${src_bin}" "${work}/dl/regressiondata-check"
    printf '\0' >>"${work}/dl/regressiondata-check"
    local out code=0
    out=$(env RC_VERSION="${version}" RC_SHA256="${digest}" RC_PATH="${sigma_root}" \
        RC_DIR="${work}/dl" RC_BASE_URL="http://127.0.0.1:${port}" \
        "${here}/run.sh" 2>&1) || code=$?
    if [ "${code}" = 1 ] && grep -qF "SHA-256 mismatch" <<<"${out}"; then
        echo "ok   tampered cached binary fails"
    else
        echo "FAIL tampered cached binary: exit ${code}"
        failures=$((failures + 1))
    fi
}
run_tampered

if [ -n "${GH_TOKEN:-}" ]; then
    # A binary without a release attestation: the provenance path must refuse it.
    run "unattested binary fails closed" 1 "could not be verified" RC_SHA256=""
else
    echo "skip unattested binary fails closed (GH_TOKEN unset)"
fi

[ "${failures}" = 0 ] || { echo "${failures} check(s) failed"; exit 1; }
echo "all checks passed"
