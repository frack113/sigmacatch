#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
#
# Exercise overlap-check/run.sh against a local release server: the verified
# path must pass, and every tampered, unverifiable or invalid path must fail.
#
# Usage: overlap-check/test.sh <overlapdata-check binary> <sigma root>
# The local release server serves the binary under its own reported version.
# The action default must be a release tag: it stays on the latest published
# release and trails the workspace version until the release is cut. With GH_TOKEN
# set, the provenance path is also checked to fail closed.
set -euo pipefail

src_bin=$(realpath "$1")
sigma_root=$(realpath "$2")
here=$(cd "$(dirname "$0")" && pwd)
reported=$("${src_bin}" --version)
version="v${reported#overlapdata-check }"
action_version=$(sed -n '/^  version:/,/default:/s/^    default: //p' "${here}/action.yml")

work=$(mktemp -d)
server_pid=""
cleanup() {
    [ -n "${server_pid}" ] && kill "${server_pid}" 2>/dev/null || true
    rm -rf "${work}"
}
trap cleanup EXIT

mkdir -p "${work}/www/${version}"
cp "${src_bin}" "${work}/www/${version}/overlapdata-check"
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

# Two base rules of the lot, so the action is exercised with a PR rule list.
rule_file="${sigma_root}/rules/windows/builtin/security/mr_win_failed_logon_event_count.yml"
second_rule="${sigma_root}/rules/windows/builtin/security/mr_win_failed_logon_value_count.yml"

# run <name> <expected exit> <expected output fragment> [VAR=value ...]
run() {
    local name=$1 want=$2 fragment=$3
    shift 3
    rm -rf "${work}/dl"
    local out code=0
    out=$(env OC_VERSION="${version}" OC_SHA256="${digest}" OC_PATH="${sigma_root}" \
        OC_RULES="${rule_file}" OC_DIR="${work}/dl" \
        OC_BASE_URL="http://127.0.0.1:${port}" \
        GITHUB_STEP_SUMMARY=/dev/null "$@" "${here}/run.sh" 2>&1) || code=$?
    if [ "${code}" = "${want}" ] && grep -qF -- "${fragment}" <<<"${out}"; then
        echo "ok   ${name}"
    else
        echo "FAIL ${name}: exit ${code} (want ${want}), output:"
        echo "${out}" | tail -5
        failures=$((failures + 1))
    fi
}

run "verified binary checks the PR rule" 0 "rule against corpus sample"
both=$(env OC_VERSION="${version}" OC_SHA256="${digest}" OC_PATH="${sigma_root}" \
    OC_RULES="$(printf '%s\n%s' "${rule_file}" "${second_rule}")" \
    OC_DIR="${work}/dl-both" OC_BASE_URL="http://127.0.0.1:${port}" \
    GITHUB_STEP_SUMMARY=/dev/null "${here}/run.sh" 2>/dev/null) || true
if [ "$(grep -c '^# overlapdata-check ' <<<"${both}")" = 2 ] &&
    grep -qF "mr_win_failed_logon_event_count" <<<"${both}" &&
    grep -qF "mr_win_failed_logon_value_count" <<<"${both}"; then
    echo "ok   two rules are both checked"
else
    echo "FAIL two rules: $(grep -c '^# overlapdata-check ' <<<"${both}") report(s)"
    failures=$((failures + 1))
fi
run "space separated rules pass" 0 "mr_win_failed_logon_value_count" \
    OC_RULES="${rule_file} ${second_rule}"
run "uppercase digest is accepted" 0 "rule against corpus sample" OC_SHA256="${digest^^}"
run "wrong digest fails" 1 "SHA-256 mismatch" OC_SHA256="$(printf '0%.0s' $(seq 64))"
run "malformed digest fails" 1 "64 hexadecimal" OC_SHA256="abc"
run "malformed version fails" 1 "release tag" OC_VERSION="latest"
run "unpublished release fails with a pin hint" 1 "pin a published" OC_VERSION="v99.0.0"
run "missing rule fails" 1 "exited with an error" \
    OC_RULES="${sigma_root}/rules/does-not-exist.yml"
run "missing corpus fails" 1 "exited with an error" OC_PATH="${work}/not-a-corpus"

# The console carries the clean Markdown report only: no WARN lines, no
# download chatter (which goes to stderr, still captured here).
clean=$(env OC_VERSION="${version}" OC_SHA256="${digest}" OC_PATH="${sigma_root}" \
    OC_RULES="${rule_file}" OC_DIR="${work}/dl-clean" \
    OC_BASE_URL="http://127.0.0.1:${port}" \
    GITHUB_STEP_SUMMARY=/dev/null "${here}/run.sh" 2>"${work}/clean.err") || true
if grep -q '^# overlapdata-check ' <<<"${clean}" && ! grep -q 'WARN ' <<<"${clean}"; then
    echo "ok   clean report on the console"
else
    echo "FAIL clean report: $(tail -3 <<<"${clean}")"
    failures=$((failures + 1))
fi

# The Markdown report is also appended to the step summary.
summary="${work}/summary.md"
env OC_VERSION="${version}" OC_SHA256="${digest}" OC_PATH="${sigma_root}" \
    OC_RULES="${rule_file}" OC_DIR="${work}/dl-summary" \
    OC_BASE_URL="http://127.0.0.1:${port}" \
    GITHUB_STEP_SUMMARY="${summary}" "${here}/run.sh" >/dev/null 2>&1 || true
if grep -qF "# overlapdata-check" "${summary}" 2>/dev/null; then
    echo "ok   report is written to the step summary"
else
    echo "FAIL step summary"
    failures=$((failures + 1))
fi

# A tampered binary already in the download directory (a poisoned cache).
run_tampered() {
    mkdir -p "${work}/dl"
    cp "${src_bin}" "${work}/dl/overlapdata-check"
    printf '\0' >>"${work}/dl/overlapdata-check"
    local out code=0
    out=$(env OC_VERSION="${version}" OC_SHA256="${digest}" OC_PATH="${sigma_root}" \
        OC_RULES="${rule_file}" OC_DIR="${work}/dl" \
        OC_BASE_URL="http://127.0.0.1:${port}" \
        "${here}/run.sh" 2>&1) || code=$?
    if [ "${code}" = 1 ] && grep -qF "SHA-256 mismatch" <<<"${out}"; then
        echo "ok   tampered cached binary fails"
    else
        echo "FAIL tampered cached binary: exit ${code}"
        failures=$((failures + 1))
    fi
}
run_tampered

# Auto-detection: with no rule list, the pull request's changed rule files
# come from the files API (stubbed gh here) and the other changes are skipped.
mkdir -p "${work}/bin"
cat > "${work}/bin/gh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_PR_FILES:-}"
EOF
chmod +x "${work}/bin/gh"
printf '{"pull_request":{"number":7}}' > "${work}/event.json"

detect() {
    local name=$1 want=$2 fragment=$3 files=$4
    shift 4
    rm -rf "${work}/dl-detect"
    local out code=0
    out=$(cd "${sigma_root}" && env PATH="${work}/bin:${PATH}" \
        OC_VERSION="${version}" OC_SHA256="${digest}" OC_PATH="${sigma_root}" \
        OC_RULES="" OC_DIR="${work}/dl-detect" \
        OC_BASE_URL="http://127.0.0.1:${port}" GITHUB_STEP_SUMMARY=/dev/null \
        GITHUB_EVENT_NAME=pull_request GITHUB_EVENT_PATH="${work}/event.json" \
        GITHUB_REPOSITORY=frack113/sigmacatch FAKE_PR_FILES="${files}" \
        "$@" "${here}/run.sh" 2>&1) || code=$?
    if [ "${code}" = "${want}" ] && grep -qF -- "${fragment}" <<<"${out}"; then
        echo "ok   ${name}"
    else
        echo "FAIL ${name}: exit ${code} (want ${want}), output:"
        echo "${out}" | tail -5
        failures=$((failures + 1))
    fi
}

# (the call below carries the newline-separated changed-file list)
detect "changed rule files are detected from the pull request" 0 \
    "rule against corpus sample" \
    "$(printf '%s\n%s' \
        'rules/windows/builtin/security/mr_win_failed_logon_event_count.yml' \
        'regression_data/rules/windows/builtin/security/mr_win_failed_logon_event_count/info.yml')"
detect "a pull request without rule changes only notifies" 0 "nothing to check" \
    "$(printf '%s\n%s' \
        'regression_data/rules/windows/builtin/security/mr_win_failed_logon_event_count/info.yml' \
        'README.md')"
run "empty rules outside a pull request fail" 1 "pass rules explicitly" \
    OC_RULES="" GITHUB_EVENT_NAME=

if [ -n "${GH_TOKEN:-}" ]; then
    # A binary without a release attestation: the provenance path must refuse it.
    run "unattested binary fails closed" 1 "could not be verified" OC_SHA256=""
else
    echo "skip unattested binary fails closed (GH_TOKEN unset)"
fi

[ "${failures}" = 0 ] || { echo "${failures} check(s) failed"; exit 1; }
echo "all checks passed"
