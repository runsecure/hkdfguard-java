#!/usr/bin/env bash
#
# Runs hkdfguard-cryptoprovider-pipelineagent's tests, and the end-to-end ones over the real tools
# (hkdfguard-pipeline's PipelineAgentIntegrationTest): builds hkdfguard-pipeline and a test build of
# hkdfguard from a checkout of hkdfguard-native-linux, then has PipelineAgent drive the one and the
# other decrypt what it made. Linux only. Needs JDK 25, and the Rust toolchain the checkout's
# rust-toolchain.toml pins.
#
# mvnw verify alone reports the end-to-end tests as skipped, having no tools to run. Here a skipped
# one is a failure.
#
# Usage:
#   scripts/check-pipeline-agent.sh [NATIVE_CHECKOUT]     # default: ../hkdfguard-native-linux
#
# Environment:
#   HKDFGUARD_TEST_TMPDIR  where the tests make their folders: one that only this user or root can
#                          change, all the way up, and so not beneath /tmp. Default: ~/.cache.

set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $# -le 1 ]] || die "usage: scripts/check-pipeline-agent.sh [NATIVE_CHECKOUT]"
[[ "$(uname -s)" == Linux ]] || die "hkdfguard-pipeline runs on Linux only"

repository="$(cd "$(dirname "$0")/.." && pwd)"
native="${1:-${repository}/../hkdfguard-native-linux}"
[[ -f "${native}/pipeline/Cargo.toml" ]] || die "${native} is not a checkout of hkdfguard-native-linux with the pipeline package"
native="$(cd "${native}" && pwd)"

echo "==> building the native tools from ${native}"
(
    # From the checkout, so that rustup reads its rust-toolchain.toml. In the target folders its own
    # scripts/pipeline-e2e.sh uses. Each package alone: built together, they would share features.
    cd "${native}"
    RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths cargo build --locked -p hkdfguard --bin hkdfguard
    CARGO_TARGET_DIR=target/pipeline cargo build --locked -p hkdfguard-pipeline
)
export HKDFGUARD_TEST_PIPELINE_TOOL="${native}/target/pipeline/debug/hkdfguard-pipeline"
export HKDFGUARD_TEST_PIPELINE_HOST_TOOL="${native}/target/test-paths/debug/hkdfguard"

echo "==> testing"
cd "${repository}"
run_tests() {
    ./mvnw -B -ntp -pl hkdfguard-cryptoprovider-pipelineagent,hkdfguard-pipeline -am test \
        -Dsurefire.failIfNoSpecifiedTests=false "-Dtest=$1"
}
report=hkdfguard-pipeline/target/surefire-reports/TEST-io.github.runsecure.hkdfguard.pipeline.PipelineAgentIntegrationTest.xml
rm -f "${report}"
run_tests 'PipelineAgentTest*,PipelineAgentIntegrationTest'
# The build succeeds where a test was skipped, or none was found.
grep -q '<testcase ' "${report}" 2>/dev/null || die "no end-to-end test ran"
! grep -q '<skipped' "${report}" || die "an end-to-end test was skipped"

# In a locale whose charset can't hold every name, the agent must refuse one rather than change it.
echo "==> testing a name that isn't ASCII under LC_ALL=C"
LC_ALL=C run_tests 'PipelineAgentTest*#encrypt_passesANameThatIsNotAscii_orRefusesIt'

echo "==> the pipeline agent works with these tools"
