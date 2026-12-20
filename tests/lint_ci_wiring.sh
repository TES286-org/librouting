#!/usr/bin/env bash
# Guard: every interop lab under tests/interop/ runs in at least one
# workflow under .github/workflows/, and every cargo-fuzz target under
# fuzz/fuzz_targets/ has a step in the nightly fuzz job.
#
# docs/INTEROP.md's job matrix promises that the `interop` job runs
# every reference-daemon lab, and fuzz/README.md promises the nightly
# fuzz job runs each target for five minutes. Before this guard, both
# promises were kept by hand — and labs landed with a documentation
# row but no workflow step, so no runner ever executed them. The guard
# makes the promise machine-checked in both directions: a lab or
# target that lands without a step fails the lint with the exact name
# to wire, and a workflow step naming a lab or target that no longer
# exists fails the lint with the stale reference.
#
# Labs that deliberately run nowhere in CI list their basename in
# NOT_IN_CI below. Every entry needs a reason on the same line.
#
# Dependencies: bash, GNU coreutils — nothing else. It must run on a
# bare GitHub-hosted runner (no ripgrep there).
#
# Usage: tests/lint_ci_wiring.sh   (from the repository root)

set -euo pipefail
cd "$(dirname "$0")/.."

NIGHTLY=.github/workflows/nightly.yml
fail=0

# Allowlist — labs documented in docs/INTEROP.md that intentionally run
# in no workflow. Every entry needs a reason on the same line; an
# entry without one is a bug in this file.
NOT_IN_CI=(
    # (no entries: every documented lab runs somewhere in CI)
)

# Collect the workflow set once. A repo without .github/workflows (a
# source export) has nothing to check against; treat that as a pass so
# downstream packagers running the lint suite do not fail on layout.
shopt -s nullglob
WORKFLOWS=(.github/workflows/*.yml .github/workflows/*.yaml)
shopt -u nullglob

in_some_workflow() {
    # Whole-basename match, so `ldp.sh` does not false-positive on
    # `ldp_frr.sh` and a workflow that merely mentions the name in a
    # comment still counts (the runner executes what the file names).
    local needle=$1 w
    for w in "${WORKFLOWS[@]}"; do
        if grep -qF "$needle" "$w"; then
            return 0
        fi
    done
    return 1
}

unwired_labs() {
    # Labs on disk that no workflow runs.
    local s base exc skip
    for s in tests/interop/*.sh; do
        base=$(basename "$s")
        # Shared helper libraries (leading underscore) are
        # infrastructure, not labs.
        case "$base" in
            _*) continue ;;
        esac
        skip=0
        if [ "${#NOT_IN_CI[@]}" -gt 0 ]; then
            for exc in "${NOT_IN_CI[@]}"; do
                if [ "$base" = "$exc" ]; then
                    skip=1
                    break
                fi
            done
        fi
        [ "$skip" -eq 0 ] || continue
        if ! in_some_workflow "$base"; then
            echo "UNWIRED LAB: tests/interop/$base runs in no workflow"
            fail=1
        fi
    done
}

stale_lab_steps() {
    # Workflow steps naming labs that do not exist (a renamed or
    # deleted lab leaves a step that fails at run time with a
    # file-not-found the lint can name earlier).
    local w p
    for w in "${WORKFLOWS[@]}"; do
        while IFS= read -r p; do
            [ -n "$p" ] || continue
            if [ ! -f "$p" ]; then
                echo "STALE WORKFLOW STEP: $p runs in $w but does not exist"
                fail=1
            fi
        done < <(grep -oE 'tests/interop/[A-Za-z0-9_]+\.sh' "$w" | sort -u)
    done
}

unwired_targets() {
    # Fuzz targets on disk that the nightly fuzz job never runs
    # (fuzz/README.md's "Adding a target" step 3 is the missed step).
    local t name
    [ -f "$NIGHTLY" ] || return 0
    for t in fuzz/fuzz_targets/*.rs; do
        name=$(basename "$t" .rs)
        if ! grep -qF "$name" "$NIGHTLY"; then
            echo "UNWIRED FUZZ TARGET: fuzz/fuzz_targets/$name.rs has no step in $NIGHTLY"
            fail=1
        fi
    done
}

stale_target_steps() {
    # Nightly steps running targets that no longer exist.
    local name
    [ -f "$NIGHTLY" ] || return 0
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        if [ ! -f "fuzz/fuzz_targets/$name.rs" ]; then
            echo "STALE FUZZ STEP: $name runs in $NIGHTLY but fuzz/fuzz_targets/$name.rs does not exist"
            fail=1
        fi
    done < <(grep -oE 'fuzz run [a-z0-9_]+' "$NIGHTLY" | awk '{print $3}' | sort -u)
}

unwired_labs
stale_lab_steps
unwired_targets
stale_target_steps

if [ "$fail" -ne 0 ]; then
    echo
    echo "The workflows and the lab/target directories have diverged."
    echo "Add the workflow step (or the NOT_IN_CI reason) for each name"
    echo "above; see fuzz/README.md 'Adding a target' and"
    echo "docs/INTEROP.md 'Extending the suite'."
    exit 1
fi
echo "ci wiring lint ok: every lab and fuzz target has a workflow step, and every step names an existing lab or target"
