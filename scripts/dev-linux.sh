#!/usr/bin/env bash
set -euo pipefail

# Hot-reload Cargo dev runner for Linux / WSL Ubuntu.
# Usage: ./scripts/dev-linux.sh [check|test|clippy|gui-check|gui-run|cli-profile]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

JOB="${1:-check}"

if command -v bacon >/dev/null 2>&1; then
    exec bacon "$JOB"
elif command -v cargo-watch >/dev/null 2>&1; then
    case "$JOB" in
        check)       exec cargo watch -w crates -w apps/sweeprs-gui -x "check --workspace --all-targets" ;;
        test)        exec cargo watch -w crates -w rules -x "test --workspace" ;;
        clippy)      exec cargo watch -w crates -w apps/sweeprs-gui -x "clippy --workspace --all-targets" ;;
        gui-check)   exec cargo watch -w crates -w apps/sweeprs-gui -x "check --manifest-path apps/sweeprs-gui/Cargo.toml" ;;
        gui-run)     exec cargo watch -w crates -w apps/sweeprs-gui -x "run --manifest-path apps/sweeprs-gui/Cargo.toml" ;;
        cli-profile) exec cargo watch -w crates -x "run -p sweeprs-cli -- profile" ;;
        *)
            echo "Unknown job: $JOB (expected: check|test|clippy|gui-check|gui-run|cli-profile)" >&2
            exit 1
            ;;
    esac
else
    echo "Neither 'bacon' nor 'cargo-watch' is installed." >&2
    echo "Install the community-standard watcher with:" >&2
    echo "  cargo install --locked bacon" >&2
    exit 1
fi
