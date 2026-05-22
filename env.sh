#!/usr/bin/env bash
# env.sh — resolve the JDK + Ghidra runtime for the headless harness.
#
# Sourced by bootstrap.sh and re.sh. Project-agnostic: the only thing
# tying the harness to a host is GHIDRA_RE_RUNTIME, which is overridable.
# When this directory is extracted to a standalone repo, nothing here
# changes — point GHIDRA_RE_RUNTIME elsewhere if the runtime moves.

# Directory containing this harness (works whether sourced or executed).
GHIDRA_RE_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export GHIDRA_RE_HOME

# Where the heavy binaries (JDK, Ghidra) live. Default: alongside the
# harness in .runtime/ (gitignored). Override to share one runtime
# across several checkouts:  export GHIDRA_RE_RUNTIME=/home/repo/re-tools
export GHIDRA_RE_RUNTIME="${GHIDRA_RE_RUNTIME:-$GHIDRA_RE_HOME/.runtime}"

# Resolved tool paths (symlinks created by bootstrap.sh).
export JAVA_HOME="$GHIDRA_RE_RUNTIME/jdk"
export GHIDRA_DIR="$GHIDRA_RE_RUNTIME/ghidra"
export GHIDRA_HEADLESS="$GHIDRA_DIR/support/analyzeHeadless"
export PATH="$JAVA_HOME/bin:$PATH"

# Ghidra honours JAVA_HOME_OVERRIDE to avoid needing java on PATH.
export JAVA_HOME_OVERRIDE="$JAVA_HOME"

# Shared Ghidra project directory (one project per imported binary).
# NOTE: Ghidra rejects any path component starting with '.', so this must
# NOT live under .runtime/. out/ is gitignored and dot-free.
export GHIDRA_RE_PROJECTS="${GHIDRA_RE_PROJECTS:-$GHIDRA_RE_HOME/out/projects}"

ghidra_re_check() {
    local ok=1
    if [ ! -x "$JAVA_HOME/bin/java" ]; then
        echo "ghidra-re: JDK not found at $JAVA_HOME (run bootstrap.sh)" >&2
        ok=0
    fi
    if [ ! -x "$GHIDRA_HEADLESS" ]; then
        echo "ghidra-re: Ghidra not found at $GHIDRA_DIR (run bootstrap.sh)" >&2
        ok=0
    fi
    [ "$ok" = 1 ]
}
