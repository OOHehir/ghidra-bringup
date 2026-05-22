#!/usr/bin/env bash
# bootstrap.sh — install (or verify) the JDK + Ghidra runtime.
#
# Idempotent: re-running does nothing if a working runtime is present.
# On a fresh host it downloads a pinned-major JDK (Temurin 21, the
# Ghidra 11/12 baseline) and the latest public Ghidra release into
# $GHIDRA_RE_RUNTIME, then symlinks jdk/ and ghidra/ to the extracted
# trees so env.sh can find them regardless of exact version strings.
set -euo pipefail
cd "$(dirname "$0")"
source ./env.sh

DL="$GHIDRA_RE_RUNTIME/dl"
mkdir -p "$GHIDRA_RE_RUNTIME" "$DL" "$GHIDRA_RE_PROJECTS"

# --- JDK ---------------------------------------------------------------
if [ -x "$JAVA_HOME/bin/java" ] && "$JAVA_HOME/bin/java" -version >/dev/null 2>&1; then
    echo "bootstrap: JDK present ($("$JAVA_HOME/bin/java" -version 2>&1 | head -1))"
else
    echo "bootstrap: installing Temurin JDK 21..."
    JDK_URL="https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jdk/hotspot/normal/eclipse"
    curl -sL -o "$DL/jdk21.tar.gz" "$JDK_URL"
    tar xzf "$DL/jdk21.tar.gz" -C "$GHIDRA_RE_RUNTIME"
    jdkdir="$(ls -d "$GHIDRA_RE_RUNTIME"/jdk-21* | head -1)"
    ln -sfn "$jdkdir" "$JAVA_HOME"
    echo "bootstrap: JDK -> $jdkdir"
fi

# --- Ghidra ------------------------------------------------------------
if [ -x "$GHIDRA_HEADLESS" ]; then
    echo "bootstrap: Ghidra present ($(basename "$(readlink -f "$GHIDRA_DIR")"))"
else
    echo "bootstrap: installing latest public Ghidra..."
    GHIDRA_URL="$(curl -s https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest \
        | grep -oE '"browser_download_url": *"[^"]*_PUBLIC_[^"]*\.zip"' \
        | head -1 | sed -E 's/.*"(https[^"]*)"/\1/')"
    echo "bootstrap: $GHIDRA_URL"
    curl -sL -o "$DL/ghidra.zip" "$GHIDRA_URL"
    if command -v unzip >/dev/null; then
        unzip -q "$DL/ghidra.zip" -d "$GHIDRA_RE_RUNTIME"
    else
        ( cd "$GHIDRA_RE_RUNTIME" && "$JAVA_HOME/bin/jar" xf "$DL/ghidra.zip" )
    fi
    ghdir="$(ls -d "$GHIDRA_RE_RUNTIME"/ghidra_*_PUBLIC | head -1)"
    ln -sfn "$ghdir" "$GHIDRA_DIR"
    echo "bootstrap: Ghidra -> $ghdir"
fi

ghidra_re_check && echo "bootstrap: runtime OK ($(readlink -f "$GHIDRA_DIR" | xargs basename), $("$JAVA_HOME/bin/java" -version 2>&1 | head -1))"
