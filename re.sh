#!/usr/bin/env bash
# re.sh — thin, reusable wrapper over Ghidra's analyzeHeadless.
#
# Subcommands:
#   import <binary> [--lang ID] [--base ADDR] [--name NAME] [--timeout S]
#       Create/refresh a Ghidra project, import <binary> as a raw image,
#       run auto-analysis. Project lives in $GHIDRA_RE_PROJECTS; the
#       program is named NAME (default: binary basename).
#
#   run <ScriptName> [script args...] [--name NAME]
#       Run a post-script (from scripts/) against an already-imported
#       program, without re-analysing. Script stdout is the result.
#
#   shell  --name NAME       Open the analyzed program in the GUI (if DISPLAY).
#
# Everything project-specific (which binary, which base, which MMIO
# windows) is passed in by the caller — nothing is hardcoded here.
set -euo pipefail
cd "$(dirname "$0")"
source ./env.sh
ghidra_re_check || exit 1

SCRIPTS="$GHIDRA_RE_HOME/scripts"
OUT="$GHIDRA_RE_HOME/out"
mkdir -p "$OUT" "$GHIDRA_RE_PROJECTS"

cmd="${1:-}"; shift || true

# shared option parse
NAME=""; LANG="ARM:LE:32:v7"; BASE="0x0"; TIMEOUT="1200"; BIN=""
SCRIPT=""; declare -a SARGS=()
case "$cmd" in
  import)
    BIN="${1:-}"; shift || true
    while [ $# -gt 0 ]; do case "$1" in
      --lang) LANG="$2"; shift 2;;
      --base) BASE="$2"; shift 2;;
      --name) NAME="$2"; shift 2;;
      --timeout) TIMEOUT="$2"; shift 2;;
      *) echo "import: unknown arg $1" >&2; exit 2;;
    esac; done
    [ -f "$BIN" ] || { echo "import: no such file: $BIN" >&2; exit 2; }
    [ -n "$NAME" ] || NAME="$(basename "$BIN")"
    echo "import: $BIN  lang=$LANG base=$BASE  name=$NAME"
    # Fresh import: delete any prior program of this name so re-import is clean.
    "$GHIDRA_HEADLESS" "$GHIDRA_RE_PROJECTS" re \
      -import "$BIN" -overwrite \
      -processor "$LANG" \
      -loader BinaryLoader -loader-baseAddr "$BASE" \
      -analysisTimeoutPerFile "$TIMEOUT" \
      -scriptPath "$SCRIPTS"
    ;;
  run)
    SCRIPT="${1:-}"; shift || true
    while [ $# -gt 0 ]; do case "$1" in
      --name) NAME="$2"; shift 2;;
      *) SARGS+=("$1"); shift;;
    esac; done
    [ -n "$SCRIPT" ] || { echo "run: need a script name" >&2; exit 2; }
    [ -n "$NAME" ]   || { echo "run: need --name <program> (the imported binary basename)" >&2; exit 2; }
    "$GHIDRA_HEADLESS" "$GHIDRA_RE_PROJECTS" re \
      -process "$NAME" -noanalysis \
      -scriptPath "$SCRIPTS" \
      -postScript "$SCRIPT" "${SARGS[@]}"
    ;;
  shell)
    while [ $# -gt 0 ]; do case "$1" in --name) NAME="$2"; shift 2;; *) shift;; esac; done
    "$GHIDRA_DIR/ghidraRun" &
    echo "Opened Ghidra GUI; project 're' is under $GHIDRA_RE_PROJECTS"
    ;;
  *)
    echo "usage: re.sh {import|run|shell} ... (see header)" >&2; exit 2;;
esac
