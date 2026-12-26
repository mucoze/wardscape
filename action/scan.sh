#!/usr/bin/env bash
# Runs `wardscape scan` once per listed file. Inputs arrive as environment variables so that
# their values are never parsed as shell code. Every file is scanned before the step fails, and
# the worst exit code is returned. With history-dir, each file has its own history file there.
set -uo pipefail

venv="${VENV_DIR:?VENV_DIR is not set}"
format="${INPUT_FORMAT:-text}"
out_dir="${INPUT_OUTPUT_DIR:-wardscape-results}"

case "$format" in
  text) ext="" ;;
  json | sarif | html) ext="$format" ;;
  *) echo "::error::format must be text, json, sarif or html" >&2; exit 2 ;;
esac

common=(--format "$format")
[[ -n "${INPUT_FAIL_ON:-}" ]] && common+=(--fail-on "$INPUT_FAIL_ON")
case "${INPUT_FAIL_ON_UNKNOWN:-false}" in
  true) common+=(--fail-on-unknown) ;;
  false) ;;
  *) echo "::error::fail-on-unknown must be true or false" >&2; exit 2 ;;
esac
[[ -n "${INPUT_EVIDENCE:-}" ]] && common+=(--evidence "$INPUT_EVIDENCE")
[[ -n "${INPUT_ACCEPT:-}" ]] && common+=(--accept "$INPUT_ACCEPT")
while IFS= read -r p; do
  [[ -n "$p" ]] && common+=(--prowler "$p")
done <<<"${INPUT_PROWLER:-}"

history_dir="${INPUT_HISTORY_DIR:-}"
[[ -n "$ext" ]] && mkdir -p "$out_dir"
[[ -n "$history_dir" ]] && mkdir -p "$history_dir"

worst=0
count=0
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  count=$((count + 1))
  name="${path#./}"
  name="${name//\//__}"
  history=()
  [[ -n "$history_dir" ]] && history=(--history "$history_dir/$name.history.json")
  if [[ -n "$ext" ]]; then
    "$venv/bin/wardscape" scan "$path" "${common[@]}" ${history[@]+"${history[@]}"} >"$out_dir/$name.$ext"
  else
    "$venv/bin/wardscape" scan "$path" "${common[@]}" ${history[@]+"${history[@]}"}
  fi
  code=$?
  ((code > worst)) && worst=$code
done <<<"${INPUT_PATHS:-}"

if ((count == 0)); then
  echo "::error::paths lists no file to scan" >&2
  exit 2
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "results-dir=${ext:+$out_dir}" >>"$GITHUB_OUTPUT"
fi
exit "$worst"
