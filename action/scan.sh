#!/usr/bin/env bash
# Runs `wardscape scan` once per listed file. Inputs arrive as environment variables so that
# their values are never parsed as shell code. Every file is scanned before the step fails, and
# the worst exit code is returned. With history-dir, each file has its own history file there.
# With aws-regions, `wardscape collect bedrock` first reads the accounts into wardscape-aws.json,
# which is then scanned like a listed file; a failed collection exits 2 after the others.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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
paths="${INPUT_PATHS:-}"
aws_failed=""
profiles="${INPUT_AWS_PROFILES:-}"
regions="${INPUT_AWS_REGIONS:-}"

if [[ -n "${profiles//[[:space:]]/}" && -z "${regions//[[:space:]]/}" ]]; then
  echo "::error::aws-profiles needs aws-regions" >&2
  exit 2
fi
if [[ -n "${regions//[[:space:]]/}" ]]; then
  # --option=value cannot be read as another option, whatever the value starts with.
  collect=()
  while IFS= read -r region; do
    [[ -n "$region" ]] && collect+=("--region=$region")
  done <<<"$regions"
  while IFS= read -r profile; do
    [[ -n "$profile" ]] && collect+=("--profile=$profile")
  done <<<"$profiles"
  if "$venv/bin/wardscape" collect bedrock "${collect[@]}" --output wardscape-aws.json; then
    paths+=$'\nwardscape-aws.json'
  else
    echo "::error::collecting the AWS accounts failed" >&2
    worst=2
    aws_failed=1
  fi
fi

summary="${GITHUB_STEP_SUMMARY:-}"
if [[ -n "$history_dir" && -n "$summary" ]]; then
  {
    echo "### wardscape: what changed since the last run"
    echo
    echo "| Scanned file | New | Returning | Unchanged | Resolved | No longer present | Now unknown | Compared with |"
    echo "|---|---|---|---|---|---|---|---|"
  } >>"$summary"
fi

# GitHub refuses a folder upload whose SARIF files share an automation id, so with two or more
# files each run gets its own category. A single file keeps none, so that the alerts of a
# repository that already uploads it keep matching.
total=0
while IFS= read -r path; do
  [[ -n "$path" ]] && total=$((total + 1))
done <<<"$paths"

while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  count=$((count + 1))
  name="${path#./}"
  name="${name//\//__}"
  history=()
  [[ -n "$history_dir" ]] && history=(--history "$history_dir/$name.history.json")
  category=()
  [[ "$format" == sarif ]] && ((total > 1)) && category=(--sarif-category "wardscape/$name")
  if [[ -n "$ext" ]]; then
    "$venv/bin/wardscape" scan "$path" "${common[@]}" ${category[@]+"${category[@]}"} ${history[@]+"${history[@]}"} >"$out_dir/$name.$ext"
  else
    "$venv/bin/wardscape" scan "$path" "${common[@]}" ${history[@]+"${history[@]}"}
  fi
  code=$?
  ((code > worst)) && worst=$code
  if [[ -n "$history_dir" && -n "$summary" ]] && ((code < 2)); then
    # The same snapshot scanned again repeats the recorded run and leaves the history unchanged.
    report="$(mktemp)"
    "$venv/bin/wardscape" scan "$path" "${common[@]}" --format json \
      --history "$history_dir/$name.history.json" >"$report" 2>/dev/null
    "$venv/bin/python" "$here/summary.py" "$report" "$path" >>"$summary"
    rm -f "$report"
  fi
done <<<"$paths"

if ((count == 0)) && [[ -z "$aws_failed" ]]; then
  echo "::error::paths lists no file to scan" >&2
  exit 2
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "results-dir=${ext:+$out_dir}" >>"$GITHUB_OUTPUT"
fi
exit "$worst"
