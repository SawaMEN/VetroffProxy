#!/usr/bin/env bash
# Resolve a successful PR input from the exact tested head, or an explicit run.
# The workflow still verifies the actual module/AAR digest before packaging.
set -euo pipefail
workflow="$1"
selected="$2"
key="$3"
if [[ "$workflow" != necko-android-experiment.yml && "$workflow" != android-tun.yml ]]; then
  exit 1
fi
if [[ "$selected" == legacy && "$workflow" == necko-android-experiment.yml ]]; then
  echo "$key=legacy" >> "$GITHUB_ENV"
  exit 0
fi
if [[ "$selected" != auto && ! "$selected" =~ ^[0-9]+$ ]]; then
  echo "Invalid native input run"
  exit 1
fi
for attempt in $(seq 1 380); do
  if [[ "$selected" == auto ]]; then
    [[ "$PR_HEAD" =~ ^[a-f0-9]{40}$ ]]
    event=${NATIVE_INPUT_EVENT:-pull_request}
    [[ "$event" == pull_request || "$event" == push ]]
    # Do not accept a differently sourced artifact or silently select older CI.
    run=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs" \
      -f event="$event" -f head_sha="$PR_HEAD" -f per_page=20 | \
      jq -c --arg head "$PR_HEAD" '[.workflow_runs[] | select(.head_sha == $head)] | sort_by(.id) | last // empty')
  else
    run=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$selected")
  fi
  if [[ -n "$run" ]]; then
    jq -e --arg path ".github/workflows/$workflow" '.path == $path' <<<"$run" >/dev/null
    echo "Native input $workflow: run $(jq -r '.id' <<<"$run"), status $(jq -r '.status' <<<"$run"), poll $attempt"
    if jq -e '.status == "completed"' <<<"$run" >/dev/null; then
      jq -e '.conclusion == "success"' <<<"$run" >/dev/null
      echo "$key=$(jq -r '.id' <<<"$run")" >> "$GITHUB_ENV"
      exit 0
    fi
  else
    echo "Native input $workflow: matching run not yet visible, poll $attempt"
  fi
  sleep 30
done
echo "Native input did not complete within bounded wait"
exit 1
