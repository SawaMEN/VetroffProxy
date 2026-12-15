#!/usr/bin/env bash
# Resolve a successful native input from the exact tested head, or an explicit run.
# The workflow still verifies the actual module/AAR digest before packaging.
set -euo pipefail
workflow="$1"
selected="$2"
key="$3"
if [[ "$workflow" != necko-android-experiment.yml && "$workflow" != android-tun.yml ]]; then
  exit 1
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
    jq -e --arg path ".github/workflows/$workflow" --arg repo "$GITHUB_REPOSITORY" '.path == $path and .head_repository.full_name == $repo' <<<"$run" >/dev/null
    echo "Native input $workflow: run $(jq -r '.id' <<<"$run"), status $(jq -r '.status' <<<"$run"), poll $attempt"
    if jq -e '.status == "completed"' <<<"$run" >/dev/null; then
      jq -e '.conclusion == "success"' <<<"$run" >/dev/null
      run_id=$(jq -r '.id' <<<"$run")
      # A successful run can outlive its artifacts. Never publish an input
      # selection until every required artifact is present and unexpired.
      if [[ "$workflow" == necko-android-experiment.yml ]]; then
        required=(android-necko-geckoview-module-unqualified android-necko-build-provenance)
      else
        required=(vetroff-native-tun-android-arm64)
      fi
      artifacts=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$run_id/artifacts?per_page=100" | jq -s '[.[].artifacts[]]')
      for name in "${required[@]}"; do
        if ! jq -e --arg name "$name" '[.[] | select(.name == $name and .expired == false and .size_in_bytes > 0)] | length == 1' <<<"$artifacts" >/dev/null; then
          echo "::error::Native input run $run_id has no unique, non-expired artifact named $name. A successful run alone is insufficient."
          exit 1
        fi
      done
      echo "$key=$run_id" >> "$GITHUB_ENV"
      exit 0
    fi
  else
    echo "Native input $workflow: matching run not yet visible, poll $attempt"
  fi
  sleep 30
done
echo "Native input did not complete within bounded wait"
exit 1
