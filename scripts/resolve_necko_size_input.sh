#!/usr/bin/env bash
# Resolve a live baseline/TUN artifact from the candidate's exact main revision.
set -euo pipefail
workflow="$1"
selected="$2"
key="$3"
head="$4"
[[ "$head" =~ ^[a-f0-9]{40}$ ]]
case "$workflow:$key" in
  necko-android-experiment.yml:BASELINE_RUN)
    required=(android-necko-geckoview-module-unqualified android-necko-build-provenance) ;;
  android-tun.yml:TUN_RUN)
    required=(vetroff-native-tun-android-arm64) ;;
  *) exit 2 ;;
esac
if [[ "$selected" == auto ]]; then
  runs=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs" \
    -f branch=main -f head_sha="$head" -f status=success -f per_page=100 | jq -c '.workflow_runs | sort_by(.id) | reverse')
else
  [[ "$selected" =~ ^[0-9]+$ ]]
  runs=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$selected" | jq -c '[.]')
fi
while IFS= read -r run; do
  if ! jq -e --arg repo "$GITHUB_REPOSITORY" --arg head "$head" --arg path ".github/workflows/$workflow" '
    .path == $path and .head_repository.full_name == $repo
    and .head_branch == "main" and .head_sha == $head
    and .status == "completed" and .conclusion == "success"
  ' <<<"$run" >/dev/null; then continue; fi
  id=$(jq -r '.id' <<<"$run")
  artifacts=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$id/artifacts?per_page=100" | jq -s '[.[].artifacts[]]')
  live=true
  for name in "${required[@]}"; do
    if ! jq -e --arg name "$name" '
      [.[] | select(.name == $name and .expired == false and .size_in_bytes > 0)] | length == 1
    ' <<<"$artifacts" >/dev/null; then live=false; break; fi
  done
  if [[ "$live" == true ]]; then
    echo "$key=$id" >> "$GITHUB_ENV"
    exit 0
  fi
done < <(jq -c '.[]' <<<"$runs")
echo "::error::No successful $workflow run with live matching artifacts on main at $head. Build a fresh baseline/TUN at that revision, then re-run comparison."
exit 1
