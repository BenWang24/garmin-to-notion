#!/usr/bin/env bash
# Decide whether this scheduled run can be skipped because the sync already
# succeeded today (Asia/Taipei calendar day).
#
# Writes "skip=true" or "skip=false" to $GITHUB_OUTPUT (stdout when unset).
# - Manual runs (workflow_dispatch) always run.
# - Any lookup problem fails open: the sync runs rather than being skipped.
#
# Env: GITHUB_REPOSITORY, GITHUB_EVENT_NAME, GH_TOKEN (needs actions:read),
#      WORKFLOW_FILE (default sync.yml), SYNC_TZ (default Asia/Taipei)
set -uo pipefail

repo="${GITHUB_REPOSITORY:-}"
event="${GITHUB_EVENT_NAME:-}"
workflow="${WORKFLOW_FILE:-sync.yml}"
tz="${SYNC_TZ:-Asia/Taipei}"

emit() {
  echo "skip=$1" >> "${GITHUB_OUTPUT:-/dev/stdout}"
}

if [ "$event" != "schedule" ]; then
  echo "Event '$event' is not a scheduled retry: running the sync."
  emit false
  exit 0
fi

if [ -z "$repo" ]; then
  echo "GITHUB_REPOSITORY is not set: running the sync."
  emit false
  exit 0
fi

# Start of today in the sync's time zone, expressed in UTC for the API filter.
day="$(TZ="$tz" date +%F)"
start_epoch="$(TZ="$tz" date -d "$day 00:00" +%s)"
since="$(date -u -d "@$start_epoch" +%Y-%m-%dT%H:%M:%SZ)"

if ! count="$(gh api -X GET "repos/$repo/actions/workflows/$workflow/runs" \
    -f status=success -f "created=>=$since" -f per_page=1 --jq '.total_count' 2>&1)"; then
  echo "Could not look up earlier runs ($count): running the sync."
  emit false
  exit 0
fi

if ! [[ "$count" =~ ^[0-9]+$ ]]; then
  echo "Unexpected API answer '$count': running the sync."
  emit false
  exit 0
fi

if [ "$count" -gt 0 ]; then
  echo "A run already succeeded today ($day $tz, since $since): skipping this retry."
  emit true
else
  echo "No successful run yet today ($day $tz, since $since): running the sync."
  emit false
fi
