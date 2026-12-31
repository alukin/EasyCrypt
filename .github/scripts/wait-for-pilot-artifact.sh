#!/usr/bin/env bash
set -euo pipefail

name=${1:?Pass the name of the peer artifact}
url="$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts"

for ((attempt = 0; attempt < 90; attempt++)); do
    if response=$(curl --fail --silent --show-error --max-time 10 --get \
        --header "Authorization: Bearer ${GH_TOKEN:?}" \
        --header 'Accept: application/vnd.github+json' \
        --data-urlencode "name=$name" "$url"); then
        if jq -e --arg name "$name" 'any(.artifacts[]; .name == $name and .expired == false)' \
            >/dev/null <<< "$response"; then
            exit 0
        fi
    fi
    sleep 5
done

printf 'Timed out waiting for peer artifact %s\n' "$name" >&2
exit 1
