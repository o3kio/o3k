#!/usr/bin/env bash
set -Eeuo pipefail
parse() { awk -F: '$1 ~ /^[[:space:]]*State[[:space:]]*$/ {gsub(/[[:space:]]/, "", $2); print tolower($2); exit}'; }
[[ "$(printf 'Name: images\nState: running\n' | parse)" == running ]]
[[ "$(printf 'Name: images\nState: inactive\n' | parse)" == inactive ]]
[[ -z "$(printf 'Name: images\n' | parse)" ]]
echo 'EA installer pool-state predicate: PASS'
