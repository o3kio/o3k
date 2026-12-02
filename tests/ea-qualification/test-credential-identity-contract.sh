#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-testlab.sh"
grep -Fq 'campaign_uid="${SUDO_UID:-$(id -u)}"' "$script"
grep -Fq 'chown "$campaign_uid:$campaign_gid" "$SSH_KEY" "$SSH_KEY.pub"' "$script"
grep -Fq 'chown "$campaign_uid:$campaign_gid" "$KNOWN_HOSTS"' "$script"
echo 'EA credential identity contract: PASS'
