#!/usr/bin/env bash
set -euo pipefail

# Deterministic real-provider evidence for P12-IAM.7. Keycloak is a reference
# provider only; no Keycloak types or claims enter canonical O3K IAM.
keycloak_ready_timeout="${O3K_P12_7_KEYCLOAK_READY_TIMEOUT_SECONDS-300}"
if [[ ! "${keycloak_ready_timeout}" =~ ^[1-9][0-9]*$ ]] \
  || (( ${#keycloak_ready_timeout} > 3 )) \
  || (( 10#${keycloak_ready_timeout} > 600 )); then
  echo "P12-IAM.7: O3K_P12_7_KEYCLOAK_READY_TIMEOUT_SECONDS must be an integer between 1 and 600 (got '${keycloak_ready_timeout}')" >&2
  exit 2
fi
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

run_id="o3k-p12-7-${RANDOM}-${RANDOM}"
keycloak_image="quay.io/keycloak/keycloak:25.0.6@sha256:82c5b7a110456dbd42b86ea572e728878549954cc8bd03cd65410d75328095d2"
port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
workdir="$(mktemp -d)"
container="${run_id}-keycloak"
admin_password="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
alice_password="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
bob_password="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
operator_password="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
unbound_password="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
o3k_seed_password="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
cleanup() {
  docker rm -f "${container}" >/dev/null 2>&1 || true
  rm -rf "${workdir}"
}
trap cleanup EXIT

cat >"${workdir}/p12-7-realm.json" <<JSON
{
  "realm": "o3k-p12-7",
  "enabled": true,
  "clients": [{
    "clientId": "o3k-test",
    "name": "O3K P12.7 test client",
    "enabled": true,
    "publicClient": true,
    "directAccessGrantsEnabled": true,
    "standardFlowEnabled": false,
    "protocol": "openid-connect",
    "protocolMappers": [{
      "name": "o3k-audience",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-audience-mapper",
      "config": {
        "included.client.audience": "o3k",
        "id.token.claim": "false",
        "access.token.claim": "true"
      }
    }]
  }],
  "users": [
    {"username": "alice", "firstName": "Alice", "lastName": "Tenant", "email": "alice@example.test", "enabled": true, "emailVerified": true, "requiredActions": [], "credentials": [{"type": "password", "value": "${alice_password}", "temporary": false}]},
    {"username": "bob", "firstName": "Bob", "lastName": "Tenant", "email": "bob@example.test", "enabled": true, "emailVerified": true, "requiredActions": [], "credentials": [{"type": "password", "value": "${bob_password}", "temporary": false}]},
    {"username": "operator", "firstName": "Cloud", "lastName": "Operator", "email": "operator@example.test", "enabled": true, "emailVerified": true, "requiredActions": [], "credentials": [{"type": "password", "value": "${operator_password}", "temporary": false}]},
    {"username": "unbound", "firstName": "Unbound", "lastName": "User", "email": "unbound@example.test", "enabled": true, "emailVerified": true, "requiredActions": [], "credentials": [{"type": "password", "value": "${unbound_password}", "temporary": false}]}
  ]
}
JSON

docker run -d --name "${container}" --network host \
  -e KEYCLOAK_ADMIN=p12-7-admin \
  -e KEYCLOAK_ADMIN_PASSWORD="${admin_password}" \
  -e KC_HTTP_PORT="${port}" \
  -e KC_HOSTNAME="http://127.0.0.1:${port}" \
  -e KC_HOSTNAME_STRICT=false \
  -v "${workdir}/p12-7-realm.json:/opt/keycloak/data/import/p12-7-realm.json:ro" \
  "${keycloak_image}" start-dev --http-port="${port}" --import-realm \
  >/dev/null

now_microseconds() {
  local stamp="${EPOCHREALTIME}"
  printf '%s%s' "${stamp%%[.,]*}" "${stamp#*[.,]}"
}
discovery_file="${workdir}/discovery.json"
ready=false
ready_deadline_us=$(( $(now_microseconds) + keycloak_ready_timeout * 1000000 ))
while :; do
  remaining_us=$(( ready_deadline_us - $(now_microseconds) ))
  (( remaining_us > 0 )) || break
  # Never accept a stale/partial discovery document from an earlier probe.
  rm -f -- "${discovery_file}"
  remaining_ms=$(( (remaining_us + 999) / 1000 ))
  probe_ms=$(( remaining_ms < 5000 ? remaining_ms : 5000 ))
  connect_ms=$(( remaining_ms < 2000 ? remaining_ms : 2000 ))
  printf -v probe_max_time '%d.%03d' "$(( probe_ms / 1000 ))" "$(( probe_ms % 1000 ))"
  printf -v connect_timeout '%d.%03d' "$(( connect_ms / 1000 ))" "$(( connect_ms % 1000 ))"
  if curl -fsS --connect-timeout "${connect_timeout}" --max-time "${probe_max_time}" \
    "http://127.0.0.1:${port}/realms/o3k-p12-7/.well-known/openid-configuration" \
    -o "${discovery_file}" 2>/dev/null \
    && [[ -s "${discovery_file}" ]]; then
    ready=true
    break
  fi
  remaining_us=$(( ready_deadline_us - $(now_microseconds) ))
  (( remaining_us > 0 )) || break
  sleep_us=$(( remaining_us < 1000000 ? remaining_us : 1000000 ))
  sleep_ms=$(( (sleep_us + 999) / 1000 ))
  printf -v sleep_seconds '%d.%03d' "$(( sleep_ms / 1000 ))" "$(( sleep_ms % 1000 ))"
  sleep "${sleep_seconds}"
done
if [[ "${ready}" != true || ! -s "${discovery_file}" ]]; then
  echo "P12-IAM.7: Keycloak OIDC discovery unavailable after ${keycloak_ready_timeout}s (container ${container})" >&2
  exit 1
fi

issuer="$(python3 - "${discovery_file}" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["issuer"])
PY
)"
discovery="http://127.0.0.1:${port}/realms/o3k-p12-7/.well-known/openid-configuration"

# Re-apply passwords through the provider's administrative API after import.
# This keeps the realm export portable across Keycloak minor versions, whose
# imported credential metadata has changed more than once.
admin_token="$(curl -fsS -X POST "http://127.0.0.1:${port}/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=p12-7-admin -d password="${admin_password}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
reset_password() {
  local username="$1" password="$2" user_id
  user_id="$(curl -fsS -H "Authorization: Bearer ${admin_token}" \
    "http://127.0.0.1:${port}/admin/realms/o3k-p12-7/users?username=${username}&exact=true" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
  curl -fsS -X PUT -H "Authorization: Bearer ${admin_token}" -H 'Content-Type: application/json' \
    "http://127.0.0.1:${port}/admin/realms/o3k-p12-7/users/${user_id}/reset-password" \
    -d "{\"type\":\"password\",\"value\":\"${password}\",\"temporary\":false}" >/dev/null
}
reset_password alice "${alice_password}"
reset_password bob "${bob_password}"
reset_password operator "${operator_password}"
reset_password unbound "${unbound_password}"

token_for() {
  local response
  response="$(curl -sS -X POST "http://127.0.0.1:${port}/realms/o3k-p12-7/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=o3k-test -d username="$1" -d password="$2")"
  python3 -c 'import json,sys
payload=json.loads(sys.argv[1])
if "access_token" not in payload:
    raise SystemExit("Keycloak token exchange failed: " + str(payload.get("error_description", payload.get("error", "unknown error"))))
print(payload["access_token"])' "${response}"
}
subject_for() {
  python3 - "$1" <<'PY'
import base64, json, sys
part = sys.argv[1].split(".")[1]
print(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["sub"])
PY
}

alice_token="$(token_for alice "${alice_password}")"
bob_token="$(token_for bob "${bob_password}")"
operator_token="$(token_for operator "${operator_password}")"
unbound_token="$(token_for unbound "${unbound_password}")"
alice_subject="$(subject_for "${alice_token}")"
bob_subject="$(subject_for "${bob_token}")"
operator_subject="$(subject_for "${operator_token}")"

if [[ -z "${O3K_DATABASE_URL:-}" ]]; then
  export O3K_P12_7_SQLITE_PATH="${workdir}/p12-7.sqlite"
fi
export O3K_P12_7_ISSUER="${issuer}"
export O3K_P12_7_DISCOVERY_URL="${discovery}"
export O3K_P12_7_ALICE_TOKEN="${alice_token}"
export O3K_P12_7_BOB_TOKEN="${bob_token}"
export O3K_P12_7_OPERATOR_TOKEN="${operator_token}"
export O3K_P12_7_UNBOUND_TOKEN="${unbound_token}"
export O3K_P12_7_ALICE_SUBJECT="${alice_subject}"
export O3K_P12_7_BOB_SUBJECT="${bob_subject}"
export O3K_P12_7_OPERATOR_SUBJECT="${operator_subject}"
export O3K_P12_7_BOOTSTRAP_SECRET="${o3k_seed_password}"
export O3K_P12_7_KEYCLOAK_PORT="${port}"
export O3K_P12_7_KEYCLOAK_ADMIN_PASSWORD="${admin_password}"
export O3K_P12_7_WORKDIR="${workdir}"
export P12_8_ALICE_PASSWORD="${alice_password}"
export P12_8_BOB_PASSWORD="${bob_password}"
export P12_8_OPERATOR_PASSWORD="${operator_password}"

cargo test --locked -p o3kd --test p12_iam_7_real_oidc --all-features -- \
  --ignored --nocapture

# Reuse the same real IdP, durable store and operator binding for the native
# quota production-composition journey. This keeps the quota administration
# proof on the accepted OIDC/IAM boundary rather than a test-only token path.
cargo test --locked -p o3kd --test p12_7_convergence --all-features -- \
  native_quota_operator_http_uses_real_iam_and_durable_cas --ignored --nocapture

if [[ -n "${O3K_P12_7_AFTER_HOOK:-}" ]]; then
  "${O3K_P12_7_AFTER_HOOK}"
fi

echo "P12-IAM.7 real federation evidence: PASS"
