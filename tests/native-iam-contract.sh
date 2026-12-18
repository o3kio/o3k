#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
CONTRACT="${ROOT_DIR}/contracts/openapi/native-iam.yaml"

python3 - "${ROOT_DIR}" "${CONTRACT}" <<'PY'
import datetime
import json
import pathlib
import re
import sys
import uuid

import jsonschema
import yaml

root = pathlib.Path(sys.argv[1]).resolve()
contract_path = pathlib.Path(sys.argv[2]).resolve()
text = contract_path.read_text(encoding="utf-8")
data = yaml.safe_load(text)
governance_schema = json.loads(
    (root / "contracts" / "native-governance-v1.schema.json").read_text(encoding="utf-8")
)

assert data["openapi"] == "3.1.2"
assert data["x-o3k-openapi-policy"] == {"target": "3.1.2", "status": "target"}
assert data["x-o3k-baseline"]["coverage"] == "native-iam"

expected = {
    ("/bootstrap/operator", "post", "bootstrapInitialOperator"),
    ("/identity/tokens", "post", "issueNativeToken"),
    ("/identity/scopes", "post", "discoverFederatedScopes"),
    ("/identity/me", "get", "getNativeIdentityContext"),
    ("/operator/profile", "get", "getOperatorProfile"),
    ("/operator/governance/projects", "get", "listGovernanceProjects"),
    ("/operator/governance/projects", "post", "createGovernanceProject"),
    ("/operator/governance/projects/{id}", "get", "getGovernanceProject"),
    ("/operator/governance/principals", "get", "listGovernancePrincipals"),
    ("/operator/governance/principals", "post", "createGovernancePrincipal"),
    ("/operator/governance/principals/{id}", "get", "getGovernancePrincipal"),
    ("/operator/governance/roles", "get", "listGovernanceRoles"),
    ("/operator/governance/capabilities", "get", "listGovernanceCapabilities"),
    ("/operator/governance/assignments", "get", "listGovernanceAssignments"),
    ("/operator/governance/assignments", "post", "createGovernanceAssignment"),
    ("/operator/governance/assignments/{id}", "delete", "deleteGovernanceAssignment"),
    ("/operator/governance/operator-assignments", "get", "listGovernanceOperatorAssignments"),
    ("/operator/governance/operator-assignments", "post", "createGovernanceOperatorAssignment"),
    ("/operator/governance/operator-assignments/{id}", "delete", "deleteGovernanceOperatorAssignment"),
    ("/operator/governance/credentials", "post", "createGovernanceCredential"),
    ("/operator/governance/credentials/{id}", "get", "getGovernanceCredential"),
    ("/operator/governance/credentials/{id}/actions/rotate", "post", "rotateGovernanceCredential"),
    ("/operator/governance/credentials/{id}/actions/disable", "post", "disableGovernanceCredential"),
    ("/operator/governance/tokens", "post", "issueGovernanceProjectToken"),
    ("/operator/governance/identities/actions/disable", "post", "disableGovernanceIdentity"),
    ("/operator/governance/memberships", "post", "assignGovernanceMembership"),
    ("/operator/governance/memberships/actions/remove", "post", "removeGovernanceMembership"),
}
actual = {
    (path, method, operation["operationId"])
    for path, item in data["paths"].items()
    for method, operation in item.items()
    if method in {"get", "post", "put", "patch", "delete"}
}
assert actual == expected, f"native IAM operation drift: expected {expected}, got {actual}"

unauthenticated = {"/identity/tokens", "/identity/scopes"}
bootstrap_secret = {"/bootstrap/operator"}
for path, method, operation_id in expected:
    operation = data["paths"][path][method]
    assert operation["responses"], f"{operation_id} has no responses"
    if path in unauthenticated:
        assert operation.get("security", []) == [], f"{operation_id} must stay unauthenticated"
    elif path in bootstrap_secret:
        assert operation["security"] == [{"bootstrapSecretAuth": []}], (
            f"{operation_id} must require only X-O3K-Bootstrap-Secret"
        )
    else:
        assert operation["security"] == [{"bearerAuth": []}], f"{operation_id} security drift"

secret_scheme = data["components"]["securitySchemes"]["bootstrapSecretAuth"]
assert secret_scheme["type"] == "apiKey"
assert secret_scheme["in"] == "header"
assert secret_scheme["name"] == "X-O3K-Bootstrap-Secret"
assert "never a bearer token" in secret_scheme["description"]

bootstrap_op = data["paths"]["/bootstrap/operator"]["post"]
bootstrap_responses = bootstrap_op["responses"]
assert set(bootstrap_responses) == {"200", "400", "401", "403", "409", "503"}
assert bootstrap_responses["200"]["headers"]["Cache-Control"]["schema"] == {
    "type": "string",
    "const": "no-store",
}

token_op = data["paths"]["/identity/tokens"]["post"]
assert set(token_op["responses"]) == {"201", "400", "401", "403", "503"}, (
    "issueNativeToken must declare 403 for non-EA PasswordAuth scope denial"
)
assert token_op["responses"]["201"]["headers"]["Cache-Control"]["schema"]["const"] == "no-store"

governance = {item for item in expected if item[0].startswith("/operator/governance/")}
assert len(governance) == 22, f"governance operation count drift: {len(governance)}"
reads = {item for item in governance if item[1] == "get"}
mutations = {item for item in governance if item[1] in {"post", "delete"}}
assert len(reads) == 9 and len(mutations) == 13
assert ("/operator/governance/credentials/{id}", "get", "getGovernanceCredential") in reads
for path, method, operation_id in governance:
    assert data["paths"][path][method]["security"] == [{"bearerAuth": []}], (
        f"{operation_id} must require bearerAuth"
    )

assert "application/problem+json" in json.dumps(data["components"]["responses"])
codes = set(data["components"]["schemas"]["ProblemDetails"]["properties"]["code"]["enum"])
assert codes == {
    "BAD_REQUEST", "UNSUPPORTED_OPERATION", "UNAUTHORIZED", "FORBIDDEN",
    "RESOURCE_NOT_FOUND", "CONFLICT", "REQUEST_TOO_LARGE", "INVALID_CURSOR",
    "UNSUPPORTED_MEDIA_TYPE", "NOT_AVAILABLE", "INTERNAL_ERROR",
}

resolver = jsonschema.RefResolver.from_schema(data)
format_checker = jsonschema.FormatChecker()
schemas = data["components"]["schemas"]
examples = data["components"]["examples"]


def validator_for(schema):
    return jsonschema.Draft202012Validator(
        schema, resolver=resolver, format_checker=format_checker
    )


# Group 4: strict per-method tagged union on /identity/tokens.
request_validator = validator_for(schemas["NativeTokenRequest"])
for name in (
    "PasswordProjectRequest",
    "PasswordSystemOperatorRequest",
    "TokenReauthRequest",
    "ProjectFederatedRequest",
    "SystemOperatorRequest",
):
    request_validator.validate(examples[name]["value"])

password_base = {"method": "password", "password": {"user_id": "op-1", "password": "pw"}}
token_base = {"method": "token", "token": "native-token"}
fed_project = {"method": "federated", "project_id": "proj-1", "federated": {"access_token": "ext"}}
fed_system = {"method": "federated", "federated": {"access_token": "ext", "scope": {"kind": "system"}}}

valid_auths = [
    {**password_base, "project_id": "proj-1"},
    {**password_base, "scope": {"kind": "system"}},
    token_base,
    fed_project,
    fed_system,
    # project_id="system" is only a project identifier string (never a System scope alias);
    # runtime project lookup fails closed with 401 because no such project exists.
    {**password_base, "project_id": "system"},
]
for auth in valid_auths:
    assert request_validator.is_valid({"auth": auth}), f"expected valid auth: {auth}"

invalid_auths = [
    # PasswordAuth scope/selector violations and cross-method members.
    password_base,
    {**password_base, "project_id": "proj-1", "scope": {"kind": "system"}},
    {**password_base, "scope": {"kind": "project"}},
    {**password_base, "scope": {"kind": "system", "role": "operator"}},
    {**password_base, "project_id": "proj-1", "roles": ["operator"]},
    {**password_base, "password": {"user_id": "op-1", "password": "pw", "domain_id": "default"}},
    {**password_base, "federated": {"access_token": "ext"}},
    {**password_base, "token": "native-token"},
    {**password_base, "scope": {"kind": "system"}, "federated": {"access_token": "ext"}},
    # TokenAuth cross-method members.
    {**token_base, "project_id": "proj-1"},
    {**token_base, "scope": {"kind": "system"}},
    {**token_base, "password": password_base["password"]},
    {**token_base, "federated": {"access_token": "ext"}},
    # Federated project cross-method/scope members.
    {**fed_project, "federated": {"access_token": "ext", "scope": {"kind": "system"}}},
    {**fed_project, "password": password_base["password"]},
    {**fed_project, "scope": {"kind": "system"}},
    # Federated system cross-method members.
    {**fed_system, "project_id": "proj-1"},
    {**fed_system, "password": password_base["password"]},
    {**fed_system, "token": "native-token"},
    {**fed_system, "federated": {"access_token": "ext", "scope": {"kind": "system"}, "extra": 1}},
    # Unknown method or missing method.
    {"method": "api_key", "token": "x"},
    {"password": password_base["password"], "project_id": "proj-1"},
]
for auth in invalid_auths:
    assert not request_validator.is_valid({"auth": auth}), f"expected rejected auth: {auth}"

# Group 2 & 8: touched NativeTokenResponse schema drift (password_expires_at: null).
response_validator = validator_for(schemas["NativeTokenResponse"])
for name in ("NativePasswordProjectTokenResponse", "NativePasswordSystemTokenResponse"):
    response_validator.validate(examples[name]["value"])
sys_token = examples["NativePasswordSystemTokenResponse"]["value"]["token"]
proj_token = examples["NativePasswordProjectTokenResponse"]["value"]["token"]
assert "project" not in sys_token
assert sys_token["system"] == {"all": True}
assert sys_token["user"]["domain"] == {"id": "default", "name": "Default"}
assert sys_token["user"]["password_expires_at"] is None
assert "project" in proj_token and "system" not in proj_token
both_scopes = json.loads(json.dumps(examples["NativePasswordSystemTokenResponse"]["value"]))
both_scopes["token"]["project"] = proj_token["project"]
assert not response_validator.is_valid(both_scopes)
missing_scope = json.loads(json.dumps(examples["NativePasswordSystemTokenResponse"]["value"]))
del missing_scope["token"]["system"]
assert not response_validator.is_valid(missing_scope)
assert "password_expires_at" in schemas["PrincipalProjection"]["required"]
issued = datetime.datetime.fromisoformat(sys_token["issued_at"].replace("Z", "+00:00"))
expires = datetime.datetime.fromisoformat(sys_token["expires_at"].replace("Z", "+00:00"))
assert 0 < (expires - issued).total_seconds() <= 900
missing_pwd_exp = json.loads(json.dumps(examples["NativePasswordSystemTokenResponse"]["value"]))
del missing_pwd_exp["token"]["user"]["password_expires_at"]
assert not response_validator.is_valid(missing_pwd_exp)

# Group 1, 5, 7, 8: InitialOperatorBootstrapRequest UUIDv4, normalization, and control/byte rules.
bootstrap_request_validator = validator_for(schemas["InitialOperatorBootstrapRequest"])
bootstrap_request = examples["InitialOperatorBootstrapRequest"]["value"]
bootstrap_request_validator.validate(bootstrap_request)
for field in ("installation_id", "site_id"):
    parsed = uuid.UUID(bootstrap_request[field])
    assert parsed.version == 4, f"{field} example must be UUIDv4"
    assert str(parsed) == bootstrap_request[field], f"{field} example must be lowercase hyphenated"

# Uppercase hyphenated UUIDv4 is accepted by the schema and normalized to lowercase at runtime.
upper_request = {
    **bootstrap_request,
    "installation_id": bootstrap_request["installation_id"].upper(),
}
bootstrap_request_validator.validate(upper_request)
assert str(uuid.UUID(upper_request["installation_id"])) == bootstrap_request["installation_id"]

for missing in ("request_id", "installation_id", "site_id", "operator_name"):
    assert not bootstrap_request_validator.is_valid(
        {key: value for key, value in bootstrap_request.items() if key != missing}
    ), f"InitialOperatorBootstrapRequest missing {missing} must fail"

v5_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "o3k:remote-enrollment:installation:abc"))
v7_id = "018f1f6d-7b7a-7cc2-9c1a-529c02c89a43"
for field in ("installation_id", "site_id"):
    for bad_id in ("not-a-uuid", v5_id, v7_id, bootstrap_request[field].replace("-", ""), "{" + bootstrap_request[field] + "}"):
        assert not bootstrap_request_validator.is_valid({**bootstrap_request, field: bad_id}), (
            f"{field} must reject non-canonical/non-v4 value {bad_id}"
        )

for bad_key in ("", "x" * 129, "bad\x00key", "bad\nkey", "bad\tkey", "bad\x7fkey"):
    assert not bootstrap_request_validator.is_valid({**bootstrap_request, "request_id": bad_key})
bootstrap_request_validator.validate({**bootstrap_request, "request_id": "k" * 128})

for bad_name in ("", " leading", "trailing ", "\tleading", "a\nb", "a\x00b", "a\x7fb", "n" * 257):
    assert not bootstrap_request_validator.is_valid({**bootstrap_request, "operator_name": bad_name})
bootstrap_request_validator.validate({**bootstrap_request, "operator_name": "ea operator"})
bootstrap_request_validator.validate({**bootstrap_request, "operator_name": "n" * 256})

for extra in (
    {"principal_id": "bootstrap-user"},
    {"roles": ["operator"]},
    {"password": "caller-chosen"},
    {"scope": {"kind": "system"}},
):
    assert not bootstrap_request_validator.is_valid({**bootstrap_request, **extra})

# Group 3, 7, 8: response snapshot, 43-char secret, human user kind, and operator-console profile const.
bootstrap_response_validator = validator_for(schemas["InitialOperatorBootstrapResponse"])
governance_validator = jsonschema.Draft202012Validator(
    governance_schema, format_checker=format_checker
)
committed = examples["InitialOperatorCommittedResponse"]["value"]
replayed = examples["InitialOperatorReplayResponse"]["value"]
for response_example in (committed, replayed):
    bootstrap_response_validator.validate(response_example)
    governance_validator.validate(response_example)

assert re.fullmatch(r"[A-Za-z0-9_-]{43}", committed["secret"])
assert "secret" not in replayed
assert committed["principal"]["kind"] == "user"
assert committed["principal"]["enabled"] is True
assert committed["principal"]["id"] != "bootstrap-user"
assert committed["operator_assignment"]["profile"] == "operator-console"
assert committed["operator_assignment"]["enabled"] is True
assert committed["credential"]["status"] == "active"
assert committed["credential"]["disclosure_state"] == "disclosure-committed"
assert replayed == {key: value for key, value in committed.items() if key != "secret"}

for bad_secret in ("x" * 42, "x" * 44, "x" * 42 + "+"):
    assert not bootstrap_response_validator.is_valid({**committed, "secret": bad_secret})
assert not bootstrap_response_validator.is_valid(
    {key: value for key, value in replayed.items() if key != "operator_assignment"}
)
assert not bootstrap_response_validator.is_valid(
    {**replayed, "principal": {**replayed["principal"], "kind": "service"}}
)
assert not bootstrap_response_validator.is_valid(
    {**replayed, "credential": {**replayed["credential"], "verifier": "pbkdf2:leak"}}
)
for bad_profile in ("", "root"):
    assert not bootstrap_response_validator.is_valid(
        {**replayed, "operator_assignment": {**replayed["operator_assignment"], "profile": bad_profile}}
    )
    assert not governance_validator.is_valid(
        {**replayed, "operator_assignment": {**replayed["operator_assignment"], "profile": bad_profile}}
    )
assert not governance_validator.is_valid(
    {**replayed, "operator_assignment": {**replayed["operator_assignment"], "enabled": "yes"}}
)

# Existing assignment/operator-assignment and check-12 schemas.
assignment_validator = validator_for(schemas["AssignmentCreate"])
assignment_validator.validate({"principal_id": "user-1", "project_id": "proj-1", "role_id": "role-1"})
assert not assignment_validator.is_valid({"principal_id": "user-1", "project_id": "proj-1"})
assert not assignment_validator.is_valid(
    {"principal_id": "user-1", "project_id": "proj-1", "role_id": "role-1", "system": True}
)

operator_validator = validator_for(schemas["OperatorAssignmentCreate"])
operator_validator.validate({"principal_id": "user-1"})
operator_validator.validate({"principal_id": "user-1", "profile": "operator-console"})
assert not operator_validator.is_valid({"principal_id": "user-1", "profile": "root"})

check12_requests = {
    "CreateGovernanceProjectRequest": {"request_id": "r-1", "name": "ea-qa-a"},
    "CreateGovernancePrincipalRequest": {"request_id": "r-2", "name": "ea-qa-user"},
    "CreateGovernanceCredentialRequest": {"request_id": "r-3", "principal_id": "user-1"},
    "GovernanceCredentialActionRequest": {"request_id": "r-4"},
    "IssueGovernanceProjectTokenRequest": {
        "request_id": "r-5", "principal_id": "user-1", "project_id": "proj-1"
    },
    "DisableGovernanceIdentityRequest": {
        "request_id": "r-6", "kind": "principal", "id": "user-1"
    },
    "GovernanceMembershipRequest": {
        "request_id": "r-7", "principal_id": "user-1", "project_id": "proj-1", "role_id": "member"
    },
}
for schema_name, valid_body in check12_requests.items():
    validator = validator_for(schemas[schema_name])
    validator.validate(valid_body)
    assert not validator.is_valid({key: v for key, v in valid_body.items() if key != "request_id"})
    assert not validator.is_valid({**valid_body, "request_id": ""})
    assert not validator.is_valid({**valid_body, "request_id": "nul\x00"})
    assert not validator.is_valid({**valid_body, "unexpected": True})
assert not validator_for(schemas["DisableGovernanceIdentityRequest"]).is_valid(
    {"request_id": "r-6", "kind": "domain", "id": "default"}
)

token_issued = {
    "operation_id": "op-1",
    "token_type": "Bearer",
    "token": "REDACTED_GOVERNANCE_TOKEN",
    "issued_at": 1_700_000_000,
    "expires_at": 1_700_000_900,
}
assert 0 < token_issued["expires_at"] - token_issued["issued_at"] <= 900
validator_for(schemas["TokenIssuedView"]).validate(token_issued)
governance_validator.validate(token_issued)
assert not governance_validator.is_valid({**token_issued, "raw_jwt": "header.payload.sig"})

for view_name in ("PrincipalView", "PrincipalProjection", "GovernanceCredentialView"):
    view_properties = schemas[view_name]["properties"]
    for secret in ("password_hash", "password", "secret", "token", "private_key", "verifier"):
        assert secret not in view_properties, f"{view_name} leaked {secret}"

# Normative traceability anchors for all 8 independent-review groups.
spec52 = (root / "docs/specs/SPEC-0052-early-access-profile-and-acceptance.md").read_text(encoding="utf-8")
spec44 = (root / "docs/specs/SPEC-0044-native-iam-governance-v1.md").read_text(encoding="utf-8")
spec36 = (root / "docs/specs/SPEC-0036-federated-identity-ingress-v1.md").read_text(encoding="utf-8")
for anchor in (
    "/etc/o3k/installation-identity.json",
    "o3k-installation-identity-v1",
    "UUIDv4",
    "UUIDv5",
    "NativeApiState",
    "O_EXCL",
    "rows_affected() == 1",
    "READ COMMITTED",
    "ON CONFLICT DO UPDATE",
    "Deterministic check order",
    "deny_unknown_fields",
    "403 FORBIDDEN",
    "min(configured_token_ttl, 900)",
    "governance:IssueProjectToken",
    "exactly one",
    "HTTP correlation request_id",
    "after extraction",
    "creation-time snapshot",
    "UTF-8 bytes",
    "password_expires_at",
    "Concurrent first-operator race",
    "Replay after disable",
    "Verification fencing",
    "Accepted contract amendment (2026-12-18)",
    "payload.backend == \"postgresql\"",
    "concurrent_sqlite_bootstrap_has_exactly_one_winner",
    "postgres_bootstrap_distinct_installation_ids_are_globally_serialized",
    "pg_advisory_xact_lock",
    "all 24 check-12 operations = 1 bootstrap + 1",
    "0068_installation_operator_bootstrap.sql",
    "0066_audit_scope_kind",
    "payload.installation_id != payload.site_id",
    "disabled `Default` domain",
    "injected non-operator `System`",
    "TokenAuth",
    "Keystone",
    "preflights `--secret-out`",
    "cannot consume the one-time server",
    "single-link regular file",
    "authenticated credential rotation",
):
    assert anchor in spec52, f"SPEC-0052 missing review anchor: {anchor}"
assert "OperatorAssignmentView.profile" in spec44
assert "all 24 check-12 operations" in spec44
assert "PasswordAuth" in spec36 and "403" in spec36
assert "accepted contract amendment" in spec52.lower()
assert "exact-artifact evidence" in spec52
assert "Proposed for owner acceptance" not in spec52
assert "Proposed EA amendment" not in text
assert "proposed EA one-time" not in text

for anchor in (
    "/etc/o3k/installation-identity.json",
    "NativeApiState",
    "rows_affected() == 1",
    "READ COMMITTED",
    "PostgreSQL-only verified-EA runtime",
    "distinct",
    "enabled Default domain",
    "401",
    "403",
    "TokenAuth",
    "Keystone",
    "injected non-operator System AuthContext",
    "preflights",
    "O3K_BOOTSTRAP_SECRET_FILE",
    "credential rotation",
    "re-bootstrap",
    "409",
    "bootstrap-user",
    "effective_scope=system",
    "owner_scope=system",
    "password_expires_at",
):
    assert anchor in bootstrap_op["description"] or anchor in text, (
        f"native-iam.yaml missing contract anchor: {anchor}"
    )
assert "Accepted EA amendment (SPEC-0052 check 12" in bootstrap_op["description"]
assert "no installed-evidence or" in bootstrap_op["description"]
assert "proposed" not in text.lower()

assert "REDACTED_EXTERNAL_TOKEN" in text
assert "password_hash" not in text
for forbidden in ("client_secret", "private_key", "jwks_cache", "Authorization: Bearer ey"):
    assert forbidden not in text, f"secret/private trust material leaked: {forbidden}"
assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", text)

print(
    "native IAM OpenAPI contract validated: 27 operations, strict tagged union, "
    "EA-gated PasswordAuth system scope, UUIDv4/CAS bootstrap contract, "
    "creation-time replay snapshot, schema drift fixes, security, and redaction"
)
PY

generated=$(mktemp)
trap 'rm -f "${generated}"' EXIT
npx --yes openapi-typescript@7.8.0 "${CONTRACT}" -o "${generated}" >/dev/null
for operation in \
    bootstrapInitialOperator \
    issueNativeToken \
    discoverFederatedScopes \
    getNativeIdentityContext \
    getOperatorProfile \
    listGovernanceProjects \
    getGovernanceProject \
    createGovernanceProject \
    createGovernancePrincipal \
    createGovernanceCredential \
    getGovernanceCredential \
    rotateGovernanceCredential \
    disableGovernanceCredential \
    issueGovernanceProjectToken \
    disableGovernanceIdentity \
    assignGovernanceMembership \
    removeGovernanceMembership \
    listGovernanceAssignments \
    createGovernanceAssignment \
    deleteGovernanceAssignment \
    createGovernanceOperatorAssignment; do
    grep -q "${operation}" "${generated}"
done
echo "native IAM generated-client smoke passed"
