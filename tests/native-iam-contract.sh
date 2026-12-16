#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
CONTRACT="${ROOT_DIR}/contracts/openapi/native-iam.yaml"

python3 - "${ROOT_DIR}" "${CONTRACT}" <<'PY'
import pathlib
import re
import sys
import json

import jsonschema
import yaml

root = pathlib.Path(sys.argv[1]).resolve()
contract_path = pathlib.Path(sys.argv[2]).resolve()
data = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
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
assert secret_scheme == {
    "type": "apiKey",
    "in": "header",
    "name": "X-O3K-Bootstrap-Secret",
    "description": secret_scheme["description"],
}
assert "never a bearer token" in secret_scheme["description"]

bootstrap_responses = data["paths"]["/bootstrap/operator"]["post"]["responses"]
assert set(bootstrap_responses) == {"200", "400", "401", "403", "409", "503"}
assert bootstrap_responses["200"]["headers"]["Cache-Control"]["schema"] == {
    "type": "string",
    "const": "no-store",
}

governance = {item for item in expected if item[0].startswith("/operator/governance/")}
assert len(governance) == 22, f"governance operation count drift: {len(governance)}"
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
request_validator = jsonschema.Draft202012Validator(
    schemas["NativeTokenRequest"], resolver=resolver, format_checker=format_checker
)
for name in (
    "PasswordProjectRequest",
    "PasswordSystemOperatorRequest",
    "ProjectFederatedRequest",
    "SystemOperatorRequest",
):
    request_validator.validate(examples[name]["value"])

password_base = {"method": "password", "password": {"user_id": "op-1", "password": "pw"}}
assert request_validator.is_valid({"auth": {**password_base, "project_id": "proj-1"}})
assert request_validator.is_valid({"auth": {**password_base, "scope": {"kind": "system"}}})
assert not request_validator.is_valid(
    {"auth": {**password_base, "project_id": "proj-1", "scope": {"kind": "system"}}}
), "PasswordAuth must reject project_id combined with system scope"
assert not request_validator.is_valid({"auth": password_base}), (
    "PasswordAuth must reject missing scope selector (no unscoped native password token)"
)
assert not request_validator.is_valid({"auth": {**password_base, "scope": {"kind": "project"}}})
assert not request_validator.is_valid(
    {"auth": {**password_base, "scope": {"kind": "system", "role": "operator"}}}
)
assert not request_validator.is_valid(
    {"auth": {**password_base, "project_id": "proj-1", "roles": ["operator"]}}
)
# project_id="system" is only a project identifier string (never a System scope alias);
# runtime project lookup fails closed with 401 because no such project exists.
assert request_validator.is_valid({"auth": {**password_base, "project_id": "system"}})

bootstrap_request_validator = jsonschema.Draft202012Validator(
    schemas["InitialOperatorBootstrapRequest"], resolver=resolver, format_checker=format_checker
)
bootstrap_request = examples["InitialOperatorBootstrapRequest"]["value"]
bootstrap_request_validator.validate(bootstrap_request)
for missing in ("request_id", "installation_id", "site_id", "operator_name"):
    assert not bootstrap_request_validator.is_valid(
        {key: value for key, value in bootstrap_request.items() if key != missing}
    ), f"InitialOperatorBootstrapRequest missing {missing} must fail"
for field in ("installation_id", "site_id"):
    assert not bootstrap_request_validator.is_valid({**bootstrap_request, field: "not-a-uuid"})
assert not bootstrap_request_validator.is_valid({**bootstrap_request, "request_id": ""})
assert not bootstrap_request_validator.is_valid({**bootstrap_request, "operator_name": ""})
assert not bootstrap_request_validator.is_valid({**bootstrap_request, "principal_id": "bootstrap-user"})
assert not bootstrap_request_validator.is_valid({**bootstrap_request, "roles": ["operator"]})
assert not bootstrap_request_validator.is_valid({**bootstrap_request, "password": "caller-chosen"})

bootstrap_response_validator = jsonschema.Draft202012Validator(
    schemas["InitialOperatorBootstrapResponse"], resolver=resolver, format_checker=format_checker
)
governance_validator = jsonschema.Draft202012Validator(
    governance_schema, format_checker=format_checker
)
committed = examples["InitialOperatorCommittedResponse"]["value"]
replayed = examples["InitialOperatorReplayResponse"]["value"]
for response_example in (committed, replayed):
    bootstrap_response_validator.validate(response_example)
    governance_validator.validate(response_example)
assert "secret" in committed and len(committed["secret"]) >= 32
assert "secret" not in replayed
assert committed["principal"]["id"] != "bootstrap-user"
assert committed["operator_assignment"]["profile"] == "operator-console"
assert committed["operator_assignment"]["enabled"] is True
assert committed["credential"]["disclosure_state"] == "disclosure-committed"
assert not bootstrap_response_validator.is_valid(
    {key: value for key, value in replayed.items() if key != "operator_assignment"}
)
assert not bootstrap_response_validator.is_valid(
    {**replayed, "credential": {**replayed["credential"], "verifier": "pbkdf2:leak"}}
)
assert not governance_validator.is_valid(
    {**replayed, "operator_assignment": {**replayed["operator_assignment"], "enabled": "yes"}}
)
assert not governance_validator.is_valid(
    {**replayed, "operator_assignment": {**replayed["operator_assignment"], "profile": ""}}
)

assignment_validator = jsonschema.Draft202012Validator(schemas["AssignmentCreate"], resolver=resolver)
assignment_validator.validate(
    {"principal_id": "user-1", "project_id": "proj-1", "role_id": "role-1"}
)
assert not assignment_validator.is_valid({"principal_id": "user-1", "project_id": "proj-1"})
assert not assignment_validator.is_valid(
    {"principal_id": "user-1", "project_id": "proj-1", "role_id": "role-1", "system": True}
)

operator_validator = jsonschema.Draft202012Validator(
    schemas["OperatorAssignmentCreate"], resolver=resolver
)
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
    validator = jsonschema.Draft202012Validator(
        schemas[schema_name], resolver=resolver, format_checker=format_checker
    )
    validator.validate(valid_body)
    assert not validator.is_valid({key: v for key, v in valid_body.items() if key != "request_id"})
    assert not validator.is_valid({**valid_body, "request_id": ""})
    assert not validator.is_valid({**valid_body, "unexpected": True})
assert not jsonschema.Draft202012Validator(
    schemas["DisableGovernanceIdentityRequest"], resolver=resolver
).is_valid({"request_id": "r-6", "kind": "domain", "id": "default"})

token_issued = {
    "operation_id": "op-1",
    "token_type": "Bearer",
    "token": "REDACTED_GOVERNANCE_TOKEN",
    "issued_at": 1_700_000_000,
    "expires_at": 1_700_000_900,
}
assert 0 < token_issued["expires_at"] - token_issued["issued_at"] <= 900
jsonschema.Draft202012Validator(schemas["TokenIssuedView"], resolver=resolver).validate(token_issued)
governance_validator.validate(token_issued)
assert not governance_validator.is_valid({**token_issued, "raw_jwt": "header.payload.sig"})

for view_name in ("PrincipalView", "GovernanceCredentialView"):
    view_properties = schemas[view_name]["properties"]
    for secret in ("password_hash", "password", "secret", "token", "private_key", "verifier"):
        assert secret not in view_properties, f"{view_name} leaked {secret}"

text = contract_path.read_text(encoding="utf-8")
assert "REDACTED_EXTERNAL_TOKEN" in text
assert "password_hash" not in text
for forbidden in ("client_secret", "private_key", "jwks_cache", "Authorization: Bearer ey"):
    assert forbidden not in text, f"secret/private trust material leaked: {forbidden}"
assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", text)

print(
    "native IAM OpenAPI contract validated: 27 operations, PasswordAuth system scope, "
    "one-time EA operator bootstrap, check-12 schemas, security, and redaction"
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
