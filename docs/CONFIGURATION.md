# O3K configuration

`o3kd` validates its complete configuration before opening a listening socket.
The default profile is local and safe: it listens on `127.0.0.1:8080`, uses
`./data`, JSON logs at the `info` level, and the stateful `fake` provider.

## Precedence

Values are merged in this order, from lowest to highest priority:

1. built-in defaults;
2. the optional TOML file selected by `--config` or `O3K_CONFIG`;
3. `O3K_*` environment variables;
4. command-line flags.

The `--config` flag takes precedence over `O3K_CONFIG` for selecting the file.
Unknown TOML keys and command-line options are rejected. Errors identify the
problem without printing secret values.

`metrics_listen_addr` is disabled by default (`None`). When configured through
TOML, `O3K_METRICS_LISTEN_ADDR`, or `--metrics-listen-addr`, it must parse as a
socket address with a loopback IP (`127.0.0.0/8` or `::1`); non-loopback and
invalid addresses are rejected before startup. The dedicated loopback-only
`/metrics` listener is separate from the public API and `/healthz`/`/readyz`
listeners. See the proposed ADR-0199 / SPEC-0053 contract (pending human
approval) for the bounded metric families and redaction rules.

## Fields

| Setting | TOML key | Environment | CLI flag | Default |
| --- | --- | --- | --- | --- |
| Listen address | `listen_addr` | `O3K_LISTEN_ADDR` | `--listen-addr` | `127.0.0.1:8080` |
| Metrics listen address | `metrics_listen_addr` | `O3K_METRICS_LISTEN_ADDR` | `--metrics-listen-addr` | disabled (`None`) |
| Data directory | `data_dir` | `O3K_DATA_DIR` | `--data-dir` | `./data` |
| Log format | `log_format` | `O3K_LOG_FORMAT` | `--log-format` | `json` |
| Log filter | `log_filter` | `O3K_LOG_FILTER` | `--log-filter` | `info` |
| Provider | `provider` | `O3K_PROVIDER` | `--provider` | `fake` |
| CellHV endpoint | `cellhv_endpoint` | `O3K_CELLHV_ENDPOINT` | `--cellhv-endpoint` | required for `cellhv` |
| CellHV expected version | `cellhv_expected_version` | `O3K_CELLHV_EXPECTED_VERSION` | `--cellhv-expected-version` | required for `cellhv` |
| CellHV CA certificate | `cellhv_ca_certificate` | `O3K_CELLHV_CA_CERTIFICATE` | `--cellhv-ca-certificate` | unset |
| CellHV client certificate | `cellhv_client_certificate` | `O3K_CELLHV_CLIENT_CERTIFICATE` | `--cellhv-client-certificate` | unset |
| CellHV client key | `cellhv_client_key` | `O3K_CELLHV_CLIENT_KEY` | `--cellhv-client-key` | unset |
| Bootstrap secret | `bootstrap_secret` | `O3K_BOOTSTRAP_SECRET` | `--bootstrap-secret` | unset |
| Bootstrap password | `bootstrap_password` | `O3K_BOOTSTRAP_PASSWORD` | `--bootstrap-password` | unset |
| TestLab bootstrap flavors | `testlab_bootstrap_flavors` | `O3K_TESTLAB_BOOTSTRAP_FLAVORS` | `--testlab-bootstrap-flavors` | disabled |
| Token signing key | `token_signing_key` | `O3K_TOKEN_SIGNING_KEY` | `--token-signing-key` | unset |
| Token verification keys | `token_verification_keys` | `O3K_TOKEN_VERIFICATION_KEYS` | `--token-verification-key` (repeatable) | unset |
| Compute control address | `compute_control_addr` | `O3K_COMPUTE_CONTROL_ADDR` | `--compute-control-addr` | `127.0.0.1:50051` |
| Compute server certificate | `compute_server_certificate` | `O3K_COMPUTE_SERVER_CERTIFICATE` | `--compute-server-certificate` | unset |
| Compute server private key | `compute_server_private_key` | `O3K_COMPUTE_SERVER_PRIVATE_KEY` | `--compute-server-private-key` | unset |
| Compute client CA | `compute_client_ca` | `O3K_COMPUTE_CLIENT_CA` | `--compute-client-ca` | unset |
| Authorized compute agents | `compute_authorized_agents` | `O3K_COMPUTE_AUTHORIZED_AGENTS` | `--compute-authorized-agents` | unset |

The host-local `o3k-compute` agent accepts `O3K_COMPUTE_MAX_DISK_GB` as an
explicit, operator-declared Placement disk-capacity bound. Its default is
`0`, which intentionally keeps the agent unschedulable until the operator
provides a trusted value; disk format support is not capacity evidence.
The packaged libvirt profile installs with `O3K_COMPUTE_MAX_DISK_GB=30` (room for the
installer-created TestLab VM plus at least two user VMs)
(`packaging/install.sh`); tune it per host before scheduling larger flavors.

The host-local libvirt adapter selects guest hardware from `O3K_COMPUTE_CPU_MODE`
(`host-model` default, `host-passthrough`, or `custom`), `O3K_COMPUTE_CPU_MODEL`
(required only with `custom`), and `O3K_COMPUTE_MACHINE_TYPE` (`latest-q35`
default or an exact versioned `pc-q35-*` machine type such as `pc-q35-8.2`).
Malformed or contradictory values (for example `custom` without a model, a
model with `host-model`, or legacy unversioned `pc`/`q35` aliases) are rejected
during configuration parsing, so `o3k-compute` exits before serving.

At startup the selected versioned machine type is resolved from live host
capabilities, and libvirt domain capabilities are queried for that machine type
and the `kvm` virttype. `host-model`/`host-passthrough` support and custom CPU
models must be explicitly supported (custom models only with `usable="yes"` in
a supported `custom` mode); the host node CPU model is not a fallback. If live
capability discovery fails or the selected CPU mode/model/machine type is
unsupported, the `o3k-compute` process stays running but reports libvirt
readiness false, and new creates fail closed before network/TAP preparation or
any libvirt host mutation.

The packaged libvirt profile also configures libvirtd unix-socket
authorization for the o3k service account: `packaging/install.sh` installs a
policykit-1 rule (`/etc/polkit-1/rules.d/50-o3k-libvirt.rules`) granting only
user `o3k` the `org.libvirt.unix.manage` action. Debian 12's libvirtd
defaults to `auth_unix_rw = "polkit"`, where the session-less service account
cannot authenticate; the rule is inert on hosts with an active
`auth_unix_rw = "none"` (Ubuntu 24.04).

`log_format` accepts `json` or `pretty`; `provider` accepts `fake`, `cellhv`, or
`agent`. The `agent` provider requires complete compute TLS configuration and
an authorized-agent mapping. TLS can also be enabled independently while the
`fake` provider is selected, which is useful for protected protocol tests.
Although `libvirt` remains a reserved profile value for packaging and release
tracking, `o3kd` rejects it before startup. The `agent` provider is the only
supported path to the host-local `o3k-compute` libvirt adapter; the daemon must
never construct or open a local libvirt adapter. Protected real-host execution
and guest-level acceptance remain evidence-gated follow-ups.
The CellHV profile now connects to the configured versioned endpoint; HTTPS
endpoints additionally require the CA, client certificate, and client key.
The default address must remain loopback unless an operator explicitly changes
it. Secrets have redacted `Debug` and `Display` representations and must not be
included in logs, errors, or command output.

The Keystone bootstrap token route is enabled only when both
`bootstrap_password` and a random `token_signing_key` (at least 32 bytes) are
configured. Keep both values outside the TOML file when possible, for example
in a protected environment or secret manager.

`testlab_bootstrap_flavors` is disabled by default. It accepts `enabled` or
`disabled` case-insensitively; an unset or empty environment value means
disabled, and any other value is rejected before startup. Only when this
option is explicitly enabled does `o3kd` seed the TestLab `test.small` and
`test.medium` flavors. Production and Early Access deployments must leave it
disabled and create flavors through a tenant-admin API request. The Helm chart
defaults `config.testlabBootstrapFlavors` to `false`; disposable TestLab
launchers opt in explicitly via `O3K_TESTLAB_BOOTSTRAP_FLAVORS=enabled`.

`token_verification_keys` is an optional list of previously active signing keys
accepted only for verifying unexpired tokens during rotation. In TOML it is an
array; in the environment it is comma-separated; on the command line repeat
`--token-verification-key`. Each key must be at least 32 bytes and must not
contain a newline. An empty or whitespace-only `O3K_TOKEN_VERIFICATION_KEYS`
environment value is treated as unset and does not clear keys configured in the
TOML file; non-empty environment values override file values as usual. To
rotate, move the old active key into the verification-key list, configure the
new key as `token_signing_key`, restart, and remove the old verification key
after the maximum token TTL (one hour in the bootstrap profile). O3K issues
symmetric HS256 JWTs carrying a `kid` SHA-256 fingerprint of the active key;
asymmetric signing and JWKS publication are not supported.

Tokens issued by releases that predate the `kid` requirement have no `kid`
header and are rejected fail-closed after upgrade; verification never accepts
kid-less tokens. During a rolling upgrade, requests can reach either an older
or an upgraded replica, so pre-change tokens may yield intermittent 401
responses until clients re-authenticate. Drain in-flight sessions or wait out
the maximum token TTL (one hour in the bootstrap profile) around the rollout.
Immediate token revocation (`DELETE /v3/auth/tokens`) remains unsupported in the
compatibility profile; tokens are TTL-bounded (see SPEC-0044).

Tokens issued before the typed scope discriminator existed are interpreted
fail-closed during verification: a legacy token without a scope claim is
project-scoped only when it carries a `project` claim that names an existing
enabled durable project row, and unscoped otherwise. A legacy token is never
interpreted as System-scoped. The literal project ID or name `system` is an
ordinary project scope and requires a real enabled project row; it does not
grant operator or System authority. Tokens referencing a deleted or disabled
project, or a legacy token without a matching durable project, are rejected
with 401 after upgrade.

## Password generation and Kolla-Ansible reuse

Use `scripts/generate-passwords.sh` to create the protected environment file
idempotently. It preserves existing O3K values, generates separate strong
values for the bootstrap password and token signing key, and writes atomically
with mode `0600`. If `O3K_BOOTSTRAP_PASSWORD` is absent, an existing Kolla-
Ansible `keystone_admin_password` is reused from `/etc/kolla/passwords.yml`;
the Kolla file itself is never modified. Override paths for a deployment with
`--output` and `--kolla-password-file` or the corresponding `O3K_*` variables.
The generator rejects symlinked paths and malformed existing signing keys and
never prints secret values.

The compute control plane is disabled when all compute TLS settings are unset.
When enabled, all three certificate paths and at least one authorized-agent
mapping are required. `compute_authorized_agents` is a comma-separated list of
`agent_id=sha256(certificate-DER)` entries; the certificate URI SAN must also
be `urn:o3k:compute:agent:<agent_id>`. Partial or unlisted compute TLS
configuration fails validation before any listener opens.

Example:

```toml
listen_addr = "127.0.0.1:8080"
data_dir = "/var/lib/o3k"
log_format = "json"
log_filter = "info,o3k=debug"
provider = "fake"
```

Readiness is distinct from liveness: `/healthz` reports that the process is
alive, while `/readyz` returns `503` until startup completes and `200` only
when the process can accept requests.
