# Installation and service health

This runbook covers the O3K TestLab one-line installation path and the
read-only health checks provided by the installed services. It applies to the
`libvirt` profile on Ubuntu 24.04 or Debian 12, x86_64. These are the supported
platform boundaries documented by the installer; other distributions,
architectures, and deployment profiles are outside this runbook.

The installer is the published `install.sh` release asset. It verifies the
release before extracting it, installs the control plane and compute agent,
waits for service readiness, and runs `o3k doctor`. Follow
[`docs/INSTALLER.md`](../INSTALLER.md) for the exact release verification and
bootstrap sequence.

## Install

On a clean supported host, run the published installer as root:

```sh
curl -sfL https://get.o3k.io | sudo sh -
```

This default path is not itself evidenced for the currently pinned release.
The fresh-host evidence recorded in
[`docs/status/current-state.yaml`](../status/current-state.yaml) covers PP.2
on the published `v0.4.0-rc.5` release assets (Ubuntu 24.04 and Debian 12,
`o3k-demo-v1` single-host scope). Later pinned release candidates are not yet
evidenced by a fresh-host campaign.

The installer is pinned to one release. It does not select a moving `latest`
channel or fall back to a source checkout. For a reproducible installation,
use the release-specific URL and record the installed release identity printed
by the installer.

After installation, the generated operator files are private:

```text
/etc/o3k/admin-openrc
/etc/o3k/clouds.yaml
```

Source one of these files only in the shell that needs the client credentials.
Do not paste their contents into logs, support reports, or issue comments.

## Check service health

The service units and endpoints are local, read-only observations:

```sh
sudo systemctl is-active o3kd.service
sudo systemctl is-active o3k-compute.service
curl -fsS http://127.0.0.1:18080/healthz
curl -fsS http://127.0.0.1:18080/readyz
curl -fsS http://127.0.0.1:9100/readyz
sudo -u o3k o3k doctor
```

Run `o3k doctor` as the `o3k` service account, not as root; root does not hold
the service-owned store access or PostgreSQL peer identity. `healthz` reports
process health. `readyz` reports whether the control plane or compute agent is
ready. `o3k doctor` combines read-only host, service,
database, identity, compute, libvirt, network, cloud, security, and release
checks. Its machine-readable shape is defined by
[`contracts/o3k-doctor-output.schema.json`](../../contracts/o3k-doctor-output.schema.json).

The doctor command never repairs the installation. It uses read-only database
access and state queries. Exit status `0` means healthy; status `1` means a
warning or unhealthy result; status `2` means a usage or internal error.
Inspect the reported check ID, summary, and recommended action before taking
an administrative action.

## First checks when a service is unavailable

Collect only bounded observations and review/redact them before sharing. In
particular, `systemctl status` includes recent journal lines, so its output
must be inspected for secrets or provider payloads before it leaves the host:

```sh
sudo systemctl status --no-pager o3kd.service o3k-compute.service
sudo -u o3k o3k doctor --json > doctor.json
```

Review `doctor.json` for the failing check and remove it after sharing the
relevant redacted result. Do not include environment files, credentials,
private keys, tokens, database URLs, or unredacted provider payloads in a
diagnostic report.

If the control plane is unavailable, resolve that condition before treating
the compute agent's readiness result as meaningful. If the compute agent is
unavailable while the control plane is healthy, inspect the compute unit and
the agent readiness check; do not recreate guests or modify provider state as
a first response.

## Scope and limitations

This runbook documents the bounded libvirt TestLab installation and its
read-only health checks. It does not establish a production, HA, PostgreSQL,
Kubernetes, multi-region, or fixed-scale support claim. Control-plane backup
and restore, certificate lifecycle operations, and generalized upgrade or
rollback procedures require their own accepted contracts and evidence and are
therefore not procedural steps here.

The authoritative sources for architecture and claims remain
[`AGENTS.md`](../../AGENTS.md), [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md),
the product profile, the installer contract, and the doctor output contract.
This page is explanatory documentation and does not change those authorities.

## Online Early Access health

`o3k health --json` is a separate online, read-only projection for a running
Early Access deployment. It does not acquire the D8 exclusive store lock and
does not replace `o3k doctor`. The endpoint is read from `O3K_API_URL`, then
`/etc/o3k/o3kd.env` (`O3K_LISTEN_ADDR`), with the EA default
`http://127.0.0.1:18080/o3k/v1`. Authenticated projections use an operator token from `O3K_OPERATOR_TOKEN` or
`O3K_OPERATOR_TOKEN_FILE`. If neither is set, the command can exchange caller
environment credentials (`OS_AUTH_URL`, `OS_USERNAME`, `OS_PASSWORD`, and
project/user domain scope) through the existing Keystone v3 token endpoint. The
identity endpoint must share the configured API origin. The command does not
read `/etc/o3k/admin-openrc` or other root-only credential files; operators may
source an authorized credential file into their shell first. HTTP and HTTPS
exchanges use the configured scheme; HTTPS validates against the system trust
store or `O3K_CA_FILE` and never downgrades to HTTP. Credentials, tokens and API
response bodies are never printed.

The command reports controller, database readiness, service, provider and capacity projection
statuses as healthy, unhealthy, unauthorized, unavailable, or unknown. Provider
and capacity status includes stale, disabled, unavailable, and degraded states
from the canonical diagnostics projection. The database projection is the
supported control-plane readiness signal; the CLI does not make a direct
database connection. Native storage readiness is not exposed by the current
accepted diagnostics contract, so the CLI does not infer it from unrelated
service rows. The CLI reports storage as `unknown` and keeps the aggregate
unhealthy until a supported storage projection is accepted. It also performs no privileged host-local libvirt permission
check. Those checks require a supported API or separately reviewed
contract/interface and remain outside this command. Raw agent epochs remain
excluded by the SPEC-0045 projection contract; the provider projection does
expose bounded observation freshness and stale or unavailable status.
