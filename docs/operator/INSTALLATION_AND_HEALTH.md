# Installation and service health

!!! warning "Profile, lifecycle, and evidence scope"
    - **Current qualification candidate — `o3k-early-access-v1`** (parent
      `o3k-small-edge-v1`): maturity
      `accepted-contract-evidence-pending`, evidence state `not-run`.
      `v0.4.1-rc.2` is a qualification-only candidate; customer deployment is
      prohibited until the exact-artifact SPEC-0052 gate, protected
      review/CI, and owner release GO pass. There is no current supported
      public release. The current Early Access profile selects Ubuntu 24.04
      LTS x86_64, one active controller, PostgreSQL 16, KVM/libvirt, and one
      to three hypervisors (local-host enrollment only).
    - **Historical TestLab / `v0.2.0` / `o3k-demo-v1` scope:** the
      `get.o3k.io` one-line installer and Ubuntu 24.04/Debian 12 libvirt
      TestLab material below is historical/test-use context, not the current
      Early Access installation procedure. `v0.2.0-alpha.2` is superseded and
      test-use-only; the PP.2 `o3k-demo-v1` fresh-host evidence on
      `v0.4.0-rc.5` is a historical observation, not a current Early Access
      claim.
    - **Governed claim sources:** [product
      profiles](../../compatibility/product-profiles.yaml) and
      [current state](../status/current-state.yaml). This runbook explains and
      links; it does not copy or replace mutable claim records.

See the [Early Access operator guide](EARLY_ACCESS.md) and
[SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md) for the
current profile-scoped installation flow, exact-artifact verification, and
operator procedures. The [installer guide](../INSTALLER.md) documents shared
packaging/verification boundaries and clearly labeled historical TestLab
material.

## Current Early Access guidance

The `o3k-early-access-v1` profile targets Ubuntu 24.04 LTS x86_64, one active
controller, PostgreSQL 16, and KVM/libvirt, with an initial one-to-three
hypervisor envelope and local-host enrollment only. It is a qualification
candidate only until the exact-artifact acceptance gate passes and the owner
records GO. Remote host enrollment, restore activation, and profile transition
remain unsupported as described in the
[Early Access operator guide](EARLY_ACCESS.md) and
[SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md).

Use only an exact authenticated release artifact and verify its identity as
described in the
[Early Access guide](EARLY_ACCESS.md#release-status-and-installation). The
installer is pinned to one release: it does not select a moving `latest`
channel or fall back to a source checkout. Record the installed release
identity printed by the installer and the selected profile/trust mode from the
authenticated manifest.

After installation, generated operator files such as `/etc/o3k/admin-openrc`
and `/etc/o3k/clouds.yaml` are private. Source one only in the shell that needs
the client credentials. Do not paste their contents into logs, support
reports, or issue comments.

### Check service health

The service units and endpoints are local, read-only observations:

```sh
sudo systemctl is-active postgresql o3kd.service o3k-compute.service
curl -fsS http://127.0.0.1:18080/healthz
curl -fsS http://127.0.0.1:18080/readyz
curl -fsS http://127.0.0.1:9100/readyz
sudo -u o3k o3k doctor
```

Run `o3k doctor` as the `o3k` service account, not as root; root does not hold
the service-owned store access or PostgreSQL peer identity. `healthz` reports
process health. `readyz` reports whether the control plane or compute agent is
ready. `o3k doctor` combines read-only host, service, database, identity,
compute, libvirt, network, cloud, security, and release checks. Its
machine-readable shape is defined by
[`contracts/o3k-doctor-output.schema.json`](../../contracts/o3k-doctor-output.schema.json).

The doctor command never repairs the installation. It uses read-only database
access and state queries. Exit status `0` means healthy; status `1` means a
warning or unhealthy result; status `2` means a usage or internal error.
Inspect the reported check ID, summary, and recommended action before taking
an administrative action.

### First checks when a service is unavailable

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

## Historical TestLab one-line installation (superseded for current installation)

> **Historical only — not the current Early Access procedure.** The material
> in this section describes the historical TestLab `get.o3k.io` one-line path
> on Ubuntu 24.04 or Debian 12 x86_64 under the libvirt TestLab profile. It is
> retained as labeled history and must not be used as a current Early Access
> installation instruction or support claim. Use the
> [Early Access operator guide](EARLY_ACCESS.md) for the current
> `o3k-early-access-v1` flow.

The historical installer was the published `install.sh` release asset. It
verified the release before extracting it, installed the control plane and
compute agent, waited for service readiness, and ran `o3k doctor`. The
historical one-line convenience command was:

```sh
curl -sfL https://get.o3k.io | sudo sh -
```

That default path is not evidenced for the currently pinned release. The
fresh-host evidence recorded in
[`docs/status/current-state.yaml`](../status/current-state.yaml) covers PP.2
on the published `v0.4.0-rc.5` release assets (Ubuntu 24.04 and Debian 12,
`o3k-demo-v1` single-host scope). Later release candidates are not yet
evidenced by a fresh-host campaign.

Historical TestLab material and broader feature descriptions in
[`docs/INSTALLER.md`](../INSTALLER.md) are retained with their own
historical/test-use labels. Other distributions, architectures, and deployment
profiles are outside those historical runbook boundaries.

## Scope and limitations

This runbook documents the bounded read-only health checks and links to the
current profile-scoped guidance. It does not establish a production, HA,
PostgreSQL restore, Kubernetes, multi-region, or fixed-scale support claim,
and it does not promote the 1–20 hypervisor `o3k-small-edge-v1` hardening
target to proven support. Control-plane backup/restore beyond the documented
boundaries, certificate lifecycle operations, and generalized upgrade or
rollback procedures require their own accepted contracts and evidence and are
therefore not procedural steps here.

The authoritative sources for architecture and claims remain
[`AGENTS.md`](../../AGENTS.md), [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md),
[`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
[`docs/status/current-state.yaml`](../status/current-state.yaml), the product
profile, the installer contract, and the doctor output contract. This page is
explanatory documentation and does not change those authorities.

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

The accepted 2026-12-13 installed-doctor database-profile handoff covers the
bounded doctor database-profile requirement within SPEC-0052 §8 check 15; it
does not resolve all diagnostics or check-15 requirements. Online
`o3k health --json` is a separate implemented read-only command and is the
online-health evidence path under the accepted 2026-12-24
[ADR-0192](../adr/ADR-0192-proposed-spec-0052-online-health-amendment.md)
amendment to SPEC-0052 §8 check 15. Contract acceptance does not establish
check-15 completion: exact-artifact online-health evidence remains required.
Native storage readiness remains outside the currently supported diagnostics
projections, so the CLI continues to report storage as `unknown` and a
nonzero aggregate rather than inferring storage health.
