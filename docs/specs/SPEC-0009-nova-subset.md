# SPEC-0009 — Nova TestLab lifecycle subset

Status: Implemented subset

O3K exposes `/v2.1/{project_id}` flavor and server routes for the TestLab
profile. The verified token, not the URL, supplies project ownership; a
mismatched project path is concealed as `404`.

Flavors are project-scoped durable resources. This is an explicit compatibility
deviation from the upstream Nova global/admin-managed flavor model, recorded
in `docs/compatibility/matrix.yaml`: the alpha profile does not implement a
global flavor catalog or global operator flavor management. The bounded tenant
role model from SPEC-0020 applies to every flavor route: list, detailed list,
and show require tenant `reader`, while create and delete require tenant
`admin`. An ordinary tenant `member` therefore cannot create or delete
administrative catalog flavors. The alpha subset supports flavor create, list,
detailed list, show, and delete with immutable `id`, `name`, `vcpus`, `ram`,
and `disk` values. The `test.small` and `test.medium` bootstrap entries are
available only when `testlab_bootstrap_flavors` (`O3K_TESTLAB_BOOTSTRAP_FLAVORS`,
`--testlab-bootstrap-flavors`, or Helm `config.testlabBootstrapFlavors`) is
explicitly enabled; it defaults to disabled. Production and Early Access
`o3kd` deployments therefore start with an empty flavor catalog and do not
synthesize hard-coded test flavors; campaigns create flavors through the
tenant-admin API. Authorization is evaluated independently of target existence
and before any flavor lookup: a caller lacking the role required for an action
receives `403` for an existing, missing, or foreign-project flavor ID alike, so
a denied caller cannot use 404/403 differences as an existence oracle. A caller
holding the required role receives `200` for an existing flavor in its verified
project and `404` for a missing or foreign-project flavor; a mismatched
`{project_id}` path is concealed as `404` before service authorization. Custom
flavors use the same project-scoped resource contract. Server creation requires a name, image ID, flavor ID, and
at least one network reference. Creation journals the request in SQLite before
invoking the fake compute provider. The reconciler projects provider success
to `ACTIVE` and retains provider references for delete and action operations.
The durable create intent records the selected flavor UUID and immutable
resource dimensions, so server reads and flavor deletion do not infer identity
from vCPU/RAM values when two flavors share dimensions.

The Nova keypair subset supports public-key import and project/user-scoped
list, show, and delete operations under `/os-keypairs`. Keypair records are
durable SQLite state, names are unique within an authenticated user/project
scope, and fingerprints are computed from the decoded public-key blob. The
profile intentionally does not generate or persist private keys. A server
create may reference an owned `key_name`; the association is persisted and
returned, but guest key injection remains outside this profile until the
config-drive issue is complete.

The optional Nova `config_drive` request field is recognized. `false` is
accepted as an explicit no-op in this profile; `true` is rejected with `400`
before lifecycle intent is persisted because this profile does not yet
materialize or attach config-drive media. The API does not silently ignore a
request for config-drive data.

Observed powered-off instances are exposed with Nova's `SHUTOFF` status. The
provider's internal `Stopped` state is not exposed as the non-Nova `STOPPED`
string.

Supported actions are start, stop, and reboot. Delete is idempotent after the
server has reached the deleted projection. Flavor extra specifications,
administrative flavor extensions beyond the tenant-admin project-scoped
create/delete deviation above, metadata, resize,
rebuild, rescue, pagination, quotas, full microversion coverage, and provider
network attachment are intentionally out of scope for this alpha slice.
Keypair private-key generation and guest `authorized_keys` injection are also
out of scope.
