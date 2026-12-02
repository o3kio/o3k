# Retained failed guest procedure

Failed clean-install campaigns retain the evidence directory and guest for
forensic review. They are not automatically deleted. After archiving and
hashing the evidence, an operator may remove a failed guest only after
verifying its domain UUID equals the recorded campaign UUID:

```bash
virsh -c qemu:///system domuuid <campaign-name>
virsh -c qemu:///system destroy <campaign-name>
virsh -c qemu:///system undefine <campaign-name> --nvram
```

Only the exact campaign disk, storage disk, fixture disk and seed ISO named in
the retained `README` may then be removed. If the UUID is absent, differs, or
cannot be verified, preserve the guest and all resources and escalate for
manual review. Evidence files are never removed by this procedure.
