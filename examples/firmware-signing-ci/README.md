# Firmware signing demo

Raw LMS signatures for a firmware blob. This is the shape a CI job uses. It does not wrap wolfBoot, MCUboot, or COSE; those adapters are not in this build.

```bash
./demo.sh
```

The script creates a ledger, signs `firmware.bin`, checks that putting an old cursor back is refused (exit 11), and checks that a restore without evidence is refused. A restore with the signature directory bumps the epoch.

In GitHub Actions, prefer [the composite action](../../action/action.yml) and give each job its own lease. Leases do not overlap, so a missing concurrency group is safe; one group per key wastes fewer leaves when jobs restart.
