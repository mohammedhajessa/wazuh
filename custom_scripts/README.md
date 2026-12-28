# SOC5 Custom Scripts & Resource Monitoring Catalog (`api_version: soc5.script/v1`)

Independent catalog for endpoint-side operational scripts and cgroup-bounded `systemd` `.timer`/`.service` collectors (such as custom disk/inode/load monitoring) that complement — and **never duplicate** — native Wazuh 5.0.0 Syscollector inventory.

> **Slice 5A Status:** This directory defines the manifest contract only. Production scripts will be added in Slices 5B/5C after Slice 5A core primitives are lab-verified.

## Governance Rules

1. **Zero remote-command relaxation:** Custom scripts run via local cgroup-bounded `systemd` timers (`MemoryMax`, `CPUQuota`, `TimeoutStartSec`, `NoNewPrivileges=yes`, `ProtectSystem=strict`) or local-only `ossec.conf` definitions with all three `*.remote_commands=0` locks intact.
2. **No Syscollector duplication:** Do not reimplement OS/package/hardware/network/port inventory already provided by native Wazuh 5.0.0 Syscollector.
3. **Mandatory SHA-256 verification:** Every script artifact is verified by SHA-256 before atomic placement (`0750`).
4. **Independent lifecycle:** Managed by `roles/soc5_feature_manager` (`kind: script`) reusing `soc5_artifact_manager`, `soc5_service_manager`, and `soc5_config_engine`.
