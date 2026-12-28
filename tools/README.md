# SOC5 External Security Tools Catalog (`api_version: soc5.tool/v1` — Reserved for Slice 6)

Independent catalog reserved for **Slice 6 — External Security Tools** reusing the shared endpoint primitives introduced in Slice 5A (`soc5_pkg_manager`, `soc5_artifact_manager`, `soc5_service_manager`, `lib/soc5_state_store.py`) and `soc5_config_engine`.

## Approved Slice 6 Roadmap Scope

- **Auditd rule suites** (reusing shared `auditd` package & service provenance/refcount with Slice 5B `fim-audit-whodata`)
- **YARA**
- **ClamAV**
- **Rustinel** — preserved in the approved Slice 6 roadmap as an endpoint complement while **preserving official Wazuh 5.0.0 Sigma and CTI/IOC detection** without replacing or duplicating native Wazuh Manager/Indexer detection pipelines.

> **Status:** Intentionally empty until Slices 5B and 5C are completed and lab-verified.
