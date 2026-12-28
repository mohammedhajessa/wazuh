# SOC5 Local Features Catalog (`api_version: soc5.feature/v1`)

Independent catalog for Wazuh 5.0.0 endpoint-side feature prerequisites and local integrations that **cannot** be managed safely through Wazuh Manager centralized configuration (`agent.conf`).

> **Slice 5A Status:** This directory defines the manifest contract only. Individual feature manifests (Docker Listener, FIM Who-data prerequisites, local SCA policies, custom Active Response, local Command Monitoring, local Sockets) will be added in Slices 5B and 5C after Slice 5A core primitives are lab-verified.

## Manifest Contract (`features/<id>/manifest.yml`)

```yaml
api_version: soc5.feature/v1
id: "<kebab-case-id>"
version: "1.0.0"
description: "Endpoint-side prerequisites for <feature>."
ownership_note: "Explicitly documents what Wazuh Manager owns vs. what Ansible prepares locally."

applies_to:
  distributions: ["Ubuntu", "Debian"]
  architectures: ["x86_64", "aarch64"]

dependencies: []
conflicts: []

# Optional offline Nexus APT packages (NEVER touches wazuh-agent or APT sources)
packages:
  common: []
  ubuntu24: []
  ubuntu26: []
  debian13: []

# Optional files/scripts/policies deployed via soc5_artifact_manager (mandatory SHA-256)
artifacts:
  - src: "files/example.sh"
    dest: "/var/ossec/active-response/bin/soc5_example.sh"
    mode: "0750"
    owner: "root"
    group: "wazuh"

# Optional existing OS systemd services or custom cgroup-bounded timers via soc5_service_manager
services: []
custom_timers: []

# Optional declarative config units processed by soc5_config_engine
# Manifests CANNOT grant themselves policy exceptions; only centrally approved IDs
# registered in configurations/policy/approved-exceptions.yml are permitted.
config:
  catalog_dir: "config"
  select: []
  approved_policy_exception_ids: []

# Pre-disable / pre-remove guards inspecting /var/ossec/etc/shared/agent.conf
# Prevents breaking active centrally configured features unless explicitly forced.
central_active_guards: []

# Strictly read-only 4-tier validation rules (local_readiness, central_config, runtime, telemetry_delivery)
validation:
  probes: []
  central_checks: []
  runtime_log_patterns: []
  telemetry_log_patterns: []
```
