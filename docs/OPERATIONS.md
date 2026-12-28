# SOC5-ANSIBLE — Operations & Runbook Guide

> **Related Documents:** [README.md](../README.md) · [AGENTS.md](../AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [CONFIGURATION-OWNERSHIP.md](CONFIGURATION-OWNERSHIP.md) · [DECLARATIVE-CONFIG-ENGINE.md](DECLARATIVE-CONFIG-ENGINE.md) · [PROJECT-ROADMAP.md](PROJECT-ROADMAP.md) · [TESTING.md](TESTING.md)

This guide covers day-to-day execution of all implemented SOC5-ANSIBLE playbooks on the Ansible Controller. Every command and path below is verified against the current repository.

---

## 1. SSH Certificate Authentication & Access Verification

SSH settings are isolated in `inventory/group_vars/all/authentication.yml` and support environment variable overrides without modifying any role or playbook:

```bash
export SOC5_SSH_USER=test
export SOC5_SSH_KEY=/path/to/controller_key
export SOC5_SSH_CERT=/path/to/controller_key-cert.pub

# Verify certificate-only SSH auth (no regular pubkey/password fallback), sshd CA log, Python >= 3.9, sudo, Ansible ping.
# Second argument: 0 if passwordless sudo is active, 1 if sudo prompts for password.
./scripts/verify-lab-access.sh <host> 0
```

### Migrating from Temporary Lab CA to Enterprise IAM Certificates
Update **only** `inventory/group_vars/all/authentication.yml` (or `SOC5_SSH_*` env vars):
- Set `soc5_ssh_user` to the IAM-approved existing endpoint account.
- Point `soc5_ssh_private_key_file` and `soc5_ssh_certificate_file` to IAM-issued paths — or set `soc5_ssh_use_agent: true` if IAM loads short-lived certificates into `ssh-agent`.
- Keep `soc5_ssh_strict_host_key_checking: "yes"` and verify endpoint host keys independently.

---

## 2. Read-Only Precheck (`playbooks/precheck.yml`)

```bash
# Single host or group (read-only, --check safe)
ansible-playbook playbooks/precheck.yml --limit <host_or_group>

# If sudo requires a password
ansible-playbook playbooks/precheck.yml --limit <host_or_group> -K

# Optional standalone Manager 1517/TCP reachability check
ansible-playbook playbooks/precheck.yml --limit <host_or_group> -e wazuh_manager_address=<manager_ip_or_fqdn>
```

---

## 3. Official Installation & Token-Driven Enrollment (`playbooks/install.yml`)

### Stage Vendor Artifacts on Controller
Stage unmodified official vendor files under `packages/wazuh/5.0.0/` (gitignored; see [packages/wazuh/5.0.0/README.md](../packages/wazuh/5.0.0/README.md)):
- `packages/wazuh/5.0.0/amd64/wazuh-agent_5.0.0-1_amd64.deb`
- `packages/wazuh/5.0.0/verification/GPG-KEY-WAZUH`

Store the Wazuh 5.0.0 enrollment token outside Git (e.g., `certs/enroll.tok` with mode `0600`, root-owned; `/certs/` is in `.gitignore`).

### Execution Modes

```bash
# Install ONLY (no Manager address and no enrollment token required)
ansible-playbook playbooks/install.yml --limit <host_or_group> --tags precheck,install
# Equivalent:
ansible-playbook playbooks/install.yml --limit <host_or_group> -e soc5_install_only=true

# Enroll ONLY on an already-installed host (Manager host/port/prefix extracted from token)
ansible-playbook playbooks/install.yml --limit <host_or_group> --tags precheck,enroll \
  -e wazuh_enrollment_token_file=/path/to/enroll.tok

# Full install + enrollment in one run
ansible-playbook playbooks/install.yml --limit <host_or_group> \
  -e wazuh_enrollment_token_file=/path/to/enroll.tok
```

> **Safety:** If `precheck` or `wazuh_enrollment` detects `inconsistent_identity` (partial, malformed, or symlinked 4-file identity), it fails fast without deleting any identity files.

---

## 4. Scoped Local Configuration (`playbooks/configure.yml`)

### Native File Precedence (Highest to Lowest)
1. `configurations/hosts/<inventory_hostname>/<id>.{xml,conf}` *(or `.../<section>/<name>.xml`)*
2. `configurations/groups/<soc5_config_group_override>/<id>.{xml,conf}` *(explicit single group override only)*
3. `configurations/<os_family>/<id>.{xml,conf}` *(`ubuntu24`, `ubuntu26`, or `debian13`)*
4. `configurations/common/<id>.{xml,conf}` *(shared baseline)*
5. `configurations/<id>.yml` *(optional custom `soc5.config/v1` YAML fallback)*

### Supported Native Components
- **Default baseline (`enabled` when no `soc5_config_select` or additive lists are set):**
  - `active-response` (`common/active-response.xml`)
  - `agent-upgrade` (`common/agent-upgrade.xml`)
  - `internal-options` (`common/internal-options.conf`)
- **Opt-in singletons:** `logging`, `labels`, `agent-local-flags`
- **Opt-in multi-instance managed XML blocks:** `localfile/<name>`, `wodle/<name>`, `socket/<name>`

### Common Operations

```bash
# Dry-run with unified diff & fail-closed isolated staged validation (zero writes, zero restart)
ansible-playbook playbooks/configure.yml --limit <host_or_group> --check --diff

# Apply default native baseline (active-response, agent-upgrade, internal-options) + auto WPK CA migration
ansible-playbook playbooks/configure.yml --limit <host_or_group>

# Apply ONLY one or more specific components (omitted components are never modified or deleted)
ansible-playbook playbooks/configure.yml --limit <host_or_group> \
  -e '{"soc5_config_select": ["logging"]}'

# Apply with an explicit group override directory (configurations/groups/staging/)
ansible-playbook playbooks/configure.yml --limit <host_or_group> \
  -e soc5_config_group_override=staging \
  -e '{"soc5_config_select": ["labels", "logging"]}'

# Apply or update multi-instance localfile, wodle, or socket managed XML blocks
ansible-playbook playbooks/configure.yml --limit <host_or_group> \
  -e '{"soc5_config_select": ["localfile/my-cmd", "wodle/my-wodle", "socket/my-sock"]}'

# Explicitly remove ownership-safe opt-in components (logging, localfile/<name>, wodle/<name>, socket/<name>)
# Note: labels & agent-local-flags removal is intentionally deferred for ownership safety.
ansible-playbook playbooks/configure.yml --limit <host_or_group> \
  -e '{"soc5_config_remove": ["localfile/my-cmd"]}'

# Exclude a component from the default baseline
ansible-playbook playbooks/configure.yml --limit <host_or_group> \
  -e '{"soc5_config_exclude": ["agent-upgrade"]}'

# APT upgrade protection pin ONLY (opt-in; zero unrelated config changes; NEVER restarts wazuh-agent)
ansible-playbook playbooks/configure.yml --limit <host_or_group> --tags configure \
  -e wazuh_local_config_apt_only=true \
  -e wazuh_local_config_apt_protection_state=present

# Batched rollout across a group (1 host at a time or percentage)
ansible-playbook playbooks/configure.yml --limit staging -e soc5_configure_serial=1
```

### Additive Inventory Selection (No Silent Group Overwrite)
Instead of a single colliding list variable across overlapping Ansible groups, define disjoint layers in `inventory/group_vars/` and `inventory/host_vars/`:
- `soc5_configurations_base` (`group_vars/all/wazuh.yml`)
- `soc5_configurations_os` (`group_vars/{ubuntu24,ubuntu26,debian13}.yml`)
- `soc5_configurations_class` (`group_vars/{servers,workstations}.yml`)
- `soc5_configurations_env` (`group_vars/{staging,production,pilot}.yml`)
- `soc5_configurations_host` (`host_vars/<host>.yml`)
- `soc5_configurations_exclude`

---

## 5. Strictly Read-Only 5-Layer Validation (`playbooks/validate.yml`)

```bash
# Standard 5-layer validation across all targeted hosts
ansible-playbook playbooks/validate.yml --limit <host_or_group>

# Export per-host JSON reports on Controller (under gitignored logs/validation/)
ansible-playbook playbooks/validate.yml --limit <host_or_group> -e wazuh_validation_write_report=true

# Validate an intentionally un-enrolled (install-only) endpoint
ansible-playbook playbooks/validate.yml --limit <host> -e wazuh_validation_require_enrolled=false

# Strict mode: fail if any telemetry/sync check is unavailable
ansible-playbook playbooks/validate.yml --limit <host> -e wazuh_validation_fail_on_unavailable=true
```

---

## 6. Backup, Manual Verified Rollback & Lease Checks

Every modifying `playbooks/configure.yml` run creates a `0700` timestamped backup directory under `/var/ossec/backup/soc5-local-config/<UTC-timestamp>-<pid>-<rand>/` containing original files and a `manifest.json` with SHA-256 checksums, `uid`, `gid`, `mode`, and `mtime_ns`.

### Manual Verified Rollback
```bash
# Restore exact files + metadata and verify post-restore SHA-256
ansible <host> -b -m ansible.builtin.script \
  -a "roles/soc5_config_engine/files/config_engine.py --rollback <backup_dir> --lock-file /var/lock/soc5-config-engine.lock"

# Restart wazuh-agent onto restored configuration and validate
ansible <host> -b -m ansible.builtin.systemd -a "name=wazuh-agent state=restarted"
ansible-playbook playbooks/validate.yml --limit <host>
```

### Verify Zero Stale Transaction Leases
```bash
ansible <host_or_group> -b -m ansible.builtin.stat -a "path=/var/lock/soc5-config-engine.lock.lease"
```
Expected result: `"exists": false`. Leases are automatically released in `always:` and carry a 600-second TTL (`wazuh_local_config_lease_ttl_seconds`) as a safety backstop.
