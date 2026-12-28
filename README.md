# SOC5-ANSIBLE — Wazuh 5.0.0 Endpoint Lifecycle Management

Single-tree Ansible automation project for installing, enrolling, configuring, updating, validating, and maintaining **Wazuh 5.0.0** agents and future security tools across offline Linux endpoints:

- **Servers:** Ubuntu Server 24.04 LTS & 26.04 LTS (Staging and Production)
- **Workstations:** Debian 13 (600+ desktops/laptops)
- **Package infrastructure:** Official unmodified Wazuh DEB transferred from Ansible Controller + existing **Sonatype Nexus** APT repository (unchanged)
- **Authentication:** Isolated SSH certificate authentication (temporary Lab CA now, enterprise IAM SSH CA later — zero role/playbook changes required)

---

## Incremental Implementation Status

| Component | Status | Notes |
| :--- | :---: | :--- |
| `ansible.cfg`, `.gitignore`, `requirements.yml` | **Implemented** | Hardened defaults, `host_key_checking = True`, zero external collection requirements |
| `inventory/` (`hosts.yml`, disjoint `group_vars/`) | **Implemented** | Single multi-dimensional inventory (`servers`/`workstations`, `ubuntu24`/`26`/`debian13`, `staging`/`production`/`pilot`) |
| `inventory/group_vars/all/authentication.yml` | **Implemented** | Isolated SSH cert auth using existing endpoint account (`test` in lab); ready for IAM swap |
| `scripts/verify-lab-access.sh` | **Implemented** | Proves certificate-specific SSH auth (client debug + server sshd log), Python 3, `sudo`, and Ansible ping |
| `roles/precheck/` & `playbooks/precheck.yml` | **Verified** | Read-only, `--check`-safe precheck covering OS/arch (Debian 13.x major-version match, exact Ubuntu 24.04/26.04), Python, sudo, tools, disk, APT sources, 4-file Wazuh identity state, and optional Manager `1517/TCP` |
| `docs/CONFIGURATION-OWNERSHIP.md` | **Implemented** | Verified Wazuh 5.0.0 Manager vs. Ansible ownership matrix (prerequisite before local config role) |
| `playbooks/install.yml` (`wazuh_install`, `wazuh_enrollment`) | **Verified** | Offline DEB transfer + official `v5.0.0` `_gpgbuilder` signature verifier + token-driven `--token-file` enrollment (token = single source of truth); verified on Ubuntu 24.04, Ubuntu 26.04, and Debian 13.x |
| `playbooks/validate.yml` (`wazuh_validation`) | **Verified** | Strictly read-only 5-layer validation (package, identity, service/daemons, config/drift, 4-stage telemetry with bounded daily rotated `.log.gz` recovery) distinguishing `passed`, `failed`, `disabled`, `not_applicable`, and `unavailable` |
| `tests/` (`test_*.py`, `tests/integration/`) | **Verified** | 51 Python unit tests (`test_slice5b_features.py`, `test_shared_primitives.py`, `test_feature_manager.py`, `test_config_engine.py`, `test_wazuh_local_config.py`, `test_os_detection.py`, `test_wazuh_validation.py`) + 5 real Ansible integration suites covering Slices 1–5B |
| `configurations/` & `roles/soc5_config_engine/` | **Verified** | Generic, reusable declarative XML/KV configuration engine (`soc5.config/v1` + `soc5.policy/v1`) with cross-step transaction lease locking, concurrency detection, overlap detection, canonical path enforcement, SHA-256 backups, and verified rollback |
| `playbooks/configure.yml` (`wazuh_local_config`) | **Verified (Merged)** | Final 3-host idempotency, isolated staged validation (`unshare -m` `wazuh-modulesd -t` + 4 `-c` daemons), Core Validation (Layers 1–4), and APT-only dry-run accepted on Ubuntu 24.04, Ubuntu 26.04, and Debian 13.8 (commit `0368075`). APT protection remains `unmanaged` by default; rollback recovery is verified in **simulated** tests only; **WPK+APT compatibility testing remains outstanding** (`docs/DECLARATIVE-CONFIG-ENGINE.md`) |
| `lib/soc5_state_store.py`, `roles/soc5_{pkg,artifact,service,feature}_manager/` & `playbooks/features.yml` | **Verified (Slice 5A — Merged)** | Fleet-accepted on commit `c15efd5` (all 11 commands, 48/48 unit tests, all 4 integration suites, 3 live endpoints passed all 5 Wazuh layers: 55 passed / 6 disabled / 2 N/A / 0 failed / 0 unavailable, zero stale leases). Remaining Slice 5A limitations: integration suite uses mocked pkg/systemd backends and live run was empty-selection validation (`docs/SLICE5-FEATURE-LIFECYCLE.md`) |
| `features/{fim-ebpf-whodata,fim-audit-whodata,docker-listener}/` | **Implemented (Slice 5B — Branch)** | Declarative endpoint prerequisite/readiness manifests reusing Slice 5A primitives with zero `ossec.conf` mutations and zero policy exceptions (pending live Nexus & 3-host lab acceptance; Slice 5C not yet implemented) |
| `playbooks/tools.yml` | Planned (Slice 6) | Modular external tool roles (Auditd rule suites, YARA, ClamAV, and **Rustinel** preserving official Wazuh Sigma & CTI/IOC detection) reusing Slice 5A shared primitives + existing Nexus APT |
| `playbooks/site.yml` | Planned | End-to-end orchestration playbook composing the modular lifecycle playbooks |

---

## Target Playbook Layout

```text
playbooks/
├── site.yml          # [PLANNED] Full orchestrated lifecycle
├── precheck.yml      # [VERIFIED] Read-only endpoint & identity precheck
├── install.yml       # [VERIFIED] Offline verified DEB install + token-driven enrollment
├── configure.yml     # [VERIFIED] Declarative local configuration lifecycle (WPK+APT compat pending)
├── features.yml      # [SLICE 5A MERGED / 5B BRANCH] Local feature & custom script lifecycle (5C pending)
├── tools.yml         # [PLANNED] Modular external tool add/update/remove (Slice 6)
└── validate.yml      # [VERIFIED] Read-only 5-layer post-change & drift validation
```

---

## Quickstart on Lab Controller (`fleet`)

### 1. Lab Access Verification (SSH Certificate + Sudo + Ansible Ping)
Run from the repository root (`wazuh/`) on `fleet` (point `SOC5_SSH_KEY` / `SOC5_SSH_CERT` at your external lab key & certificate; pass `1` as the second argument if `sudo` requires a password, `0` if passwordless in lab):

```bash
export SOC5_SSH_USER=test
export SOC5_SSH_KEY=/root/.ssh/soc5/identity
export SOC5_SSH_CERT=/root/.ssh/soc5/identity-cert.pub

./scripts/verify-lab-access.sh lab-ubuntu26-01 0
```

### 2. Run Read-Only Precheck

```bash
ansible-playbook playbooks/precheck.yml --limit lab-ubuntu26-01
```

### 3. Install Official Wazuh 5.0.0 Agent (Install-Only — No Manager Address or Token Required)

Stage the unmodified official vendor artifacts on `fleet` first (see `packages/wazuh/5.0.0/README.md`):
- `packages/wazuh/5.0.0/amd64/wazuh-agent_5.0.0-1_amd64.deb`
- `packages/wazuh/5.0.0/verification/GPG-KEY-WAZUH`

```bash
# Install ONLY (transfers DEB, verifies SHA-256 + _gpgbuilder signature, installs via local APT)
ansible-playbook playbooks/install.yml --limit lab-ubuntu26-01 --tags precheck,install
```

### 4. Enroll Using a Wazuh 5.0.0 Enrollment Token (Single Source of Truth)

No separate `wazuh_manager_address` is required — `roles/wazuh_enrollment` extracts the Manager host, optional port (default `1517`), and optional prefix (default `wazuh-manager`) via official `wazuh-agent-auth --show-token`, checks for conflicts if optional Manager vars are also set, tests reachability, enrolls via `0600` `--token-file` (shredded in `always:`), and polls `wazuh-agentd.state` until `connected`:

```bash
# Enroll ONLY on an already-installed host
ansible-playbook playbooks/install.yml --limit lab-ubuntu26-01 --tags precheck,enroll \
  -e wazuh_enrollment_token_file=/home/wazuh5/wazuh/certs/enroll.tok

# Or run full install + enrollment in one command
ansible-playbook playbooks/install.yml --limit lab-ubuntu26-01 \
  -e wazuh_enrollment_token_file=/home/wazuh5/wazuh/certs/enroll.tok
```

### 5. Apply Declarative Local Configuration (`configurations/*.yml` + `soc5_config_engine`)

See `docs/DECLARATIVE-CONFIG-ENGINE.md` for full schema, policy guardrails, isolated mount-namespace `wazuh-modulesd` staged validation, full-lifecycle transaction locking, and verified rollback semantics:

```bash
# Dry-run with unified diff & fail-closed isolated staged validation (zero writes, zero restart)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 --check --diff

# Apply a SINGLE independent unit (zero modification to unrelated configs)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 \
  -e '{"soc5_config_select": ["active-response-posture"]}'

# Apply APT upgrade protection pin ONLY (zero unrelated config changes, zero service restart)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 --tags configure \
  -e wazuh_local_config_apt_only=true -e wazuh_local_config_apt_protection_state=present

# Apply all approved baseline units (+ unified WPK legacy CA migration) on one endpoint
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01

# Batched rollout across a group (1 host at a time)
ansible-playbook playbooks/configure.yml --limit staging -e soc5_configure_serial=1

# Run ONLY the local configuration role independently
ansible-playbook playbooks/configure.yml --limit lab-debian13-01 --tags configure
```

### 6. Run Strictly Read-Only 5-Layer Validation

Validates package, 4-file identity, service/daemons & non-placeholder Manager endpoint, config/drift, and 4-stage telemetry (`startup` / `scan` / `synchronization` / `confirmed_delivery`) across `logs/ossec.log` and bounded daily rotated archives under `logs/wazuh/YYYY/Mon/ossec-DD*.log[.gz]`:

```bash
# Standard 5-layer validation across all targeted endpoints (Ubuntu 24.04, Ubuntu 26.04, Debian 13.x)
ansible-playbook playbooks/validate.yml

# Optional: export per-host JSON reports on Controller (logs/validation/ is gitignored)
ansible-playbook playbooks/validate.yml -e wazuh_validation_write_report=true

# Optional: validate an intentionally un-enrolled (install-only) endpoint
ansible-playbook playbooks/validate.yml --limit <host> -e wazuh_validation_require_enrolled=false
```

### 7. Run Offline Unit & Ansible Integration Regression Tests (Controller-Local)

```bash
python3 -m unittest discover -s tests -v
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_os_detection.yml
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_wazuh_validation.yml
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_wazuh_local_config.yml
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_features.yml
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_slice5b_features.yml
```

---

## Migrating From Temporary Lab CA to Enterprise IAM Certificates

No role or playbook changes are needed. Update **only** `inventory/group_vars/all/authentication.yml` (or set `SOC5_SSH_*` environment variables on the Controller):
- Set `soc5_ssh_user` to the IAM-approved endpoint account.
- Point `soc5_ssh_private_key_file` and `soc5_ssh_certificate_file` to the IAM-issued certificate paths (or set `soc5_ssh_use_agent: true` if IAM loads short-lived certificates into `ssh-agent`).
- Keep `soc5_ssh_strict_host_key_checking: "yes"` and verify endpoint host keys independently.
