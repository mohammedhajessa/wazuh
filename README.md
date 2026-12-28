# SOC5-ANSIBLE — Wazuh 5.0.0 Endpoint Lifecycle Management

Focused, single-tree Ansible automation for installing, enrolling, locally configuring, validating, and maintaining **Wazuh 5.0.0** agents — plus independent external tools and custom scripts as needed — across offline Linux endpoints:

- **Servers:** Ubuntu Server 24.04 LTS & 26.04 LTS (Staging and Production)
- **Workstations:** Debian 13 (600+ desktops/laptops)
- **Package infrastructure:** Official unmodified Wazuh DEB transferred from Ansible Controller + existing endpoint APT repositories (never modified by Ansible)
- **Authentication:** Isolated SSH certificate authentication (temporary Lab CA now, enterprise IAM SSH CA later — zero role/playbook changes required)

---

## Implementation Status

| Component | Status | Notes |
| :--- | :---: | :--- |
| `ansible.cfg`, `.gitignore`, `requirements.yml` | **Verified** | Hardened defaults, `host_key_checking = True`, zero external collection requirements |
| `inventory/` (`hosts.yml`, disjoint `group_vars/`) | **Verified** | Single multi-dimensional inventory (`servers`/`workstations`, `ubuntu24`/`26`/`debian13`, `staging`/`production`/`pilot`) |
| `inventory/group_vars/all/authentication.yml` | **Verified** | Isolated SSH cert auth using existing endpoint account (`test` in lab); ready for IAM swap |
| `scripts/verify-lab-access.sh` | **Verified** | Proves certificate-specific SSH auth (client debug + server sshd log), Python 3, `sudo`, and Ansible ping |
| `roles/precheck/` & `playbooks/precheck.yml` | **Verified** | Read-only, `--check`-safe precheck covering OS/arch (Debian 13.x major-version match, exact Ubuntu 24.04/26.04), Python, sudo, tools, disk, existing APT sources, 4-file Wazuh identity state, and optional Manager `1517/TCP` |
| `docs/CONFIGURATION-OWNERSHIP.md` | **Verified** | Wazuh 5.0.0 Manager vs. Ansible ownership matrix, documented (unimplemented) local-config gaps, and planned external tools roadmap |
| `playbooks/install.yml` (`wazuh_install`, `wazuh_enrollment`) | **Verified** | Offline DEB transfer + official `v5.0.0` `_gpgbuilder` signature verifier + token-driven `--token-file` enrollment (token = single source of truth); verified on Ubuntu 24.04, Ubuntu 26.04, and Debian 13.x |
| `playbooks/validate.yml` (`wazuh_validation`) | **Verified** | Strictly read-only 5-layer validation (package, identity, service/daemons, config/drift, 4-stage telemetry with bounded daily rotated `.log.gz` recovery) distinguishing `passed`, `failed`, `disabled`, `not_applicable`, and `unavailable` |
| `configurations/`, `roles/soc5_config_engine/` & `playbooks/configure.yml` (`wazuh_local_config`) | **Verified** | Scoped endpoint-local Wazuh configuration catalog (`soc5.config/v1` + `wazuh-5.0-guardrails.yml`) with independent unit selection (`soc5_config_select`), isolated mount-namespace `wazuh-modulesd -t` + 4 `-c` daemon staged validation, full-lifecycle transaction leases, Core Validation (Layers 1–4), and verified rollback. Accepted on Ubuntu 24.04, Ubuntu 26.04, and Debian 13.8 (commit `0368075`). APT protection remains `unmanaged` by default; rollback recovery is verified in **simulated** tests only; **WPK+APT compatibility testing remains outstanding** (`docs/DECLARATIVE-CONFIG-ENGINE.md`) |
| `tests/` (`test_*.py`, `tests/integration/`) | **Verified** | 46 Python unit tests (`test_native_config_step2.py`, `test_native_config_pilot.py`, `test_os_detection.py`, `test_wazuh_validation.py`, `test_config_engine.py`, `test_wazuh_local_config.py`) + 5 real Ansible integration suites covering Slices 1–4, Step 1 Native Pilot & Step 2 Native XML Migration |
| `playbooks/tools.yml` & `playbooks/scripts.yml` | Planned | Small, independent native Ansible roles (`apt`, `copy`, `template`, `systemd`) implemented only when required: Auditd, Docker Listener prereqs, YARA, ClamAV, **Rustinel** (preserving official Wazuh Sigma & CTI/IOC detection), and custom scripts/systemd timers. Never auto-removes shared packages or stops externally managed services |
| `playbooks/site.yml` | Planned | Thin orchestration playbook composing the core lifecycle playbooks |

---

## Playbook Layout & Independent Component Targeting

```text
playbooks/
├── precheck.yml      # [VERIFIED] Read-only endpoint & identity precheck
├── install.yml       # [VERIFIED] Offline verified DEB install + token-driven enrollment
├── configure.yml     # [VERIFIED] Endpoint-local Wazuh configuration lifecycle (WPK+APT compat pending)
├── validate.yml      # [VERIFIED] Read-only 5-layer post-change & drift validation
├── tools.yml         # [PLANNED] Independent native Ansible external tool roles (incl. Rustinel)
├── scripts.yml       # [PLANNED] Independent native Ansible custom scripts & systemd timers
└── site.yml          # [PLANNED] End-to-end core orchestration
```

> **Tagging Discipline (Ansible OR Semantics):** Never combine component and operation tags such as `--tags rustinel,update` for exclusive actions — Ansible evaluates comma-separated tags with **OR** logic, which would trigger `update` tasks across other components. Future tool/script roles must use **component-specific operation tags** (e.g., `--tags rustinel_install`, `--tags rustinel_configure`, `--tags rustinel_update`) or dedicated component playbooks.

> **Archive Note:** Earlier Slice 5B work was archived before returning to minimal Ansible scope at Git tag `archive/slice-5b-fim-docker-prereqs`.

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

### 5. Apply Local Configuration (Native XML/CONF Steps 1 & 2 + Retained Legacy YAML Units)

See `docs/DECLARATIVE-CONFIG-ENGINE.md` for all six native local components (`logging`, `internal-options`, `active-response`, `labels`, `agent-local-flags`, `agent-upgrade`), 5-tier precedence (`hosts/` → `groups/` → `<os>/` → `common/` → legacy YAML), additive inventory selection (`soc5_configurations_{base,os,class,env,host,exclude}`), isolated mount-namespace `wazuh-modulesd` staged validation, transaction locking, and verified rollback:

```bash
# Dry-run with unified diff & fail-closed isolated staged validation (zero writes, zero restart)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 --check --diff

# Apply full native baseline (equivalent to Slice 4 baseline; zero-diff idempotent on already-configured hosts)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 --check --diff \
  -e '{"soc5_config_select": ["active-response", "agent-upgrade", "internal-options"]}'
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 \
  -e '{"soc5_config_select": ["active-response", "agent-upgrade", "internal-options"]}'

# Apply native logging.xml ONLY (resolves ubuntu24/logging.xml on Ubuntu 24, common/logging.xml elsewhere)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu24-01 \
  -e '{"soc5_config_select": ["logging"]}'

# Explicitly remove ownership-safe opt-in logging (labels & agent-local-flags removal is deferred)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu24-01 \
  -e '{"soc5_config_remove": ["logging"]}'

# Apply a SINGLE legacy YAML unit (retained for backward compatibility during migration)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 \
  -e '{"soc5_config_select": ["active-response-posture"]}'

# Apply APT upgrade protection pin ONLY (zero unrelated config changes, zero service restart)
ansible-playbook playbooks/configure.yml --limit lab-ubuntu26-01 --tags configure \
  -e wazuh_local_config_apt_only=true -e wazuh_local_config_apt_protection_state=present

# Batched rollout across a group (1 host at a time)
ansible-playbook playbooks/configure.yml --limit staging -e soc5_configure_serial=1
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
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_native_config_pilot.yml
ansible-playbook -i tests/integration/inventory.yml tests/integration/test_native_config_step2.yml
```

---

## Migrating From Temporary Lab CA to Enterprise IAM Certificates

No role or playbook changes are needed. Update **only** `inventory/group_vars/all/authentication.yml` (or set `SOC5_SSH_*` environment variables on the Controller):
- Set `soc5_ssh_user` to the IAM-approved endpoint account.
- Point `soc5_ssh_private_key_file` and `soc5_ssh_certificate_file` to the IAM-issued certificate paths (or set `soc5_ssh_use_agent: true` if IAM loads short-lived certificates into `ssh-agent`).
- Keep `soc5_ssh_strict_host_key_checking: "yes"` and verify endpoint host keys independently.
