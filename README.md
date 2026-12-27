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
| `roles/precheck/` & `playbooks/precheck.yml` | **Implemented** | Read-only, `--check`-safe precheck covering OS/arch, Python, sudo, tools, disk, APT sources, 4-file Wazuh identity state, and optional Manager `1517/TCP` |
| `docs/CONFIGURATION-OWNERSHIP.md` | **Implemented** | Verified Wazuh 5.0.0 Manager vs. Ansible ownership matrix (prerequisite before local config role) |
| `playbooks/install.yml` (`wazuh_install`, `wazuh_enrollment`) | **Implemented** | Offline DEB transfer + official `v5.0.0` `_gpgbuilder` signature verifier + token-driven `--token-file` enrollment (token = single source of truth) |
| `playbooks/validate.yml` (`wazuh_validation`) | **Implemented** | Strictly read-only 5-layer validation (package, identity, service/daemons, config/drift, telemetry) distinguishing `passed`, `failed`, `disabled`, `not_applicable`, and `unavailable` |
| `playbooks/configure.yml` (`wazuh_local_config`) | Next | Scoped local-only settings per `docs/CONFIGURATION-OWNERSHIP.md` with staged validation + backup/rollback |
| `playbooks/features.yml` | Planned | Modular optional agent-side feature roles (only when Manager cannot own them centrally) |
| `playbooks/tools.yml` | Planned | Modular external tool roles (add/update/remove lifecycle using existing Nexus APT) |
| `playbooks/site.yml` | Planned | End-to-end orchestration playbook composing the modular lifecycle playbooks |

---

## Target Playbook Layout

```text
playbooks/
├── site.yml          # Full orchestrated lifecycle
├── precheck.yml      # [IMPLEMENTED] Read-only endpoint & identity precheck
├── install.yml       # [IMPLEMENTED] Offline verified DEB install + token-driven enrollment
├── configure.yml     # [NEXT] Scoped local configuration add/update/remove
├── features.yml      # [PLANNED] Modular local feature add/update/remove
├── tools.yml         # [PLANNED] Modular external tool add/update/remove
└── validate.yml      # [IMPLEMENTED] Read-only 5-layer post-change & drift validation
```

---

## Quickstart on Lab Controller (`fleet` → `192.168.123.166`)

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

### 5. Run Strictly Read-Only 5-Layer Validation

```bash
# Standard 5-layer validation (package, identity, service/daemons, config/drift, telemetry)
ansible-playbook playbooks/validate.yml --limit lab-ubuntu26-01

# Optional: export per-host JSON report on Controller (logs/validation/ is gitignored)
ansible-playbook playbooks/validate.yml --limit lab-ubuntu26-01 -e wazuh_validation_write_report=true
```

---

## Migrating From Temporary Lab CA to Enterprise IAM Certificates

No role or playbook changes are needed. Update **only** `inventory/group_vars/all/authentication.yml` (or set `SOC5_SSH_*` environment variables on the Controller):
- Set `soc5_ssh_user` to the IAM-approved endpoint account.
- Point `soc5_ssh_private_key_file` and `soc5_ssh_certificate_file` to the IAM-issued certificate paths (or set `soc5_ssh_use_agent: true` if IAM loads short-lived certificates into `ssh-agent`).
- Keep `soc5_ssh_strict_host_key_checking: "yes"` and verify endpoint host keys independently.
