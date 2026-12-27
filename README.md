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
| `playbooks/install.yml` (`wazuh_install`, `wazuh_enrollment`) | Next | Offline DEB transfer + official `v5.0.0` `_gpgbuilder` signature verifier + `--token-file` enrollment |
| `playbooks/configure.yml` (`wazuh_local_config`) | Planned | Scoped local-only settings per `docs/CONFIGURATION-OWNERSHIP.md` with staged validation + backup/rollback |
| `playbooks/features.yml` | Planned | Modular optional agent-side feature roles (only when Manager cannot own them centrally) |
| `playbooks/tools.yml` | Planned | Modular external tool roles (add/update/remove lifecycle using existing Nexus APT) |
| `playbooks/validate.yml` (`wazuh_validation`) | Planned | Bounded-retry verification of package, 4-file identity, service, connection, and telemetry |
| `playbooks/site.yml` | Planned | End-to-end orchestration playbook composing the modular lifecycle playbooks |

---

## Target Playbook Layout

```text
playbooks/
├── site.yml          # Full orchestrated lifecycle
├── precheck.yml      # [IMPLEMENTED] Read-only endpoint & identity precheck
├── install.yml       # [NEXT] Offline verified DEB install + secure enrollment
├── configure.yml     # [PLANNED] Scoped local configuration add/update/remove
├── features.yml      # [PLANNED] Modular local feature add/update/remove
├── tools.yml         # [PLANNED] Modular external tool add/update/remove
└── validate.yml      # [PLANNED] End-to-end post-change & drift validation
```

---

## Quickstart on Lab Controller (`fleet` → `192.168.123.166`)

### 1. Close Lab Access Verification (SSH Certificate + Sudo + Ansible Ping)
Run from the repository root (`wazuh/`) on `fleet` (point `SOC5_SSH_KEY` / `SOC5_SSH_CERT` at your external temporary lab key & certificate; pass `1` as the second argument if `sudo` requires a password):

```bash
chmod +x scripts/verify-lab-access.sh

SOC5_SSH_USER=test \
SOC5_SSH_KEY=~/.ssh/<your_lab_key> \
SOC5_SSH_CERT=~/.ssh/<your_lab_key>-cert.pub \
./scripts/verify-lab-access.sh lab-ubuntu26-01 1
```

### 2. Run Read-Only Precheck Against the Ubuntu 26.04 Lab Endpoint

```bash
# Dry-run / check mode (identical read-only probes)
SOC5_SSH_USER=test \
SOC5_SSH_KEY=~/.ssh/<your_lab_key> \
SOC5_SSH_CERT=~/.ssh/<your_lab_key>-cert.pub \
ansible-playbook playbooks/precheck.yml --limit lab-ubuntu26-01 --check -K

# Standard execution (optionally test Wazuh Manager 1517/TCP reachability)
SOC5_SSH_USER=test \
SOC5_SSH_KEY=~/.ssh/<your_lab_key> \
SOC5_SSH_CERT=~/.ssh/<your_lab_key>-cert.pub \
ansible-playbook playbooks/precheck.yml --limit lab-ubuntu26-01 -K \
  -e wazuh_manager_address=<WAZUH_MANAGER_IP>
```

---

## Migrating From Temporary Lab CA to Enterprise IAM Certificates

No role or playbook changes are needed. Update **only** `inventory/group_vars/all/authentication.yml` (or set `SOC5_SSH_*` environment variables on the Controller):
- Set `soc5_ssh_user` to the IAM-approved endpoint account.
- Point `soc5_ssh_private_key_file` and `soc5_ssh_certificate_file` to the IAM-issued certificate paths (or set `soc5_ssh_use_agent: true` if IAM loads short-lived certificates into `ssh-agent`).
- Keep `soc5_ssh_strict_host_key_checking: "yes"` and verify endpoint host keys independently.
