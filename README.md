# SOC5-ANSIBLE — Wazuh 5.0.0 Endpoint Lifecycle Automation

Focused, single-tree Ansible automation for installing, enrolling, locally configuring, validating, and maintaining **Wazuh 5.0.0** agents — plus independent external security tools and custom scripts — across offline Linux server and workstation fleets.

---

## 1. Overview, Problem Statement & Objectives

Deploying and maintaining Wazuh 5.0.0 agents across hundreds of heterogeneous Linux endpoints manually is slow, error-prone, and difficult to keep consistent. At the same time, Wazuh Manager already provides native centralized policy management (`agent.conf`) and native agent upgrades (WPK).

**SOC5-ANSIBLE** solves the endpoint-side lifecycle problem **without duplicating Wazuh Manager**:

- Automate the official manual installation and token-driven enrollment of unmodified Wazuh 5.0.0 DEB packages on offline endpoints.
- Manage **only** endpoint-local configurations that Wazuh Manager cannot manage centrally, authored in their native formats (XML and `KEY=VALUE`), with strict ownership boundaries, security locks, isolated staged validation, backups, and rollback.
- Verify endpoint health and telemetry honestly through strictly read-only 5-layer validation.
- Support future independent deployment and updates of external security tools (e.g., Auditd, Docker Listener prerequisites, YARA, ClamAV, Rustinel) and custom scripts using native Ansible roles.
- Target individual hosts, inventory groups, or the entire fleet safely with idempotent, batched execution.

---

## 2. Supported Platforms & Versions

| Item | Supported Target |
| :--- | :--- |
| **Wazuh Agent Version** | Official unmodified **Wazuh 5.0.0 GA** (`wazuh-agent_5.0.0-1_<arch>.deb`) |
| **Server Operating Systems** | **Ubuntu Server 24.04 LTS** and **Ubuntu Server 26.04 LTS** (Staging & Production) |
| **End-User Operating System** | **Debian 13.x** (Trixie; matched by major version `13` across point releases; 600+ devices) |
| **Architectures** | `x86_64` (`amd64`), `aarch64` (`arm64`) |
| **Endpoint Internet Access** | **Not required** (Controller transfers official Wazuh DEB; endpoints use existing internal APT/Nexus repositories) |
| **Endpoint Python Runtime** | Python >= 3.9 (stdlib-only endpoint helpers) |

---

## 3. System Responsibilities

| System | Responsibilities | Out of Scope |
| :--- | :--- | :--- |
| **Ansible Controller** | Transfers verified official Wazuh DEB packages; runs read-only prechecks, enrollment, scoped local configuration, 5-layer validation, and (planned) independent external tool/script roles. Compiles native XML/CONF plans before endpoint execution. | Managing Wazuh Manager/Indexer/Dashboard, central `agent.conf`, or APT repository infrastructure. |
| **Wazuh Manager** | Owns centralized monitoring policies (`agent.conf` for FIM, SCA, Syscollector, Rootcheck, central Logcollector, `<agent><batch>`, `<agent-info>`, `<anti_tampering>`), post-enrollment agent groups, CA sync, and native agent version upgrades via **WPK**. | Endpoint OS preparation, local-only `ossec.conf` sections (`<active-response>`, `<agent-upgrade>`, `<logging>`, `<labels>`), `local_internal_options.conf`, and external OS packages/binaries. |
| **Wazuh Agent** | Runs on endpoints under `/var/ossec/`, enforces local + merged central policies, maintains its 4-file enrollment identity, and streams telemetry to Wazuh Manager over `1517/TCP`. | — |
| **IAM / SSH CA** | Issues short-lived SSH user certificates for existing endpoint accounts (temporary Lab CA during lab validation; enterprise IAM SSH CA in production). Host key verification remains independently enforced. | Creating OS users or relaxing `sshd_config`. |
| **Internal Package Repository (APT / Nexus)** | Serves OS packages and external tool dependencies offline via each endpoint's existing APT configuration. | Modified or managed by Ansible (repository configuration on endpoints stays untouched). |

---

## 4. Current vs. Intended Final Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full Mermaid diagrams and design rationale, and [docs/PROJECT-ROADMAP.md](docs/PROJECT-ROADMAP.md) for slice-by-slice status.

- **Implemented & Live-Verified Today (Slices 1–4):**
  - **Slice 1:** Isolated SSH certificate authentication verification (`scripts/verify-lab-access.sh`) and read-only endpoint precheck (`playbooks/precheck.yml`).
  - **Slice 2:** Offline Controller DEB transfer + official `_gpgbuilder` signature verification + token-driven enrollment (`playbooks/install.yml`).
  - **Slice 3:** Strictly read-only 5-layer validation with daily rotated `.log.gz` telemetry recovery (`playbooks/validate.yml`).
  - **Slice 4:** Scoped native XML/CONF local configuration management (`playbooks/configure.yml`) via `roles/soc5_config_engine/` and `roles/wazuh_local_config/` — covering all 6 singleton native components (`active-response`, `agent-upgrade`, `internal-options`, `logging`, `labels`, `agent-local-flags`) and multi-instance managed XML blocks (`localfile/<name>`, `wodle/<name>`, `socket/<name>`), with 5-tier precedence, additive inventory selection, isolated mount-namespace `wazuh-modulesd -t` validation, full-lifecycle transaction leases, Core Validation (Layers 1–4), and verified rollback.
- **Planned Next (Slice 5 — Not Yet Implemented):**
  - Independent native Ansible roles for external security tools (`playbooks/tools.yml`: `tool_auditd`, `tool_docker_dependencies`, `tool_yara`, `tool_clamav`, and **`tool_rustinel`** alongside official Wazuh Sigma and CTI/IOC detection).
  - Independent native Ansible roles for custom scripts/timers (`playbooks/scripts.yml`), local SCA policy files (`playbooks/local_sca.yml`), and custom Active Response binaries (`playbooks/active_response_bin.yml`).
  - Thin end-to-end orchestration playbook (`playbooks/site.yml`).

---

## 5. Endpoint Lifecycle

1. **Access & Precheck (`playbooks/precheck.yml`):** Verify SSH certificate authentication, supported OS/arch, Python >= 3.9, `sudo`, disk space, existing APT sources, and 4-file Wazuh identity classification (`not_installed`, `installed_not_enrolled`, `enrolled_complete`, or fail-closed `inconsistent_identity`).
2. **Install (`playbooks/install.yml --tags precheck,install`):** Transfer official unmodified Wazuh 5.0.0 DEB from Controller, verify SHA-256 and embedded `_gpgbuilder` signature against the pinned Wazuh GPG fingerprint, and install via local APT (no Manager address or enrollment token required).
3. **Enroll (`playbooks/install.yml --tags precheck,enroll`):** Extract Manager endpoint/port/prefix from the Wazuh 5.0.0 enrollment token via `wazuh-agent-auth --show-token`, verify TCP reachability, enroll via `0600` `--token-file` (shredded in `always:`), and confirm `connected` status.
4. **Local Configuration (`playbooks/configure.yml`):** Apply approved endpoint-local XML/CONF settings and optional multi-instance `<localfile>`/`<wodle>`/`<socket>` managed blocks under an exclusive transaction lease with isolated staged validation, conditional restart, Core Validation (Layers 1–4), and verified rollback on failure.
5. **Validation (`playbooks/validate.yml`):** Run read-only 5-layer verification (package, identity, service/daemons, config/drift, 4-stage telemetry) independently or after any lifecycle change.
6. **External Tools, Custom Scripts & Ongoing Operations *(Planned in Slice 5)*:** Deploy and independently update external tools/scripts without reinstalling Wazuh or touching unrelated settings; Wazuh Manager continues owning central `agent.conf` policies and WPK agent upgrades.

---

## 6. Repository Structure

```text
wazuh/
├── AGENTS.md                        # Persistent developer & AI coding assistant contract
├── README.md                        # Project overview & documentation hub (this file)
├── ansible.cfg                      # Hardened Ansible defaults (host_key_checking=True)
├── requirements.yml                 # Optional collection metadata (zero required external collections)
├── inventory/
│   ├── hosts.yml                    # Fleet inventory (NEVER overwrite local controller edits)
│   ├── group_vars/all/              # Shared defaults, isolated SSH auth, Wazuh 5.0 metadata
│   ├── group_vars/*.yml             # Disjoint OS, class (servers/workstations), and env vars
│   └── host_vars/                   # Per-host overrides
├── configurations/
│   ├── common/                      # Default native XML/CONF files (active-response, agent-upgrade,
│   │                                # internal-options, logging, labels, agent-local-flags)
│   ├── ubuntu24/                    # OS-specific native overrides (e.g., logging.xml)
│   ├── policy/wazuh-5.0-guardrails.yml  # Ownership allowlist, forbidden sections, security locks
│   └── {ubuntu26,debian13,groups,hosts}/ # Optional tier override directories (created as needed)
├── packages/wazuh/5.0.0/            # Controller-side staging for official DEB & GPG-KEY-WAZUH (gitignored)
├── playbooks/
│   ├── precheck.yml                 # [VERIFIED] Read-only endpoint & identity precheck
│   ├── install.yml                  # [VERIFIED] Offline verified DEB install + token-driven enrollment
│   ├── configure.yml                # [VERIFIED] Scoped native local configuration lifecycle
│   └── validate.yml                 # [VERIFIED] Strictly read-only 5-layer validation
├── roles/
│   ├── precheck/                    # OS, runtime, disk, APT & 4-file identity precheck
│   ├── wazuh_install/               # Controller DEB transfer, _gpgbuilder signature verify & install
│   ├── wazuh_enrollment/            # Token-driven enrollment & connection verification
│   ├── wazuh_validation/            # Read-only 5-layer validator (with rotated .log.gz recovery)
│   ├── soc5_config_engine/          # Generic XML/KV compiler + locked transactional endpoint engine
│   └── wazuh_local_config/          # Thin Wazuh 5.0 coordinator (staged validation, WPK migration, APT pin, rollback)
├── scripts/
│   └── verify-lab-access.sh         # Certificate-only SSH auth, sshd CA log, Python, sudo & Ansible check
├── tests/
│   ├── test_*.py                    # 48 Python unit tests (Slices 1-4 & Native Steps 1-3)
│   └── integration/                 # 6 real Ansible integration suites against mocked Wazuh 5.0 fixtures
└── docs/
    ├── ARCHITECTURE.md              # System architecture, Mermaid diagrams & design decisions
    ├── CONFIGURATION-OWNERSHIP.md   # Wazuh Manager vs. Ansible ownership matrix & banned 4.x options
    ├── DECLARATIVE-CONFIG-ENGINE.md # Engine internals, native XML/CONF adapters & safety guarantees
    ├── PROJECT-ROADMAP.md           # Slice 1-5 status, completed/pending/deferred items & open decisions
    ├── OPERATIONS.md                # Operator runbook, targeting, rollback & troubleshooting
    └── TESTING.md                   # Automated test suites vs. live lab verification procedures
```

> **Archive Note:** Earlier Slice 5B manifests (FIM eBPF/Audit Who-data & Docker Listener) were archived prior to returning to minimal Ansible scope at Git tag `archive/slice-5b-fim-docker-prereqs`.

---

## 7. Quickstart & Practical Usage Examples

### Controller Prerequisites
- Linux Ansible Controller with `ansible-core`, Python >= 3.9 (`PyYAML`, `Jinja2`), OpenSSH client, and `git`.
- SSH user certificate & private key stored **outside** this repository (configured via `SOC5_SSH_*` env vars or `inventory/group_vars/all/authentication.yml`).
- Official unmodified Wazuh 5.0.0 DEB and `GPG-KEY-WAZUH` staged under `packages/wazuh/5.0.0/` (see [packages/wazuh/5.0.0/README.md](packages/wazuh/5.0.0/README.md)).

### Common Commands

```bash
# 1. Verify certificate-only SSH auth, Python, sudo, and Ansible connectivity
export SOC5_SSH_USER=test
export SOC5_SSH_KEY=/path/to/ssh_key
export SOC5_SSH_CERT=/path/to/ssh_key-cert.pub
./scripts/verify-lab-access.sh <host> 0

# 2. Read-only endpoint precheck
ansible-playbook playbooks/precheck.yml --limit <host>

# 3. Install official Wazuh 5.0.0 DEB ONLY (no Manager address or token needed)
ansible-playbook playbooks/install.yml --limit <host> --tags precheck,install

# 4. Enroll using a Wazuh 5.0.0 enrollment token (Manager endpoint extracted from token)
ansible-playbook playbooks/install.yml --limit <host> --tags precheck,enroll \
  -e wazuh_enrollment_token_file=/path/to/enroll.tok

# 5. Preview and apply default native local configuration baseline
ansible-playbook playbooks/configure.yml --limit <host> --check --diff
ansible-playbook playbooks/configure.yml --limit <host>

# 6. Independently apply or remove a single native component or multi-instance XML block
ansible-playbook playbooks/configure.yml --limit <host> -e '{"soc5_config_select": ["logging"]}'
ansible-playbook playbooks/configure.yml --limit <host> -e '{"soc5_config_select": ["localfile/my-cmd"]}'
ansible-playbook playbooks/configure.yml --limit <host> -e '{"soc5_config_remove": ["localfile/my-cmd"]}'

# 7. Run strictly read-only 5-layer validation
ansible-playbook playbooks/validate.yml --limit <host>

# 8. Run all offline Controller-local unit & Ansible integration tests
python3 -m unittest discover -s tests -v
```

---

## 8. Documentation Index

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [AGENTS.md](AGENTS.md) | Developers & AI Assistants | Mandatory design boundaries, coding/testing conventions, security locks, Git workflow |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Architects & Developers | System boundaries, Mermaid diagrams, control plane vs. data plane, design decisions |
| [docs/CONFIGURATION-OWNERSHIP.md](docs/CONFIGURATION-OWNERSHIP.md) | Security & Platform Engineers | Wazuh 5.0.0 Manager vs. Ansible ownership matrix, local options, protected files, banned 4.x options |
| [docs/DECLARATIVE-CONFIG-ENGINE.md](docs/DECLARATIVE-CONFIG-ENGINE.md) | Developers & Operators | Native XML/CONF catalog, 5-tier precedence, managed XML blocks, isolated staged validation, rollback |
| [docs/PROJECT-ROADMAP.md](docs/PROJECT-ROADMAP.md) | Leads & Contributors | Slice 1–5 status, verified vs. planned vs. deferred capabilities, open decisions |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Operators & SREs | Step-by-step lifecycle commands, IAM SSH migration, batched rollout, backup/rollback, lease recovery |
| [docs/TESTING.md](docs/TESTING.md) | Developers & QA | 48 unit tests, 6 Ansible integration suites, live lab acceptance checklists & outstanding lab tests |
