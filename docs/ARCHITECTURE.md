# SOC5-ANSIBLE — System Architecture & Design Decisions

> **Related Documents:** [README.md](../README.md) · [AGENTS.md](../AGENTS.md) · [CONFIGURATION-OWNERSHIP.md](CONFIGURATION-OWNERSHIP.md) · [DECLARATIVE-CONFIG-ENGINE.md](DECLARATIVE-CONFIG-ENGINE.md) · [PROJECT-ROADMAP.md](PROJECT-ROADMAP.md) · [OPERATIONS.md](OPERATIONS.md) · [TESTING.md](TESTING.md)

---

## 1. System Context & Responsibility Boundaries

SOC5-ANSIBLE separates **centralized Wazuh security operations** (owned by Wazuh Manager) from **endpoint-local provisioning, local-only configuration, and external tools** (owned by Ansible), operating cleanly across offline Linux endpoints with zero direct Internet access.

```mermaid
flowchart LR
    IAM["IAM / SSH CA\n(Lab CA now, Enterprise IAM later)"]
    CTRL["Ansible Controller\n(SOC5-ANSIBLE repo + Official Wazuh DEB)"]
    MGR["Wazuh Manager\n(Central agent.conf + WPK Upgrades + 1517/TCP)"]
    REPO["Internal Package Repository\n(Existing APT / Sonatype Nexus)"]

    subgraph EP["Offline Linux Endpoint (Ubuntu 24.04 / 26.04 / Debian 13)"]
        SSH["sshd\n(TrustedUserCAKeys, existing account)"]
        AGT["Wazuh 5.0.0 Agent\n(/var/ossec/)"]
        OS["OS Packages & Future External Tools\n(Auditd, Docker prereqs, YARA, ClamAV, Rustinel)"]
    end

    IAM -- "Short-lived SSH User Cert" --> CTRL
    CTRL -- "Cert-only SSH + sudo\n(Precheck, DEB Transfer, Enroll, Local Config, Validate)" --> SSH
    SSH --> AGT
    SSH --> OS
    MGR -- "Central Policies (agent.conf)\n+ Native Agent Upgrades (WPK)" --> AGT
    AGT -- "Telemetry & Enrollment (1517/TCP)" --> MGR
    REPO -- "Offline OS & Tool Packages\n(Existing endpoint APT config)" --> OS
```

### Established Architectural Decisions

| Decision | Rationale & Guardrail |
| :--- | :--- |
| **Wazuh Manager owns centralized policies (`agent.conf`)** | FIM (`<syscheck>`), SCA (`<sca>`), Syscollector (`<wodle name="syscollector">`), Rootcheck (`<rootcheck>`), `<agent><batch>`, `<agent-info>`, `<anti_tampering>`, and central log collection are managed once on Wazuh Manager. Ansible never duplicates or overwrites these sections. |
| **Ansible owns endpoint lifecycle & local-only settings** | Handles initial official DEB installation, token-driven enrollment, local-only `ossec.conf` sections (`<active-response>`, `<agent-upgrade>`, `<logging>`, `<labels>`, opt-in `<agent>` local flags), `local_internal_options.conf`, ownership-marked local `<localfile>`/`<wodle>`/`<socket>` exceptions, 5-layer read-only validation, and planned external tools/scripts. |
| **Internal APT / Nexus stays untouched** | Endpoints pull OS dependencies and external tool packages from their existing internal APT/Nexus repositories. Ansible never modifies `/etc/apt/sources.list*` or hardcodes repository URLs. |
| **Official unmodified Wazuh DEB from Controller** | The official `wazuh-agent_5.0.0-1_<arch>.deb` is transferred from the Controller and verified via `verify_package_signature.py` (embedded `_gpgbuilder` member + pinned Wazuh GPG fingerprint `0DCFCA5547B19D2A6099506096B3EE5F29111145`). Never repackaged. |
| **Wazuh Manager owns native agent upgrades (WPK)** | `<agent-upgrade><enabled>yes</enabled>` and CA verification stay enabled. Ansible does not replace WPK upgrades. Optional APT pinning (`apt_protection.py`) stays `unmanaged` by default until WPK+APT compatibility is verified in the lab. |
| **IAM / SSH authentication is isolated** | All SSH settings live in `inventory/group_vars/all/authentication.yml` (and `SOC5_SSH_*` env vars). Roles use existing endpoint accounts and never touch `sshd_config`. Swapping temporary Lab CA certificates to enterprise IAM certificates requires zero role or playbook edits. |
| **Focused Ansible architecture (not a custom platform)** | An earlier Slice 5A generic platform layer (custom state DB, package/artifact/service/feature engines) was removed in commit `1f0289b` / `edda13d` to return to minimal native Ansible roles. Earlier Slice 5B manifests were preserved at Git tag `archive/slice-5b-fim-docker-prereqs`. |

---

## 2. End-to-End Endpoint Lifecycle

```mermaid
sequenceDiagram
    participant Op as Operator / Controller
    participant EP as Linux Endpoint
    participant Mgr as Wazuh Manager

    Op->>EP: 1. verify-lab-access.sh (cert-only SSH, sshd CA log, Python, sudo)
    Op->>EP: 2. playbooks/precheck.yml (OS/arch, disk, APT, 4-file identity state)
    Op->>EP: 3. playbooks/install.yml --tags precheck,install (DEB transfer + _gpgbuilder verify + apt)
    Op->>EP: 4. playbooks/install.yml --tags precheck,enroll (token-file 0600 -> enroll -> shred)
    EP->>Mgr: Enroll & connect over 1517/TCP (4-file identity created)
    Mgr-->>EP: Push central agent.conf & CA sync
    Op->>EP: 5. playbooks/configure.yml (compile native XML/CONF -> lock -> staged validate -> apply -> restart -> Core Gate)
    Op->>EP: 6. playbooks/validate.yml (read-only 5-layer health & 4-stage telemetry check)
    Note over Op,EP: Planned (Slice 5): playbooks/tools.yml & playbooks/scripts.yml (independent native roles)
    Mgr-->>EP: Ongoing central policy updates (agent.conf) & native WPK upgrades
```

---

## 3. Declarative Local Configuration Engine Architecture

Local configuration edits are split cleanly between the **Controller-side compiler** (`compile_plan.py`) and the **stdlib-only endpoint transaction engine** (`config_engine.py`), coordinated by `roles/wazuh_local_config/`:

```mermaid
flowchart TD
    A["Native Files under configurations/\nhosts/ > groups/ > os_family/ > common/"] --> B["compile_plan.py (Controller)\n5-tier precedence + schema & guardrail checks"]
    P["configurations/policy/wazuh-5.0-guardrails.yml\nAllowed paths, forbidden sections, locks"] --> B
    B --> C["JSON Transaction Plan\n(XML ops, xml_managed_block ops, KV ops)"]

    C --> D["Acquire Full-Lifecycle Lease\n(/var/lock/soc5-config-engine.lock.lease)"]
    D --> E["Pre-Transforms (same transaction)\nwpk_ca_migration.py / apt_protection.py"]
    E --> F["config_engine.py (Endpoint, stdlib-only)\nOverlap check, comment-preserving XML/KV render,\nunmanaged section fingerprinting, lock enforcement"]
    F --> G["Isolated Staged Validation (Fail-Closed)\n4 '-c' daemons + unshare mount-ns wazuh-modulesd -t"]
    G -- "Pass" --> H["0700 SHA-256 Backup + Atomic os.replace"]
    G -- "Fail" --> X["Abort (Live Files Untouched)"]
    H --> I["Conditional wazuh-agent Restart\n+ Selection-Aware Core Validation (Layers 1-4)"]
    I -- "Pass" --> J["Release Lease (always:) -> Done"]
    I -- "Fail" --> K["Verified Rollback (restore files + metadata + SHA-256)\n+ Strict Restart + Post-Rollback Core Validation"]
    K --> J
    X --> J
```

### Key Safety Properties
1. **Comment-preserving multi-root XML:** Edits only targeted elements across multiple sibling `<ossec_config>` blocks without reformatting or stripping comments.
2. **Managed-block-only multi-instance XML (`localfile`, `wodle`, `socket`):** Every managed instance is wrapped in `<!-- BEGIN/END SOC5 MANAGED: <section>/<name> -->`. Unmanaged/stock `<localfile>`, `<wodle>`, and `<socket>` elements outside SOC5 markers are fingerprinted before and after rendering so they can never be modified or removed.
3. **Private mount-namespace `wazuh-modulesd -t` validation:** Because Wazuh 5.0.0 Linux agent builds omit `-c` from `wazuh-modulesd`, `validate_wazuh_staged.py` bind-mounts staged candidates over `ossec.conf` inside `unshare --mount --propagation private`, proving valid candidates pass and invalid candidates fail without ever exposing unvalidated config at `/var/ossec/etc/ossec.conf`.
4. **Full-lifecycle transaction lease:** Acquired before apply, held continuously through restart, Core Validation, and rollback, and released in `always:` only by its owning `transaction_id`.

---

## 4. Current vs. Intended Final Architecture

| Capability Area | Current State (`main` @ `79425c8`) | Intended Final State |
| :--- | :--- | :--- |
| **SSH Auth & Precheck** | Implemented & live-verified (`scripts/verify-lab-access.sh`, `roles/precheck/`, `playbooks/precheck.yml`) | Same + enterprise IAM SSH CA credential swap (zero code changes) |
| **Wazuh Install & Enrollment** | Implemented & live-verified (`roles/wazuh_install/`, `roles/wazuh_enrollment/`, `playbooks/install.yml`) | Same (unmodified official DEB + token-driven enrollment) |
| **5-Layer Read-Only Validation** | Implemented & live-verified (`roles/wazuh_validation/`, `playbooks/validate.yml`) | Same + optional post-tool health checks when Slice 5 tools are added |
| **Local Configuration Management** | Implemented & live-verified (`roles/soc5_config_engine/`, `roles/wazuh_local_config/`, `playbooks/configure.yml`, native Steps 1–3) | Same + WPK/APT compatibility verification & live fault-injection rollback verification |
| **Local Files (`local_sca`, `active_response_bin`)** | **Planned (not yet implemented)** | Native Ansible roles (`roles/wazuh_local_sca/`, `roles/wazuh_active_response_bin/`) with dedicated playbooks when operationally required |
| **External Security Tools** | **Planned (not yet implemented)** | Small independent native Ansible roles (`roles/tool_auditd/`, `roles/tool_docker_dependencies/`, `roles/tool_yara/`, `roles/tool_clamav/`, `roles/tool_rustinel/`) under `playbooks/tools.yml`, using component-specific operation tags |
| **Custom Scripts & Timers** | **Planned (not yet implemented)** | Small independent native Ansible roles (`roles/script_<name>/`) under `playbooks/scripts.yml` |
| **Top-Level Orchestration** | **Planned (not yet implemented)** | Thin `playbooks/site.yml` composing the core lifecycle playbooks |
