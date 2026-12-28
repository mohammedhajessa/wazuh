# SOC5-ANSIBLE — Project Roadmap & Current Status

> **Related Documents:** [README.md](../README.md) · [AGENTS.md](../AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [CONFIGURATION-OWNERSHIP.md](CONFIGURATION-OWNERSHIP.md) · [DECLARATIVE-CONFIG-ENGINE.md](DECLARATIVE-CONFIG-ENGINE.md) · [OPERATIONS.md](OPERATIONS.md) · [TESTING.md](TESTING.md)

This document is the single status tracker for all project slices, explicitly distinguishing **Completed & Live Verified**, **Automated / Simulated Verified**, **Pending Lab Verification**, **Planned / Proposed**, and **Deferred** items.

---

## Status Legend

- **Completed & Live Verified:** Implemented, merged into `main`, and verified on all three real lab operating systems (Ubuntu 24.04 LTS, Ubuntu 26.04 LTS, Debian 13.x).
- **Automated Verified (Simulated):** Verified on the dev VM via Python unit tests and real Ansible integration playbooks against mocked Wazuh 5.0.0 fixtures, not yet proven via live lab execution.
- **Pending Lab Verification:** Implemented or ready, awaiting a specific live laboratory test or benchmark.
- **Planned / Proposed:** Approved in target architecture, **not yet implemented**.
- **Deferred:** Intentionally postponed due to safety, ownership, or operational prerequisites.

---

## Slice Overview

| Slice | Scope | Status | Merged on `main` |
| :--- | :--- | :--- | :--- |
| **Slice 1** | SSH Certificate Auth Verification & Read-Only Precheck | **Completed & Live Verified** | Yes |
| **Slice 2** | Official DEB Installation & Token-Driven Enrollment | **Completed & Live Verified** | Yes |
| **Slice 3** | Strictly Read-Only 5-Layer Validation | **Completed & Live Verified** | Yes (`d9b44cd`) |
| **Slice 4** | Scoped Local Configuration Management (Engine + Native Steps 1–3) | **Completed & Live Verified** *(2 live tests remain outstanding)* | Yes (`5d0959a`, `8fa691a`, `1d9b869`, `79425c8`) |
| **Slice 5** | External Security Tools, Custom Scripts, Local Files & `site.yml` | **Planned (Not Yet Implemented)** | No *(earlier 5A removed in `edda13d`; 5B archived at tag `archive/slice-5b-fim-docker-prereqs`)* |

---

## Slice 1 — SSH Access & Endpoint Precheck

- **Purpose:** Establish algorithm-independent SSH certificate-only authentication and strictly read-only endpoint readiness checks without creating OS users or modifying `sshd_config`.
- **Implementation:**
  - `inventory/group_vars/all/authentication.yml`, `ansible.cfg`, `scripts/verify-lab-access.sh`
  - `roles/precheck/` (`tasks/main.yml`, `tasks/os_check.yml`), `playbooks/precheck.yml`
- **Completed & Live Verified:**
  - Certificate-only SSH authentication enforcement (no regular pubkey/password fallback, dynamic algorithm detection, fresh unmultiplexed connection, server-side `sshd` CA log check, host-key verification preserved).
  - Read-only OS/arch checks (exact Ubuntu `24.04`/`26.04`, major-version Debian `13.x`), Python >= 3.9, `sudo`, required tools, `/var` and `/tmp` disk space, existing APT sources check, optional Manager `1517/TCP` check, and 4-file Wazuh identity classification.
- **Remaining / Operational Handover:**
  - Swap temporary Lab CA credentials to enterprise IAM SSH CA credentials in `inventory/group_vars/all/authentication.yml` (or `SOC5_SSH_*` env vars) when IAM rollout begins (zero code changes).
- **Acceptance Criteria:** `verify-lab-access.sh` passes certificate-only auth and `playbooks/precheck.yml` returns `failed=0, changed=0` across Ubuntu 24.04, Ubuntu 26.04, and Debian 13.x. **(Met)**

---

## Slice 2 — Official Installation & Token-Driven Enrollment

- **Purpose:** Install unmodified official Wazuh 5.0.0 DEB packages offline from the Controller and enroll agents using Wazuh 5.0.0 enrollment tokens as the single source of truth.
- **Implementation:**
  - `roles/wazuh_install/` (`files/verify_package_signature.py`), `roles/wazuh_enrollment/` (`files/parse_token_description.py`), `playbooks/install.yml`
- **Completed & Live Verified:**
  - Install-only mode (`--tags precheck,install` or `-e soc5_install_only=true`) requires no Manager address or token; verifies SHA-256 and embedded `_gpgbuilder` signature against pinned Wazuh GPG fingerprint `0DCFCA5547B19D2A6099506096B3EE5F29111145`.
  - Empty regular `client.keys` (mode `0640`, size `0`) with the other 3 identity files absent is classified cleanly as `installed_not_enrolled`.
  - Enrollment extracts Manager address, optional port (default `1517`), and optional prefix (default `wazuh-manager`) via `wazuh-agent-auth --show-token`, detects conflicts if optional Manager vars are also set, transfers token to `0600` temp file (`no_log: true`, `shred -u` in `always:`), enrolls via `--token-file`, and verifies `connected` state.
  - Strictly idempotent on repeat runs across Ubuntu 24.04, Ubuntu 26.04, and Debian 13.8.
- **Acceptance Criteria:** Offline verified install, idempotent repeat install (`changed=0`), token-only enrollment without hardcoded Manager address, and `inconsistent_identity` fail-closed protection on all three OSs. **(Met)**

---

## Slice 3 — Five-Layer Read-Only Validation

- **Purpose:** Provide strictly read-only, honest verification of package integrity, 4-file identity, service/Manager connectivity, config/drift, and 4-stage telemetry delivery.
- **Implementation:**
  - `roles/wazuh_validation/` (`files/validate_wazuh_agent.py`), `playbooks/validate.yml`
- **Completed & Live Verified:**
  - Five structured layers (`package`, `identity`, `service`, `config`, `telemetry`) distinguishing `passed`, `failed`, `disabled`, `not_applicable`, and `unavailable`.
  - Rejects placeholder/loopback Manager endpoints, respects enrollment/service/disabled states, and never treats daemon startup alone as proof of scan or delivery.
  - Recovers telemetry evidence across bounded daily rotated archives (`logs/wazuh/YYYY/Mon/ossec-DD*.log[.gz]`) using endpoint local timezone boundaries.
  - Verified on all three target OSs (`overall_status=passed, failed=0, unavailable=0, changed=0`).
- **Acceptance Criteria:** Independent execution, `--check` parity, zero writes, honest 4-stage telemetry reporting, and rotation recovery on Ubuntu 24.04, Ubuntu 26.04, and Debian 13.x. **(Met)**

---

## Slice 4 — Scoped Local Configuration Management (Including Native Steps 1–3)

- **Purpose:** Manage endpoint-local Wazuh 5.0.0 configurations safely in native XML and `KEY=VALUE` formats without overwriting `ossec.conf` or violating Manager ownership boundaries.
- **Implementation:**
  - `roles/soc5_config_engine/` (`compile_plan.py`, `config_engine.py`, `lock_acquire.yml`, `lock_release.yml`, `rollback.yml`)
  - `roles/wazuh_local_config/` (`validate_wazuh_staged.py`, `wpk_ca_migration.py`, `apt_protection.py`, `core_validation_gate.yml`)
  - `configurations/common/{active-response,agent-upgrade,logging,labels,agent-local-flags}.xml`, `configurations/common/internal-options.conf`, `configurations/ubuntu24/logging.xml`, `configurations/policy/wazuh-5.0-guardrails.yml`
  - `playbooks/configure.yml`
- **Completed & Live Verified:**
  - **Core Engine & Safety (`5d0959a`):** Isolated staged validation (4 `-c` daemons + private mount-namespace `wazuh-modulesd -t`), full-lifecycle transaction leases, concurrent modification checks, `0700` SHA-256 backups, selection-aware Core Validation (Layers 1–4), WPK legacy CA migration preserving custom `<ca_store>`, opt-in APT-only mode (live dry-run accepted).
  - **Native Step 1 (`8fa691a`):** Native `logging.xml` & `internal-options.conf`, 5-tier precedence (`hosts/` > `groups/` > `<os>/` > `common/` > optional custom YAML), additive inventory selection (`soc5_configurations_{base,os,class,env,host,exclude}`), and `soc5_config_remove` for `logging`.
  - **Native Step 2 (`1d9b869`):** Native `active-response.xml`, `labels.xml`, `agent-local-flags.xml`, `agent-upgrade.xml`, reversible live test + verified `--rollback` restoration, and removal of all six obsolete legacy YAML units.
  - **Native Step 3 (`79425c8`):** Multi-instance native XML support (`localfile/<name>`, `wodle/<name>`, `socket/<name>`) via ownership-safe `xml_managed_block` comment markers (`<!-- BEGIN/END SOC5 MANAGED: <section>/<name> -->`), unmanaged-element fingerprinting, independent updates, and ownership-safe `soc5_config_remove`.
- **Deferred (Intentional Safety Decisions):**
  - Explicit `soc5_config_remove` for `labels` and `agent-local-flags` (XML elements lack ownership markers; removing `agent-local-flags` could delete vendor-installed `<agent><config-profile>`).
  - Raising `rootcheck.max_pid` above `32768` (deferred pending CPU/scan-time benchmark across all three OSs).
- **Remaining / Pending Lab Verification:**
  - **WPK upgrade compatibility with APT upgrade protection** (`/etc/apt/preferences.d/99-soc5-wazuh-agent` remains `unmanaged` by default until proven with a live WPK upgrade).
  - **Live automatic fault-injection rollback test** (`rollback_verified_recovered` and `rollback_failed_manual_intervention_required` are verified in simulated dev-VM tests; manual `--rollback` restoration was verified live in Step 2).

---

## Slice 5 — Security Tools, Custom Scripts, Local Files & Orchestration *(Planned — Not Yet Implemented)*

- **Purpose:** Deploy, configure, and independently update approved external security tools, custom scripts, local SCA/Active Response artifacts, and top-level orchestration using small, independent **native Ansible roles** (no generic platform framework).
- **Planned Capabilities (All Not Yet Implemented):**
  1. **Local Wazuh Files:**
     - `roles/wazuh_local_sca/` + `playbooks/local_sca.yml` — deploy custom local SCA YAML policies to `/var/ossec/ruleset/sca/` (`0640 root:wazuh`) after verifying WPK retention.
     - `roles/wazuh_active_response_bin/` + `playbooks/active_response_bin.yml` — deploy custom Active Response executables to `/var/ossec/active-response/bin/` (`0750 root:wazuh`).
  2. **External Security Tools (`playbooks/tools.yml`, component-specific operation tags only):**
     - `roles/tool_auditd/` — install `auditd` from existing endpoint APT, manage `/etc/audit/rules.d/` coordinated with FIM who-data (avoid premature `-e 2` lock).
     - `roles/tool_docker_dependencies/` — Docker hosts only; install `python3-docker` (or offline PEP 668 venv if needed) without installing or controlling `docker.service`.
     - `roles/tool_yara/` — install `yara`, deploy rules & AR script (requires approved local `<active-response>` enablement + Manager FIM exclusions + Indexer monitor).
     - `roles/tool_clamav/` — install `clamav`, offline signature updates (requires Manager FIM exclusions before activation).
     - **`roles/tool_rustinel/`** — independent endpoint security tool **alongside official Wazuh 5.0.0 Sigma and CTI/IOC detection** (never replacing Wazuh detection pipelines).
  3. **Custom Scripts (`playbooks/scripts.yml`):**
     - `roles/script_resource_monitoring/` (and future `roles/script_<name>/`) — independent scripts and systemd timers without duplicating Syscollector.
  4. **End-to-End Orchestration (`playbooks/site.yml`):**
     - Thin playbook composing `precheck.yml`, `install.yml`, `configure.yml`, and `validate.yml` (and optional tool/script playbooks when enabled).
- **Acceptance Criteria (for each future Slice 5 role):**
  - Independent install, configure, update, and safe disable/removal without affecting Wazuh or other tools.
  - Uses existing endpoint APT repositories (never modifies `/etc/apt/sources.list*`).
  - Never auto-removes shared packages or stops externally managed services.
  - Component-specific tags (never OR-combined `--tags tool,update`).
  - Unit/integration tests + live lab verification on applicable target OSs before merging into `main`.

---

## Open Project Decisions Requiring Confirmation

| # | Decision / Verification Item | Current Default / Posture | What Needs Confirmation |
| :--- | :--- | :--- | :--- |
| 1 | **WPK + APT protection pin compatibility** | `wazuh_local_config_apt_protection_state: "unmanaged"` | Run a live WPK upgrade with `/etc/apt/preferences.d/99-soc5-wazuh-agent` active before enabling APT pinning in Staging/Production. |
| 2 | **Enterprise IAM SSH CA cutover** | Temporary Lab CA (`test` account) | Confirm IAM principal names, existing enterprise account name, and `ssh-agent` vs. file-based cert delivery. |
| 3 | **Ubuntu 26.04 Vulnerability Detection CTI coverage** | Supported for agent install/validation | Verify Ubuntu 26.04 LTS coverage in Wazuh 5.0.0 central Vulnerability Detection CTI feed in the lab. |
| 4 | **`rootcheck.max_pid` tuning** | Locked at `32768` | Run CPU/scan-time benchmark across Ubuntu 24.04, Ubuntu 26.04, and Debian 13 before deciding whether to raise toward `4194304`. |
| 5 | **FIM who-data provider (`ebpf` vs. `auditd`)** | Ubuntu 26.04 reported healthy eBPF `(6048)` | Verify native eBPF who-data `(6048)` on Ubuntu 24.04 and Debian 13 to decide whether `tool_auditd` is needed for FIM who-data or only for audit log compliance. |
| 6 | **Slice 5 implementation priority order** | All Slice 5 roles planned | Confirm which Slice 5 component to implement first (`local_sca`/`active_response_bin`, `tool_auditd`, `tool_docker_dependencies`, `tool_rustinel`, or `playbooks/site.yml`). |
| 7 | **Live automatic fault-injection rollback test** | Simulated verified + manual `--rollback` live verified | Confirm whether to run a live fault-injection rollback drill on one lab endpoint before Production rollout. |
