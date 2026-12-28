# SOC5-ANSIBLE — Local Feature Lifecycle Management & Shared Endpoint Primitives (Slice 5A)

## 1. Scope & Architectural Boundaries

Slice 5 manages **strictly endpoint-side feature prerequisites and custom scripts** that **cannot** be managed safely through Wazuh Manager centralized configuration (`agent.conf`).

- **Slice 5A (Accepted & Merged into `main` at `d91d170`):** Shared endpoint primitives, central policy exception registry, shared provenance/refcount state store, generic feature & script lifecycle orchestrator, pre-disable central guards, strictly read-only 4-tier validation, and `playbooks/features.yml`.
- **Slice 5B (Implemented on `feat/slice-5b-fim-docker-prereqs` — Pending Live Lab Acceptance):** Three declarative `features/*/manifest.yml` scopes reusing Slice 5A primitives with zero `ossec.conf` mutations and zero policy exceptions:
  1. `feature:fim-ebpf-whodata` — kernel `>= 5.8`, BTF (`/sys/kernel/btf/vmlinux`), `wazuh-syscheckd`, eBPF `(6048)` runtime check with `(6959)` fallback detection.
  2. `feature:fim-audit-whodata` — offline Nexus `auditd` package, `auditd.service` (`soc5_owned_unit: false`, provenance-protected), `af_unix.conf` probe, and non-immutable `auditctl -s` probe.
  3. `feature:docker-listener` — offline Nexus `python3-docker` package ONLY (never installs/manages `docker.io`/`docker.service`), `docker`/`urllib3` compatibility probe, `/var/ossec/wodles/docker/DockerListener` executable check, and `/var/run/docker.sock` probe.
- **Slice 5C (Planned — Not Yet Implemented):** Local SCA policies, custom Active Response binaries, local Command Monitoring, local Sockets, and independent custom resource monitoring scripts.
- **Slice 6 (Planned — Not Yet Implemented):** External security tools (`tools/*/manifest.yml` — Auditd rule suites, YARA, ClamAV, and **Rustinel**, preserving official Wazuh 5.0.0 Sigma and CTI/IOC detection without duplicating Wazuh Manager/Indexer detection pipelines) reusing the exact Slice 5A shared primitives.

---

## 2. Independent Catalogs & Shared Primitives

| Layer / Component | Location | Responsibility |
| :--- | :--- | :--- |
| **Declarative Config Catalog** *(Slice 4)* | `configurations/*.yml` | Independent local Wazuh config units (`api_version: soc5.config/v1`). |
| **Central Policy & Exception Registry** | `configurations/policy/{wazuh-5.0-guardrails.yml,approved-exceptions.yml}` | Authoritative ownership guardrails + centrally approved, caller-bound, selector-pinned exception registry (`api_version: soc5.policy_registry/v1`). Manifests **cannot** self-grant exceptions or weaken permanent security locks. |
| **Local Features Catalog** | `features/*/manifest.yml` | Independent declarative Wazuh 5.0.0 feature manifests (`api_version: soc5.feature/v1`). |
| **Custom Scripts Catalog** | `custom_scripts/*/manifest.yml` | Independent operational scripts & cgroup-bounded systemd timers (`api_version: soc5.script/v1`) that complement — and never duplicate — native Wazuh Syscollector. |
| **External Tools Catalog** *(Reserved for Slice 6)* | `tools/*/manifest.yml` | Independent external tool manifests (`api_version: soc5.tool/v1` — Auditd rule suites, YARA, ClamAV, Rustinel). |
| **Shared State & Provenance Store** | `lib/soc5_state_store.py` → `/var/lib/soc5/state.json` | Atomic, `flock`-locked `0600` registry (`api_version: soc5.state/v1`) recording immutable `pre_existing` vs `soc5_created` provenance, `pre_existing_state`, and multi-owner reference counts (`owners`, `active_owners`). |
| **Shared Package Primitive** | `roles/soc5_pkg_manager/` | Offline Nexus APT only (never touches APT sources or `wazuh-agent`), OS maps (`common`/`ubuntu24`/`ubuntu26`/`debian13`), strictly separated `install` (`state: present`), explicit `package_update`, provenance+refcount-gated `remove`, `verify`, and honest rollback reporting. |
| **Shared Artifact Primitive** | `roles/soc5_artifact_manager/` | Canonical path & symlink rejection, mandatory SHA-256 verification before atomic placement, `0700` backup manifests, `deploy`/`update`/`repair`/`remove`/`verify`/verified `rollback`. |
| **Shared Service & Timer Primitive** | `roles/soc5_service_manager/` | Manages OS `systemd` services & renders cgroup-bounded `.service`/`.timer` units (`MemoryMax`, `CPUQuota`, `TimeoutStartSec`, `NoNewPrivileges=yes`, `ProtectSystem=strict`), provenance+refcount protection, pre-change state rollback, and strictly read-only kernel/BTF/socket/auditctl probes. |
| **Generic Feature Orchestrator** | `roles/soc5_feature_manager/` & `playbooks/features.yml` | Manifest compilation, dependency/reverse-dependency/conflict resolution, full-lifecycle transaction lease, pre-disable `central_active_guards`, 4-tier validation, and unified honest rollback. |

---

## 3. Core Governance & Safety Invariants

1. **No Self-Granted Policy Exceptions:** Any manifest defining inline `policy_exceptions`, `allowed_paths`, `forbidden_sections`, `permanent_locks`, or `enforced_security_defaults` fails closed at compile time. Callers may only reference an exception ID in `configurations/policy/approved-exceptions.yml` with `approved: true` and matching `caller_ref` (`feature:<id>`, `script:<id>`, or `tool:<id>`).
2. **Immutable Security Boundaries:** No exception may ever weaken `immutable_forbidden_sections` (`syscheck`, `sca`, `rootcheck`, `anti_tampering`, `agent-info`, `client`, `client_buffer`), `protected_agent_children`, `banned_patterns`, `wazuh_modules.unmask_credentials=0`, or any of the three `*.remote_commands=0` locks.
3. **Provenance + Reference Count Protection:**
   - `pre_existing` provenance is immutable once recorded.
   - `pre_existing` or untracked packages, artifacts, and services are **never** uninstalled, deleted, stopped, or disabled automatically.
   - `soc5_created` resources shared across multiple owners (`refcount > 0` or `remaining_active_owners > 0`) remain untouched until the final owner releases them.
4. **Pre-Disable / Pre-Remove Central Active Guards:** Before `disable` or `remove`, `feature_guards_and_validate.py check-central-guards` inspects `/var/ossec/etc/shared/agent.conf` (read-only) and fails closed if an active centrally pushed Wazuh Manager policy depends on the feature (unless explicitly overridden via `-e soc5_feature_force_remove_with_central_ref=true`).
5. **Separated Lifecycle Actions & Honest Partial Package Rollback:**
   - `install` (packages `state: present` + artifacts), `configure` (artifacts + config), `enable` (config + services/timers), `package_update` (explicit opt-in APT upgrade), `update` (artifacts + config refresh), `repair` (missing/drifted restoration), `disable`, `remove`, `validate`.
   - Rollback explicitly reports one of three honest states:
     - `rollback_verified_recovered`
     - `rollback_partial_packages_retained` (e.g., when upgraded packages cannot be auto-downgraded or an APT remove fails, listing `retained_packages`)
     - `rollback_failed_manual_intervention_required`
6. **4-Tier Read-Only Validation Honesty:** Distinguishes `passed | failed | disabled | not_applicable | unavailable` across:
   - **Tier 1 (`local_readiness`)**: packages, artifact SHA-256 & mode, system capability probes
   - **Tier 2 (`central_config`)**: central `/var/ossec/etc/shared/agent.conf` state
   - **Tier 3 (`runtime`)**: active/enabled systemd units + bounded runtime log evidence
   - **Tier 4 (`telemetry_delivery`)**: bounded delivery/sync log evidence or custom script output freshness (never conflating startup with confirmed delivery)

---

## 4. Slice 5A Acceptance Results & Remaining Limitations

- **Accepted Slice 5A commit:** `c15efd5` on `feat/feature-lifecycle-core`, merged into `main`.
- **Fleet verification summary:**
  - All **11** verification commands passed on `fleet`.
  - Python unit tests: **48/48 passed**.
  - All Slices 1–5A regression and Ansible integration suites passed.
  - All three live endpoints (Ubuntu 24.04, Ubuntu 26.04, Debian 13.8) passed all five Wazuh validation layers (**55 checks passed, 6 disabled, 2 not applicable, 0 failed, 0 unavailable**).
  - Zero stale transaction leases across all endpoints.
- **Explicit Slice 5A remaining limitations (addressed starting in Slice 5B):**
  - `tests/integration/test_features.yml` exercised **mocked package and systemd backends** (`mock_pkg_db_file`, `mock_systemd_state_file`), not live offline Nexus APT operations or live `systemctl` state transitions.
  - The live `playbooks/features.yml` check on `fleet` ran **empty-selection (`select: []`) read-only validation**; live non-empty feature lifecycle operations (`install`, `enable`, `validate`, `disable`, `remove`, `package_update`) and real offline Nexus package checks are verified in **Slice 5B**.
  - `inventory/hosts.yml` in Git retains the minimal starter entry (`lab-ubuntu26-01`); local fleet additions (`lab-ubuntu24-01`, `lab-debian13-01`) remain operator-managed unless explicitly committed.

| Area | Verification Scope | Status |
| :--- | :--- | :--- |
| **Slice 5A Shared Primitives & Central Policy Exception Registry** | Fleet + dev-VM unit (`tests/test_shared_primitives.py`) + Ansible integration (`tests/integration/test_features.yml`, mocked pkg/systemd backends) | **Accepted (`c15efd5`, merged)** |
| **Slice 5A Generic Feature/Script Orchestrator, Central Guards, 4-Tier Validation, Honest Rollback** | Fleet + dev-VM unit (`tests/test_feature_manager.py`) + Ansible integration (`tests/integration/test_features.yml`) + live empty-selection `playbooks/features.yml` | **Accepted (`c15efd5`, merged)** |
| **Live non-empty feature lifecycle, real offline Nexus APT (`auditd`, `python3-docker`/`urllib3` 2.x), live `systemctl`, FIM eBPF `(6048)` across all 3 OSs** | Live lab (Ubuntu 24.04, Ubuntu 26.04, Debian 13.8) | **Scheduled for Slice 5B lab acceptance** *(Ubuntu 26.04 already reports a successful FIM eBPF Who-data healthcheck)* |
| **WPK custom artifact retention (local SCA policies / Active Response scripts)** | Live lab WPK upgrade test | **Scheduled for Slice 5C lab acceptance** |
