# SOC5-ANSIBLE — Generic Declarative Configuration Engine Architecture (Slice 4)

## 1. Architecture & Responsibility Boundaries

Slice 4 replaces hardcoded per-setting Python handlers with a **generic, domain-agnostic declarative configuration engine** (`roles/soc5_config_engine/`) reused by `roles/wazuh_local_config/` today and ready for future **Features**, **Custom Scripts**, and **External Tools** without modifying Python.

| Layer / Component | Location | Responsibility |
| :--- | :--- | :--- |
| **Declarative Configuration Catalog** | `configurations/*.yml` | One independent YAML file per configuration unit (`api_version: soc5.config/v1`). Pure data — no procedural code or hardcoded Manager/host values. |
| **Declarative Guardrail Policy** | `configurations/policy/wazuh-5.0-guardrails.yml` | Canonical ownership allowlist, forbidden Manager-owned XML sections, protected `<agent>` subtrees, banned 4.x patterns, permanent security locks (`wazuh_modules.unmask_credentials=0`), and enforced security defaults (`*.remote_commands=0`). |
| **Generic Configuration Engine** | `roles/soc5_config_engine/` | Controller catalog compiler (`compile_plan.py`) + stdlib-only endpoint transaction engine (`config_engine.py`): reusable comment-preserving multi-root XML & per-unit KV processors, automatic overlap detection, dependency/conflict resolution, canonical path enforcement, per-endpoint `flock` locking, concurrent modification detection, pluggable staged validation, atomic writes, `0700` SHA-256 backups, and verified rollback. |
| **Wazuh Local Config Coordinator** | `roles/wazuh_local_config/` | Thin Wazuh 5.0.0 coordinator: OS/package/4-file identity pre-guard, fail-closed isolated staged validation probe, delegates declarative units + specialized transforms to `soc5_config_engine`, restarts `wazuh-agent` only when required, enforces selection-aware **Core Validation (Layers 1–4)**, and drives **Verified Rollback**. |
| **Specialized Operations** | `roles/wazuh_local_config/files/{wpk_ca_migration.py,apt_protection.py}` | Kept strictly separate from generic XML/KV processing while participating in the **same atomic transaction, backup manifest, and verified rollback** via the engine's `pre_transforms` hook. |
| **Read-Only Validation** *(Slice 3, unchanged)* | `roles/wazuh_validation/` | Strictly read-only 5-layer verification reused as both the post-apply and post-rollback Core Validation (Layers 1–4) gate. |

---

## 2. Declarative Unit Schema (`api_version: soc5.config/v1`)

Each file under `configurations/*.yml` defines:

- `api_version`: `soc5.config/v1`
- `id`: unique kebab-case identifier matching the unit
- `domain`: ownership domain (`wazuh_local_config`, or future `feature` / `script` / `tool`)
- `enabled_by_default`: `true` (baseline) or `false` (opt-in)
- `applies_to` *(optional)*: OS `distributions`, `versions`, `major_versions`, `architectures`
- `target`: `{ path, format: xml|kv, create_if_missing, default_mode, owner_reference, managed_block_id }`
- `restart_required`: `true` / `false`
- `dependencies` & `conflicts`: explicit unit ordering & mutual exclusion
- `parameters`: named defaults overridable per inventory group/host (`soc5_config_overrides`)
- `operations`: ordered declarative operations with optional `when` condition:
  - **XML (`format: xml`)**: `xml_ensure_element`, `xml_set_text`, `xml_set_attributes`, `xml_replace_children` (supports `preserve_existing_when_empty` + `fallback_items`), `xml_ensure_absent` (supports `preserve_unmanaged_children`). Preserves comments, multiple sibling `<ossec_config>` blocks, and unmanaged sibling elements.
  - **KV (`format: kv`)**: `kv_set`, `kv_ensure_absent` inside per-unit delimited blocks (`# BEGIN/END SOC5 MANAGED: <block_id>`). Preserves comments, other units' blocks, and unmanaged keys (e.g. `*.debug`).

### Included Slice 4 Catalog Units

| Unit ID | Default | Format | Scope |
| :--- | :---: | :---: | :--- |
| `active-response-posture` | Enabled | XML | Disables `<active-response>` locally (`<disabled>yes</disabled>`); optional `repeated_offenders` add/remove. |
| `agent-upgrade-wpk` | Enabled | XML | Keeps `<agent-upgrade>` and `<ca_verification>` enabled; strips deprecated 4.x `notification_wait_*`; preserves existing/migrated custom `<ca_store>` unless overridden (`etc/wpk_root.pem` fallback). |
| `local-internal-options-baseline` | Enabled | KV | Keeps `rootcheck.max_pid=32768` pending benchmark; enforces `sca`/`wazuh_command`/`logcollector.remote_commands=0`; permanently locks `wazuh_modules.unmask_credentials=0`. |
| `logging-format` | Opt-in | XML | Add/update/remove `<logging><log_format>` (`plain`, `json`, `plain,json`). |
| `agent-labels` | Opt-in | XML | Add/update/remove `<labels><label key="...">` while preserving unmanaged elements & comments. |
| `agent-local-flags` | Opt-in | XML | Add/update/remove local-only `<agent>` flags (`config-profile`, `notify_time`, `auto_restart`, `stats_report`, `config_report`) without touching `<manager>`, `<ssl>`, `<enrollment>`, or `<batch>`. |

---

## 3. Safety, Isolation & Verified Rollback Guarantees

1. **Isolated Staged Validation (Fail-Closed, Never Exposes Unvalidated Config at Live Path)**
   - Verified against `wazuh/wazuh@v5.0.0` source: `wazuh-agentd`, `wazuh-execd`, `wazuh-logcollector`, and `wazuh-syscheckd` accept `-c <staged> -t`, whereas the Linux agent build of `wazuh-modulesd` (`#ifdef CLIENT`) omits `-c` and only validates `/var/ossec/etc/ossec.conf` via `-t`.
   - `roles/wazuh_local_config/files/validate_wazuh_staged.py` validates all 4 `-c` daemons directly AND runs `wazuh-modulesd -t` inside a **private Linux mount namespace** (`unshare --mount --propagation private`) with the staged candidate bind-mounted over `<base_dir>/etc/ossec.conf` (and `local_internal_options.conf` when staged and present).
   - Before any transaction runs, `--verify-capability` proves valid candidates pass AND invalid candidates (malformed XML for the 4 `-c` daemons + invalid `<agent-upgrade><enabled>soc5_invalid_bool</enabled>` for `wazuh-modulesd -t`) are rejected while live `ossec.conf` SHA-256 and `mtime_ns` remain untouched. If mount namespace isolation cannot be established, the role **fails closed**.
2. **Automatic Overlap Detection & Canonical Path Enforcement**
   - `config_engine.py` rejects relative paths, `..` traversal, symlinked targets/parents, and targets outside `allowed_roots`.
   - Automatically detects overlapping XML paths (including ancestor/descendant prefixes) and duplicate KV keys across distinct selected units before touching disk.
3. **Full-Lifecycle Transaction Locking & Concurrent Modification Detection**
   - Acquires an exclusive per-endpoint cross-step transaction lease (`config_engine.py --acquire-lease` backed by `fcntl.flock` + `0600` `.lease` file with owner `transaction_id` and TTL) **before apply**, keeps it continuously held across **apply → service restart → Core Validation (Layers 1–4) → verified rollback**, and releases it only in `always:` (only if owned by the active `transaction_id`).
   - Captures `(exists, sha256, mtime_ns, ino, size)` on read and re-verifies immediately before backup/write inside the lock so external concurrent edits abort safely.
4. **Selection-Aware Core Validation (Layers 1–4) & Verified Rollback**
   - Core Validation checks only the KV options and APT pin state actually selected in the run.
   - Layer 5 (`telemetry`) and `central_agent_conf_sync` being `unavailable` never trigger rollback, whereas **any mandatory Layer 1–4 check being `failed` OR `unavailable`** fails the gate.
   - On restart or Core Validation failure, `soc5_config_engine/tasks/rollback.yml` restores all backed-up files and metadata (`uid`, `gid`, `mode`, `mtime_ns`), verifies post-restore SHA-256 and permissions, restarts `wazuh-agent` strictly (never ignoring errors), and re-runs Core Validation (Layers 1–4).
   - Reports explicit recovery state: **`rollback_verified_recovered`** vs. **`rollback_failed_manual_intervention_required`**.

---

## 4. Independent Execution, Targeting & Extensibility

- **Select 1 unit (non-interference):** `-e '{"soc5_config_select": ["active-response-posture"]}'`
- **Select N units with inventory/CLI overrides:** `soc5_config_select` + `soc5_config_overrides`
- **Select all default baseline units:** omit `soc5_config_select` (add opt-in units via `soc5_config_select_extra`, exclude via `soc5_config_exclude`)
- **APT-only execution (zero unrelated config changes, zero service restart):** `-e wazuh_local_config_apt_only=true -e wazuh_local_config_apt_protection_state=present` (or `absent`)
- **Batched host/group rollout:** `--limit <host_or_group> -e soc5_configure_serial=1`
- **Remaining Local Configuration Gaps & Future Native Roles:** Documented (unimplemented) Wazuh 5.0 local-only configuration gaps (such as local `<localfile>` commands, `<wodle name="command">`, and `<socket>` while `*.remote_commands=0` stays locked) are tracked in `docs/CONFIGURATION-OWNERSHIP.md` Section 6. Future external tools (including Rustinel) and custom scripts use small, independent native Ansible roles (`apt`, `copy`, `template`, `systemd`) rather than a generic endpoint platform.

---

## 5. Verification Status & Retained Outstanding Requirements

- **Final tested Slice 4 commit:** `0368075` (building on live-verified `8a548cf`) on `feat/wazuh-local-config`, merged into `main`.
- **APT protection default:** `wazuh_local_config_apt_protection_state: "unmanaged"` and `wazuh_local_config_apt_only: false` remain unchanged by default in `roles/wazuh_local_config/defaults/main.yml`.

| Area | Verification Scope | Status |
| :--- | :--- | :--- |
| **Isolated staged validation** (4 `-c` daemons + private mount namespace `wazuh-modulesd -t`) | **Live lab** (Ubuntu 24.04, Ubuntu 26.04, Debian 13.8) + unit/integration | **Live verified** |
| **Baseline deployment, 3-host idempotency, & Core Validation (Layers 1–4)** | **Live lab** (Ubuntu 24.04, Ubuntu 26.04, Debian 13.8 — accepted on `0368075`) + unit/integration | **Live verified & accepted** |
| **APT-only dry-run (`wazuh_local_config_apt_only=true`)** | **Live lab** (3-host dry-run accepted on `0368075`, zero unrelated config changes, zero service restart) + real Ansible integration | **Live dry-run accepted** *(APT protection remains `unmanaged` by default)* |
| **YAML-only extensibility, overlap/conflict rejection, unmanaged preservation** | Dev-VM unit (`test_config_engine.py`) + real Ansible integration (`test_wazuh_local_config.yml`) | **Automated verified** |
| **Full-lifecycle transaction lease & `always:` cleanup** (apply → restart → Core Validation → rollback) | Dev-VM unit + real Ansible integration (`test_wazuh_local_config.yml`: concurrent intruder blocked during restart; `.lease` removed in `always:`); exercised in accepted 3-host `0368075` run | **Automated verified & exercised in accepted live run** |
| **Rollback recovery (`rollback_verified_recovered` & `rollback_failed_manual_intervention_required`)** | **Simulated only** (dev-VM unit + real Ansible integration against mock fixtures) | **Simulated verified; live lab fault-injection recovery testing not yet executed** |
| **WPK upgrade compatibility with APT upgrade protection** | Live WPK upgrade test with `/etc/apt/preferences.d/99-soc5-wazuh-agent` active | **Outstanding requirement** (`wazuh_local_config_apt_protection_state` remains `unmanaged` by default until proven in lab) |
