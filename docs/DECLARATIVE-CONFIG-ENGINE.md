# SOC5-ANSIBLE — Declarative Local Configuration Engine (Slice 4 & Native Steps 1–3)

> **Related Documents:** [README.md](../README.md) · [AGENTS.md](../AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [CONFIGURATION-OWNERSHIP.md](CONFIGURATION-OWNERSHIP.md) · [PROJECT-ROADMAP.md](PROJECT-ROADMAP.md) · [OPERATIONS.md](OPERATIONS.md) · [TESTING.md](TESTING.md)

## 1. Architecture & Responsibility Boundaries

`roles/soc5_config_engine/` provides a **scoped, comment-preserving declarative configuration engine** for Wazuh's endpoint-local XML and `KEY=VALUE` files, driven by native files under `configurations/` and coordinated by `roles/wazuh_local_config/`.

| Layer / Component | Location | Responsibility |
| :--- | :--- | :--- |
| **Native Configuration Catalog** | `configurations/{common,ubuntu24,ubuntu26,debian13,groups,hosts}/` | Native XML (`*.xml`) and `KEY=VALUE` (`internal-options.conf`) files — including multi-instance `<localfile\|wodle\|socket>/<name>.xml`. Pure data — no procedural code or hardcoded Manager/host values. |
| **Declarative Guardrail Policy** | `configurations/policy/wazuh-5.0-guardrails.yml` | Canonical ownership allowlist, `managed_block_only_sections` (`localfile`, `wodle`, `socket`), forbidden Manager-owned XML sections, protected `<agent>` subtrees, banned 4.x patterns, permanent security locks (`wazuh_modules.unmask_credentials=0`), and enforced security defaults (`*.remote_commands=0`). |
| **Configuration Engine** | `roles/soc5_config_engine/` | Controller compiler (`compile_plan.py`) + stdlib-only endpoint transaction engine (`config_engine.py`): reusable comment-preserving multi-root XML, `xml_managed_block`, & per-unit KV processors, automatic overlap detection, canonical path enforcement, per-endpoint `flock` locking, concurrent modification detection, pluggable staged validation, atomic writes, `0700` SHA-256 backups, and verified rollback. |
| **Wazuh Local Config Coordinator** | `roles/wazuh_local_config/` | Thin Wazuh 5.0.0 coordinator: OS/package/4-file identity pre-guard, fail-closed isolated staged validation probe, delegates declarative units + specialized transforms to `soc5_config_engine`, restarts `wazuh-agent` only when required, enforces selection-aware **Core Validation (Layers 1–4)**, and drives **Verified Rollback**. |
| **Specialized Operations** | `roles/wazuh_local_config/files/{wpk_ca_migration.py,apt_protection.py}` | Kept strictly separate from generic XML/KV processing while participating in the **same atomic transaction, backup manifest, and verified rollback** via the engine's `pre_transforms` hook. |
| **Read-Only Validation** *(Slice 3)* | `roles/wazuh_validation/` | Strictly read-only 5-layer verification reused as both the post-apply and post-rollback Core Validation (Layers 1–4) gate. |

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

## 4. Native XML/CONF Input (Steps 1 & 2), Precedence & Selection

Administrators can author all six endpoint-local Wazuh configuration components directly in their native formats without writing custom YAML operation lists, compiled on the Controller by the thin adapter in `roles/soc5_config_engine/files/compile_plan.py` and executed through the exact same guarded `config_engine.py` pipeline:

| Native Component | Native File (`configurations/common/...`) | Default Baseline? | Removable via `soc5_config_remove`? | Notes |
| :--- | :--- | :---: | :---: | :--- |
| `active-response` | `common/active-response.xml` | Enabled | No (posture) | Default `<active-response><disabled>yes</disabled></active-response>`; optional `<repeated_offenders>`; rejects legacy WPK CA tags |
| `agent-upgrade` | `common/agent-upgrade.xml` | Enabled | No (posture) | Keeps native WPK upgrades & CA verification enabled; omitting `<ca_store>` preserves existing/migrated custom CA stores (`etc/wpk_root.pem` fallback); strips & rejects banned 4.x `notification_wait_*` tags |
| `internal-options` | `common/internal-options.conf` | Enabled | No (locked) | Enforces `rootcheck.max_pid=32768`, 3× `*.remote_commands=0`, `wazuh_modules.unmask_credentials=0`; manages block `SOC5-LOCAL-INTERNAL-OPTIONS-BASELINE` |
| `logging` | `common/logging.xml` (`ubuntu24/logging.xml`) | Opt-in | Yes | `<logging><log_format>plain\|json\|plain,json</log_format></logging>` |
| `labels` | `common/labels.xml` | Opt-in | Deferred *(ownership)* | Opt-in `<labels><label key="..." [hidden="yes\|no"]>...</label></labels>` (empty `common/labels.xml` is a safe no-op until overridden). Explicit removal is deferred because XML `<label>` entries lack ownership markers. |
| `agent-local-flags` | `common/agent-local-flags.xml` | Opt-in | Deferred *(ownership)* | Opt-in local-only `<agent>` flags (`config-profile`, `notify_time`, `auto_restart`, `stats_report`, `config_report`); rejects all protected `<agent>` children (`manager`, `ssl`, `enrollment`, `batch`, etc.). Explicit removal is deferred to prevent deleting vendor-installed `<agent><config-profile>`. |
| `localfile/<name>` | `<tier>/localfile/<name>.xml` | Opt-in *(multi)* | **Yes** *(managed block)* | Independently managed `<localfile>` instance wrapped in `<!-- BEGIN/END SOC5 MANAGED: localfile/<name> -->`; preserves all unmanaged/stock `<localfile>` blocks and sibling instances. |
| `wodle/<name>` | `<tier>/wodle/<name>.xml` | Opt-in *(multi)* | **Yes** *(managed block)* | Independently managed `<wodle name="...">` instance wrapped in `<!-- BEGIN/END SOC5 MANAGED: wodle/<name> -->`; rejects banned 4.x wodles (`cis-cat`, `open-scap`, `osquery`) and stock/Manager-owned `syscollector`. |
| `socket/<name>` | `<tier>/socket/<name>.xml` | Opt-in *(multi)* | **Yes** *(managed block)* | Independently managed `<socket>` instance (`name`, `location`, optional `mode=udp\|tcp`, `prefix`) wrapped in `<!-- BEGIN/END SOC5 MANAGED: socket/<name> -->`; preserves unmanaged `<socket>` blocks. |

- **Legacy YAML cleanup completed:** After live baseline and reversible opt-in verification across Ubuntu 24.04, Ubuntu 26.04, and Debian 13, the six obsolete `configurations/*.yml` definitions were removed. Default `playbooks/configure.yml` runs the native baseline (`active-response`, `agent-upgrade`, `internal-options`). The generic `soc5.config/v1` YAML loader remains intact in `compile_plan.py` for custom declarative units if ever needed. Passing `soc5_config_overrides` for a native component ID fails closed instead of being silently ignored.
- **Ownership-safe multi-instance protection (`managed_block_only_sections`):** `localfile`, `wodle`, and `socket` are permitted in `ossec.conf` **only** via `xml_managed_block` (`<!-- BEGIN/END SOC5 MANAGED: <section>/<name> -->`). Direct non-managed-block operations targeting them remain rejected, and `extract_protected_xml_fingerprint()` fingerprints all unmanaged `<localfile>`, `<wodle>`, and `<socket>` elements outside SOC5 markers before and after rendering so unmanaged/stock entries can never be mutated or deleted.

### Deterministic File Precedence (One Authoritative Source per Component or Instance)

1. `configurations/hosts/<inventory_hostname>/<id>.{xml,conf}` *(or `.../<section>/<name>.xml`)*
2. `configurations/groups/<soc5_config_group_override>/<id>.{xml,conf}` *(explicit single-group override only)*
3. `configurations/<os_family>/<id>.{xml,conf}` *(`ubuntu24`, `ubuntu26`, or `debian13`)*
4. `configurations/common/<id>.{xml,conf}` *(shared baseline)*
5. `configurations/<id>.yml` *(optional custom `soc5.config/v1` YAML fallback)*

### Additive Component Selection (No Silent Group Overwrite)

Across overlapping Ansible inventory dimensions (`servers`/`workstations`, `ubuntu24`/`ubuntu26`/`debian13`, `staging`/`production`/`pilot`), configure disjoint layer lists instead of a single colliding list variable:

- `soc5_configurations_base` (`group_vars/all/wazuh.yml`)
- `soc5_configurations_os` (`group_vars/{ubuntu24,ubuntu26,debian13}.yml`)
- `soc5_configurations_class` (`group_vars/{servers,workstations}.yml`)
- `soc5_configurations_env` (`group_vars/{staging,production,pilot}.yml`)
- `soc5_configurations_host` (`host_vars/<host>.yml`)
- `soc5_configurations_exclude` (explicit exclusions)

Effective additive list = `(base + os + class + env + host) | unique | difference(exclude)`. When all additive lists are empty, `playbooks/configure.yml` runs the default native baseline (`active-response`, `agent-upgrade`, `internal-options`).

### Independent Targeting & Explicit Removal

- **Select 1 or more native components or multi-instance blocks (never modifies/deletes omitted units):**
  `-e '{"soc5_config_select": ["active-response", "agent-upgrade", "internal-options"]}'`
  `-e '{"soc5_config_select": ["localfile/disk-check", "wodle/docker-listener", "socket/custom-sock"]}'`
- **Explicitly remove ownership-safe opt-in components (`logging` and any `<localfile|wodle|socket>/<name>` managed block; `labels` and `agent-local-flags` removal remains deferred):**
  `-e '{"soc5_config_remove": ["localfile/disk-check"]}'` *(omitting a component from selection never removes it)*
- **Explicit single-group native file override:**
  `-e soc5_config_group_override=staging -e '{"soc5_config_select": ["wodle/custom-cmd"]}'`
- **APT-only execution (zero unrelated config changes, zero service restart):**
  `-e wazuh_local_config_apt_only=true -e wazuh_local_config_apt_protection_state=present` (or `absent`)
- **Batched host/group rollout:** `--limit <host_or_group> -e soc5_configure_serial=1`

### Current Scope & Retained Boundaries

- Unsupported native files (e.g., Manager-owned `<syscheck>`, `<wodle name="syscollector">`, banned 4.x wodles) fail explicitly at compile time.
- Remaining documented (unimplemented) Wazuh 5.0 local-only items (local SCA policy files, custom Active Response executables) are tracked in `docs/CONFIGURATION-OWNERSHIP.md` Section 6.

---

## 5. Verification Status & Retained Outstanding Requirements

- **Slice 4 baseline accepted:** `0368075` merged into `main`.
- **Step 1 native pilot (`logging.xml`, `internal-options.conf`) accepted:** `f20822a` merged into `main` (`8fa691a`).
- **Step 2 native XML migration & legacy YAML cleanup accepted:** Live baseline verified on Ubuntu 24.04, Ubuntu 26.04, and Debian 13, reversible non-empty `labels.xml` + `agent-local-flags.xml` live test passed (`fb02fdf`), obsolete legacy YAML files removed (`598c27f`), and merged into `main` (`1d9b869`).
- **Step 3 multi-instance native XML (`localfile/<name>`, `wodle/<name>`, `socket/<name>`) merged:** `792208e` merged into `main` (`79425c8`).
- **APT protection default:** `wazuh_local_config_apt_protection_state: "unmanaged"` and `wazuh_local_config_apt_only: false` remain unchanged by default in `roles/wazuh_local_config/defaults/main.yml`.

| Area | Verification Scope | Status |
| :--- | :--- | :--- |
| **Isolated staged validation** (4 `-c` daemons + private mount namespace `wazuh-modulesd -t`) | **Live lab** (Ubuntu 24.04, Ubuntu 26.04, Debian 13.8) + unit/integration | **Live verified** |
| **Baseline deployment, 3-host idempotency, & Core Validation (Layers 1–4)** | **Live lab** (Ubuntu 24.04, Ubuntu 26.04, Debian 13.8 — accepted on `0368075`) + unit/integration | **Live verified & accepted** |
| **Step 1 native `logging.xml` & `internal-options.conf` pilot** | **Live lab** (Ubuntu 24.04, Ubuntu 26.04, Debian 13 — accepted on `f20822a`, merged `8fa691a`) + unit/integration | **Live verified & merged** |
| **Step 2 native XML migration & legacy YAML cleanup** | **Live lab** (3-OS baseline + reversible `labels.xml`/`agent-local-flags.xml` test & restore on `fb02fdf`; merged `1d9b869`) + unit/integration | **Live verified & merged** |
| **Step 3 multi-instance `localfile`, `wodle`, `socket` managed XML blocks** | Dev-VM unit (`test_native_config_step3.py`) + real Ansible integration (`test_native_config_step3.yml`) + live lab approved & merged (`79425c8`) | **Verified & merged** |
| **APT-only dry-run (`wazuh_local_config_apt_only=true`)** | **Live lab** (3-host dry-run accepted on `0368075`, zero unrelated config changes, zero service restart) + real Ansible integration | **Live dry-run accepted** *(APT protection remains `unmanaged` by default)* |
| **YAML-only extensibility, overlap/conflict rejection, unmanaged preservation** | Dev-VM unit (`test_config_engine.py`) + real Ansible integration (`test_wazuh_local_config.yml`) | **Automated verified** |
| **Full-lifecycle transaction lease & `always:` cleanup** (apply → restart → Core Validation → rollback) | Dev-VM unit + real Ansible integration + live lab runs (`0368075`, `f20822a`, `fb02fdf`) | **Verified in automated & live runs** |
| **Rollback recovery (`rollback_verified_recovered` & `rollback_failed_manual_intervention_required`)** | Dev-VM unit + real Ansible integration + live manual `--rollback` restoration verified on Step 2 reversible test | **Automated verified + live `--rollback` restore verified; automatic live fault-injection rollback not yet executed** |
| **WPK upgrade compatibility with APT upgrade protection** | Live WPK upgrade test with `/etc/apt/preferences.d/99-soc5-wazuh-agent` active | **Outstanding requirement** (`wazuh_local_config_apt_protection_state` remains `unmanaged` by default until proven in lab) |
