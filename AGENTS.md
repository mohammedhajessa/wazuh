# AGENTS.md — Developer & AI Coding Assistant Guide for SOC5-ANSIBLE

This document is the authoritative engineering contract for human developers and AI coding assistants working in this repository. Read [README.md](README.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/CONFIGURATION-OWNERSHIP.md](docs/CONFIGURATION-OWNERSHIP.md) before proposing or implementing any change.

---

## 1. Project Objective & Scope

**SOC5-ANSIBLE** automates the official manual installation, enrollment, endpoint-local configuration, read-only validation, and future external tool/script management for **Wazuh 5.0.0** agents on offline Linux endpoints:

- **Servers:** Ubuntu Server 24.04 LTS and Ubuntu Server 26.04 LTS (Staging and Production)
- **Workstations:** Debian 13.x (600+ end-user devices)

**What this project IS:**
- A focused, single-tree Ansible automation repository using native Ansible modules (`apt`, `copy`, `template`, `file`, `systemd`) plus one scoped declarative configuration engine (`roles/soc5_config_engine/`) for safe partial edits of Wazuh's local XML/CONF files.

**What this project is NOT:**
- Do **not** build a generic endpoint management platform, custom state database, custom package manager, custom service manager, or generic feature lifecycle framework. (An earlier Slice 5A generic platform layer was intentionally removed in commit `1f0289b` / `edda13d`; Slice 5B manifests were archived at Git tag `archive/slice-5b-fim-docker-prereqs`.)
- Do **not** manage Wazuh Manager, Indexer, Dashboard, or centralized `agent.conf` from this repository.
- Do **not** manage or reconfigure internal APT/Nexus repository infrastructure or modify `/etc/apt/sources.list*`.

---

## 2. Inspect Before Proposing

Before proposing new architecture, new roles, or refactoring:

1. **Read the actual code and Git history first** — inspect `roles/`, `playbooks/`, `configurations/`, `tests/`, and `git log --oneline -n 20`.
2. **Verify against official Wazuh 5.0.0 GA behavior** — never assume Wazuh 4.x syntax, paths, or CLI flags apply to 5.0.0 (for example, `<client>` and `<client_buffer>` are replaced by `<agent>` and `<agent><batch>`; Linux `wazuh-modulesd` omits `-c` under `#ifdef CLIENT`).
3. **Check whether Wazuh Manager already provides the capability** — if a setting is supported centrally in `agent.conf` and does not require a locked local override, **Wazuh Manager owns it**. Never duplicate Manager policies in Ansible.

---

## 3. Mandatory Architectural & Ownership Boundaries

| Boundary | Rule |
| :--- | :--- |
| **Manager-first ownership** | Never manage `<syscheck>`, `<sca>`, `<rootcheck>`, `<anti_tampering>`, `<agent-info>`, `<agent><batch>`, or `<wodle name="syscollector">` in Ansible. |
| **Native configuration formats** | Endpoint-local Wazuh configs under `configurations/` MUST be authored in native XML (`*.xml`) or `KEY=VALUE` (`internal-options.conf`). Do not force administrators to write custom YAML operation DSLs for standard Wazuh settings. |
| **No full-file `ossec.conf` overwrites** | Never overwrite the official DEB's `/var/ossec/etc/ossec.conf`. All edits must go through `roles/soc5_config_engine/` (`config_engine.py`), preserving comments, multiple `<ossec_config>` roots, and all unmanaged settings. |
| **Multi-instance XML safety** | `<localfile>`, `<wodle>`, and `<socket>` are **managed-block-only** (`<!-- BEGIN/END SOC5 MANAGED: <section>/<name> -->`). Unmanaged/stock elements outside SOC5 markers are fingerprinted before and after rendering and must never be mutated or deleted. |
| **Ownership-safe removal only** | Omitting a component from selection must **never** implicitly remove it. Explicit removal (`soc5_config_remove`) is permitted only where ownership is guaranteed (`logging`, `localfile/<name>`, `wodle/<name>`, `socket/<name>`). Removal of `labels` and `agent-local-flags` is intentionally **deferred** to protect pre-existing `<label>` entries and vendor-installed `<agent><config-profile>`. |
| **Official unmodified DEB** | Transfer the unmodified official `wazuh-agent` DEB from the Ansible Controller and verify its embedded `_gpgbuilder` signature against the pinned Wazuh fingerprint via `verify_package_signature.py`. Never unpack, modify, or re-sign the DEB. |
| **Native Manager WPK upgrades** | Keep `<agent-upgrade><enabled>yes</enabled>` and CA verification enabled. Never replace WPK with Ansible package upgrades for the Wazuh agent. Keep `wazuh_local_config_apt_protection_state: "unmanaged"` by default until WPK+APT compatibility is verified in the lab. |
| **Existing accounts & SSH isolation** | Never create new OS users or modify endpoint `sshd_config`. Keep SSH authentication isolated in `inventory/group_vars/all/authentication.yml` so temporary Lab CA certificates can be swapped to enterprise IAM certificates without touching any role or playbook. |
| **Repository-agnostic APT** | External tool roles must use existing endpoint APT repositories via native `ansible.builtin.apt`. Never hardcode Nexus URLs or modify `/etc/apt/sources.list*`. |
| **Never auto-remove shared packages/services** | Future tool roles must never automatically uninstall shared OS packages (e.g., `auditd`) or stop externally managed services (e.g., `docker.service`). |

---

## 4. Files & Settings That Must NEVER Be Overwritten or Exposed

### Protected Repository & Local Controller Files
- **`inventory/hosts.yml`:** Lab controllers (e.g., `fleet`) carry local, uncommitted inventory edits. **Never modify `inventory/hosts.yml` in feature branches** unless explicitly instructed.
- **`certs/` & `packages/wazuh/5.0.0/amd64/*.deb` & `packages/wazuh/5.0.0/verification/GPG-KEY-WAZUH`:** Excluded in `.gitignore`. Never commit enrollment tokens, SSH private keys, SSH certificates, CA keys, or vendor binaries.

### Protected Endpoint Files (4-File Wazuh 5.0.0 Identity)
Never overwrite, delete, print, or auto-repair these files in Ansible:
1. `/var/ossec/etc/client.keys`
2. `/var/ossec/etc/certs/root-ca.pem`
3. `/var/ossec/etc/certs/.anchor-committed`
4. `/var/ossec/etc/reenroll.secret`

If an endpoint has an `inconsistent_identity` state (partial, malformed, or symlinked identity files), **fail fast** and require manual investigation.

### Immutable Security Locks (`configurations/policy/wazuh-5.0-guardrails.yml`)
- `wazuh_modules.unmask_credentials=0` — **permanently locked** (hard failure if `1` or removal is attempted).
- `sca.remote_commands=0`, `wazuh_command.remote_commands=0`, `logcollector.remote_commands=0` — **enforced security defaults** (locked to `0`).
- `rootcheck.max_pid=32768` — keep at `32768` until performance benchmarking across all three target OSs is completed.
- **Banned Wazuh 4.x options:** `<client>`, `<client_buffer>`, `<disable-active-response>`, `notification_wait_*`, `cis-cat`, `open-scap`, `osquery`, `WAZUH_REGISTRATION_PASSWORD`, `/var/ossec/etc/authd.pass`.

---

## 5. Coding & Ansible Conventions

1. **No bare inline `if` in `ansible.builtin.assert.that`:**
   Ansible's `assert` module fails with `expected token 'end of statement block', got 'if'` on unquoted inline Jinja conditionals inside `that:`. Always precompute a boolean `set_fact` first and assert on that variable. (Enforced by unit tests in `tests/test_os_detection.py` and `tests/test_wazuh_local_config.py`.)
2. **OS version matching contract:**
   - **Debian:** match via `ansible_facts['distribution_major_version']` (`'13'`) so all Debian 13.x point releases (e.g., `13.8`) succeed.
   - **Ubuntu:** match exact `ansible_facts['distribution_version']` (`'24.04'`, `'26.04'`).
   - Reuse the role's `os_check.yml` pattern across all roles.
3. **Tagging discipline (Ansible OR semantics):**
   - Never design workflows that rely on `--tags component,action` (e.g., `--tags rustinel,update`) for exclusive execution — Ansible evaluates comma-separated tags with **OR** logic.
   - Use **component-specific operation tags** (e.g., `--tags rustinel_install`, `--tags rustinel_configure`, `--tags rustinel_update`) or independent playbooks.
4. **Endpoint Python scripts must be stdlib-only:**
   - Scripts executed on endpoints (`config_engine.py`, `validate_wazuh_agent.py`, `validate_wazuh_staged.py`, `wpk_ca_migration.py`, `apt_protection.py`, `verify_package_signature.py`, `parse_token_description.py`) MUST use only the Python 3 standard library (Python >= 3.9).
   - Controller-only scripts (`compile_plan.py`) may use `PyYAML` and `Jinja2` installed with Ansible.
5. **Secret handling:**
   - Never log decoded enrollment tokens, credentials, or SSH private keys. Use `no_log: true` on tasks handling credentials and `shred -u` temporary token files in `always:` blocks.
6. **Fail-closed validation & locking:**
   - Any change to `ossec.conf` or `local_internal_options.conf` must pass isolated staged validation (4 `-c` daemons + private mount-namespace `wazuh-modulesd -t`) before touching live files, run under the full-lifecycle transaction lease (`/var/lock/soc5-config-engine.lock`), and release the lease in `always:`.

---

## 6. How to Implement New Features Safely

1. **Branch from `main`:** Create a focused feature branch (`feat/<name>`, `fix/<name>`, or `docs/<name>`). Never commit directly to `main`.
2. **Preserve single-tree modularity:**
   - Local Wazuh XML/CONF changes: add native files under `configurations/{common,ubuntu24,ubuntu26,debian13,groups,hosts}/` and, only if a new native section is approved, extend `compile_plan.py` + `wazuh-5.0-guardrails.yml`.
   - Future external tools (Slice 5 — e.g., `tool_auditd`, `tool_docker_dependencies`, `tool_yara`, `tool_clamav`, `tool_rustinel`): implement as small, independent native Ansible roles under `roles/tool_<name>/` invoked from `playbooks/tools.yml`. Do not force an identical internal sub-layout across heterogeneous tools.
   - Future custom scripts: independent native Ansible roles under `roles/script_<name>/` invoked from `playbooks/scripts.yml`.
   - Keep **Rustinel** in the planned external tools alongside official Wazuh 5.0.0 Sigma and CTI/IOC detection (never replacing Wazuh detection pipelines).
3. **Never break Slices 1–4:** Keep `precheck.yml`, `install.yml`, `configure.yml`, and `validate.yml` independently executable and idempotent.

---

## 7. Required Regression Tests & Verification Honesty

Before pushing any feature or fix branch, run **all** Controller-local checks (see [docs/TESTING.md](docs/TESTING.md)):

```bash
python3 -m unittest discover -s tests -v
for pb in playbooks/precheck.yml playbooks/install.yml playbooks/configure.yml playbooks/validate.yml; do
  ansible-playbook --syntax-check "$pb"
done
for it in tests/integration/test_*.yml; do
  ansible-playbook -i tests/integration/inventory.yml "$it"
done
```

**Mandatory reporting honesty rule:**
- Always distinguish **automated dev-VM / mocked fixture tests** from **real live lab endpoint verification** (Ubuntu 24.04, Ubuntu 26.04, Debian 13).
- Never claim a change is live-verified based solely on unit tests, syntax checks, or mocked integration tests.
- Never merge a feature branch into `main` until the user has executed live lab verification and explicitly approved acceptance.

---

## 8. Git Branching & Acceptance Workflow

1. Create a dedicated feature branch from up-to-date `main`.
2. Implement the scoped change + unit tests + Ansible integration tests + documentation updates.
3. Run the full offline regression suite and confirm zero stray `.retry` or temporary files.
4. Commit with a clear conventional message and push the feature branch to `origin`.
5. Provide the exact commit SHA, changed files, automated test results, known limitations, and exact live lab verification commands.
6. **Wait for explicit user acceptance** after live lab testing.
7. Only after approval: verify local/remote HEAD match, merge with `--no-ff` into `main`, push `origin/main`, and delete the merged feature branch.

---

## 9. Related Documentation

- [README.md](README.md) — Project overview, system responsibilities, structure, and quickstart
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System architecture, Mermaid diagrams, and design decisions
- [docs/CONFIGURATION-OWNERSHIP.md](docs/CONFIGURATION-OWNERSHIP.md) — Wazuh Manager vs. Ansible ownership matrix and banned 4.x options
- [docs/DECLARATIVE-CONFIG-ENGINE.md](docs/DECLARATIVE-CONFIG-ENGINE.md) — Configuration engine internals, native XML/CONF adapters, and safety guarantees
- [docs/PROJECT-ROADMAP.md](docs/PROJECT-ROADMAP.md) — Slice-by-slice status, completed/pending/deferred items, and open decisions
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — Day-to-day operator runbook, targeting, rollback, and troubleshooting
- [docs/TESTING.md](docs/TESTING.md) — Unit tests, Ansible integration suites, and live lab acceptance procedures
