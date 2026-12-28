# SOC5-ANSIBLE — Wazuh 5.0.0 Configuration Ownership Matrix

> **Related Documents:** [README.md](../README.md) · [AGENTS.md](../AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [DECLARATIVE-CONFIG-ENGINE.md](DECLARATIVE-CONFIG-ENGINE.md) · [PROJECT-ROADMAP.md](PROJECT-ROADMAP.md) · [OPERATIONS.md](OPERATIONS.md) · [TESTING.md](TESTING.md)
>
> **Purpose:** Establish strict, non-overlapping configuration ownership between **Wazuh Manager** (`agent.conf`, central Engine/Indexer) and **Ansible** (`roles/wazuh_local_config/`, feature/tool roles) **before** implementing any Wazuh-specific configuration tasks.
>
> **Verification Baseline:** Official **Wazuh 5.0.0 GA** documentation (`https://documentation.wazuh.com/current/`, released 15 December 2026) and `wazuh/wazuh-ansible@v5.0.0`.
>
> **Approval Discipline:** Every technical behavior below is verified against official Wazuh 5.0.0 documentation; specific target values remain marked as **Pending org approval** or **Lab verify** until explicitly signed off for Staging/Production.

---

## Core Ownership Rule

1. **Manager-first:** Whenever Wazuh 5.0.0 supports managing a setting centrally via `agent.conf`, **Wazuh Manager is the sole owner**. Ansible must **never** manage or duplicate that setting in `/var/ossec/etc/ossec.conf`.
2. **Scoped local edits only:** For local-only settings owned by Ansible, `roles/wazuh_local_config/` must apply scoped, backed-up changes — **never** overwrite the entire `/var/ossec/etc/ossec.conf` shipped by the official DEB.
3. **Protected identity & upgrades:** Agent registration identity (4 files) and post-enrollment group membership remain owned by Wazuh; native agent version upgrades remain owned by Wazuh Manager (offline WPK workflow).

---

## 1. `ossec.conf` vs. Central `agent.conf` Section Ownership

| `ossec.conf` Section | Supported in `agent.conf` (5.0.0)? | Merge / Precedence Rule | Authoritative Owner | Ansible Role Scope | Approval / Lab Status | Wazuh 5.0.0 Verified Behavior & Pitfalls |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`<agent>`** *(excluding `<batch>`)* | **No** (Manager rejects other `<agent>` elements with `Invalid element in the configuration`) | Local only | **Enrollment** (connection/TLS) + **Ansible `wazuh_local_config`** (opt-in local flags) | Opt-in scoped edits only (`<config-profile>`, `<stats_report>`, `<config_report>`, `<auto_restart>`, `<notify_time>`); `unmanaged` by default | **Approved (opt-in)** | Replaces 4.x `<client>`. Omit `<ssl><certificate_authorities>` so Manager CA updates propagate automatically to `etc/certs/root-ca.pem`. Leave `WAZUH_SSL_VERIFICATION` unset on fresh token install (setting `full`/`certificate` fails agent start). `<disable-active-response>` is deprecated and ignored on Linux. |
| **`<agent><batch>`** | **Yes** *(only `<agent>` child allowed centrally)* | Single-value override (`size`, `interval`) | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** | Manager policy | Replaces 4.x `<client_buffer>` (ignored in 5.0). Default: `size=1M`, `interval=10s`, in-memory cap `4× size`. |
| **`<client>`** | **No** | 4.x fallback only | **Banned in 5.0.0** | **Do not use** | Locked rule | Replaced by `<agent>`. |
| **`<agent-info>`** | **Yes** | **Full-section reset** (omitted sub-options reset to defaults) | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** | Manager policy | Defaults: `interval=60`, `integrity_interval=86400`. |
| **`<agent-upgrade>`** | **No** (**silently ignored** in `agent.conf` without warning) | Local only | **Ansible `wazuh_local_config`** (enforces enabled + CA verification + legacy CA migration) | Keep `<enabled>yes</enabled>` and `<ca_verification><enabled>yes</enabled>` (`etc/wpk_root.pem` default or preserved custom `<ca_store>`); migrate legacy CA tags from `<active-response>` | **Live verified (Slice 4 & Step 2)** | Controls native Manager WPK upgrades (`<enabled>yes</enabled>`, `etc/wpk_root.pem`). 4.x `notification_wait_*` options are deprecated and stripped if present. |
| **`<active-response>`** | **No** (**silently ignored** in `agent.conf` without warning) | Local only | **Ansible `wazuh_local_config`** (`<disabled>`, `<repeated_offenders>`) + **Indexer** (Alerting monitors) | Enforces `<disabled>yes</disabled>` by default; strips/migrates legacy WPK `<ca_store>`/`<ca_verification>` to `<agent-upgrade>`; future tool roles deploy scripts to `/var/ossec/active-response/bin/` | **Live verified (disabled by default)** + **Lab verify `block-ip` before any future enablement** | Enabled by default in official DEB. Must set `<disabled>yes</disabled>` locally where AR is not approved. Default Linux scripts: `block-ip`, `disable-account`. Manager cannot push binary scripts via `shared/`. |
| **`<anti_tampering>`** | **Yes** | Single-value override (`agent.conf` wins over local) | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** (check locally via `wazuh-agentd --uninstall-check`) | Deferred until recovery & WPK proven | Requires `55000/TCP` Manager API authentication for authorized uninstall. |
| **`<logging>`** | **No** | Local only | **Official DEB default** (`plain`) or **Ansible `wazuh_local_config`** *(opt-in)* | `unmanaged` by default; supports add/update/remove when explicitly enabled | **Live verified (Step 1)** | Controls `/var/ossec/logs/ossec.log` / `ossec.json` format. Debug verbosity lives in `local_internal_options.conf`. |
| **`<labels>`** | **No** (ignored with warning in `agent.conf`) | Local only | **Ansible `wazuh_local_config`** *(opt-in)* | `unmanaged` by default; supports add/update via `labels.xml` (explicit removal deferred for ownership safety) | **Live verified (Step 2)** | Never use mutable labels for security authorization. |
| **`<syscheck>` (FIM)** | **Yes** | Single-value overrides; **repeatable `<directories>` and `<ignore>` append/stack** across `ossec.conf` + all groups | **Wazuh Manager** (`agent.conf`) | **Do not duplicate paths in Ansible** (Slice 5 `tool_auditd` role only if `audit` provider chosen) | **Ubuntu 26.04 eBPF `(6048)` verified; verify Ubuntu 24 & Debian 13** | Leave official DEB default `ossec.conf` `<syscheck>` untouched so Manager baselines do not create duplicate watches. Native `<whodata><provider>ebpf</provider></whodata>` requires no `auditd` (15-char process-name limit). |
| **`<wodle name="syscollector">`** | **Yes** | Single-value override | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** (rejected by `compile_plan.py`) | Manager policy | Enabled by default; feeds central **Vulnerability Detection**. **Warning:** disabling Syscollector or `<packages>` purges inventory and vulnerabilities from Indexer. |
| **`<sca>`** | **Yes** | Single-value override; **repeatable `<policy>` appends** | **Wazuh Manager** (`agent.conf` + `shared/*.yml`); **Ansible** enforces `sca.remote_commands=0` | Stock CIS policies auto-install in DEB; optional future `wazuh_local_sca` for custom local command policies | **Approved (`sca.remote_commands=0`)** | Official DEB ships `cis_ubuntu24-04` (v1.0.0), `cis_ubuntu26-04` (v1.0.0), `cis_debian13` (v1.1.0). |
| **`<rootcheck>`** | **Yes** | Single-value override; `<ignore>` appends | **Wazuh Manager** (`agent.conf`) + **Ansible `wazuh_local_config`** for `rootcheck.max_pid` | Keeps `rootcheck.max_pid=32768` in `local_internal_options.conf` until performance benchmarking is completed | **Approved (`32768` pending benchmark)** | Anomaly-only in 5.0 (no trojan signatures). Raising `max_pid` toward `4194304` is deferred until endpoint CPU/scan-time benchmarking is completed. |
| **`<localfile>`** | **Yes** *(commands gated by `logcollector.remote_commands=1`)* | **Repeatable blocks append**, EXCEPT filtered **`journald`** overrides unfiltered local default | **Wazuh Manager** (`agent.conf`) for central logs + **Ansible `localfile/<name>`** *(opt-in managed XML blocks for local exceptions/commands)* | Enforces `logcollector.remote_commands=0`; supports opt-in multi-instance `localfile/<name>.xml` via `<!-- BEGIN/END SOC5 MANAGED -->` without touching unmanaged/stock `<localfile>` blocks | **Live verified (Step 3)** | Official DEB adds `dpkg.log`, `apt/history.log`, `audit.log` only if present at install time. One invalid `multi-line-regex` block causes the agent to reject the **entire** `agent.conf` (always gate on Manager with `verify-agent-conf -f`). |
| **`<socket>`** | **Yes** *(gated by `logcollector.remote_commands=1`)* | Ignored centrally unless local opt-in enabled | **Ansible `socket/<name>`** *(opt-in managed XML blocks)* | Supports opt-in multi-instance `socket/<name>.xml` via `<!-- BEGIN/END SOC5 MANAGED -->` without touching unmanaged `<socket>` blocks | **Live verified (Step 3)** | Relevant for local Unix/UDP/TCP socket forwarding while `logcollector.remote_commands=0` stays locked. |
| **`<wodle name="command">`** | **Yes** *(gated by `wazuh_command.remote_commands=1`)* | Ignored centrally unless local opt-in enabled | **Ansible `wodle/<name>`** *(opt-in managed XML blocks)* + enforces `wazuh_command.remote_commands=0` | Enforces disabled (`0`) in `local_internal_options.conf`; supports opt-in multi-instance `wodle/<name>.xml` via `<!-- BEGIN/END SOC5 MANAGED -->` | **Live verified (Step 3)** | Wazuh 5.0 removed legacy default `netstat` / `last` commands. |
| **`<wodle name="docker-listener">`** | **Yes** | Single-value override | **Slice 5** (Manager or opt-in `wodle/<name>` + Ansible `tool_docker_dependencies` on Docker hosts only) | Deferred to Slice 5 (`playbooks/tools.yml`) | Deferred (Slice 5) | Ubuntu 24/26 & Debian 13 enforce PEP 668 -> requires `python3-docker` or offline venv + `dpkg` trigger protecting `DockerListener` shebang across WPK upgrades. |
| **Cloud modules** (`aws-s3`, `azure-logs`, `gcp-*`, `github`, `ms-graph`, `office365`) | Yes | N/A | **Out of scope** | None | Out of scope | Requires internet/cloud APIs; excluded for offline endpoints. |

---

## 2. Local Internal Options (`/var/ossec/etc/local_internal_options.conf`)

`/var/ossec/etc/local_internal_options.conf` is **100% endpoint-local** (cannot be managed via `agent.conf`) and takes effect only on `wazuh-agent` restart. `roles/wazuh_local_config` manages approved keys inside a delimited `# BEGIN/END SOC5 MANAGED: SOC5-LOCAL-INTERNAL-OPTIONS-BASELINE` block while preserving operator comments and unmanaged troubleshooting keys (such as `*.debug`).

| Key | Wazuh 5.0.0 Default | Approved SOC5 Value | Owner | Status | Rationale |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `rootcheck.max_pid` | `32768` | `32768` | Ansible `wazuh_local_config` | **Approved (Slice 4)** — benchmark before raising | Kept at `32768` until CPU/scan-time performance benchmarking is completed across Ubuntu 24.04/26.04 and Debian 13. |
| `sca.remote_commands` | `0` | `0` | Ansible `wazuh_local_config` | **Approved (enforced)** | Security boundary: blocks centrally pushed custom SCA policies from running shell commands unless explicitly opted in. Stock local CIS policies do not require `1`. |
| `wazuh_command.remote_commands` | `0` | `0` | Ansible `wazuh_local_config` | **Approved (enforced)** | Security boundary: blocks centrally pushed `<wodle name="command">` executions unless explicitly opted in. |
| `logcollector.remote_commands` | `0` | `0` | Ansible `wazuh_local_config` | **Approved (enforced)** | Security boundary: blocks centrally pushed `<localfile>` command/socket blocks unless explicitly opted in. |
| `wazuh_modules.unmask_credentials` | `0` | `0` | Locked default | **Locked rule (hard-enforced)** | Prevents credentials from appearing unmasked in `<config_report>`; role hard-fails if `1` or removal is attempted. |
| `*.debug` (`agent.debug`, etc.) | `0` | Unmanaged (`0` baseline) | Ops troubleshooting | Preserved & audited | Preserved outside the SOC5 block so active ops debug sessions are not blindly deleted; flagged in Layer 4 drift validation. |

---

## 3. Protected Out-of-Band & Non-Negotiable Files

Ansible configuration tasks must **never** overwrite, delete, or commit these files:

| Path | Owner | Rule |
| :--- | :--- | :--- |
| `/var/ossec/etc/client.keys` | Wazuh Enrollment | Preserved across all maintenance; non-empty required. |
| `/var/ossec/etc/certs/root-ca.pem` | Wazuh Enrollment / Manager CA sync | Preserved; must contain valid PEM certificate. |
| `/var/ossec/etc/certs/.anchor-committed` | Wazuh Enrollment | Must stay paired with `root-ca.pem` (marker without anchor causes fatal error `4125`). |
| `/var/ossec/etc/reenroll.secret` | Wazuh Enrollment | Preserved; expected mode `0640` (new in 5.0.0). |
| `/etc/apt/preferences.d/99-soc5-wazuh-agent` *(opt-in)* | Ansible `wazuh_local_config` (`apt_protection.py`) | **Outstanding requirement: WPK compatibility testing.** Kept `unmanaged` by default; supports standalone `wazuh_local_config_apt_only=true` (`present`/`absent`) with zero unrelated config changes and zero `wazuh-agent` restart. |

---

## 4. Target OS Compatibility & Lab Verification Items

| Capability | Ubuntu 24.04 LTS | Ubuntu 26.04 LTS | Debian 13 (Trixie) | Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| Official `wazuh-agent` 5.0.0 DEB | Supported | Supported | Supported | **Lab verified** (install + `_gpgbuilder` signature + enrollment passed on all 3 OSs) |
| Stock CIS SCA policy | `cis_ubuntu24-04` v1.0.0 | `cis_ubuntu26-04` v1.0.0 | `cis_debian13` v1.1.0 | **Lab verified** (auto-activated & validated on all 3 OSs in Slice 3) |
| Vulnerability Detection (central CTI) | Officially listed | **Not yet listed in 5.0.0 VD matrix** | Officially listed | **Must verify Ubuntu 26.04 CTI coverage in lab** |
| Native FIM eBPF who-data | Kernel >= 5.8 + BTF | Kernel >= 5.8 + BTF | Kernel >= 5.8 + BTF | **Ubuntu 26.04 verified; verify `(6048)` healthcheck on Ubuntu 24 & Debian 13** |
| Default `block-ip` Active Response | `ufw` / `nftables` default | `ufw` / `nftables` default | `nftables` default | Disabled by default in Slice 4; verify before any future enablement |
| Config validators (isolated staged `-t`) | 4 `-c` daemons + `unshare -m` `modulesd -t` | 4 `-c` daemons + `unshare -m` `modulesd -t` | 4 `-c` daemons + `unshare -m` `modulesd -t` | **Lab verified on all 3 OSs** (`validate_wazuh_staged.py` isolated staged validation + Slice 4 / Steps 1–3 passed; WPK + APT-pin compatibility testing remains outstanding) |

---

## 5. Planned External Tools & Custom Scripts (Native Ansible Roles — Not Yet Implemented)

External tools and custom scripts are **not** implemented during core rollout. When approved, each gets a small, independent native Ansible role using built-in modules (`apt`, `copy`, `template`, `file`, `systemd`) and existing endpoint APT repositories (without repository-specific enforcement or modifying `/etc/apt/sources.list*`):

- **Safety & Tagging Rules:**
  - Never automatically remove shared OS packages (e.g., `auditd`) or stop externally managed services (e.g., `docker.service`).
  - Use **component-specific operation tags** (e.g., `--tags rustinel_install`, `--tags rustinel_configure`, `--tags rustinel_update`) or independent playbooks — never combined tags like `--tags rustinel,update`, because Ansible tag selection uses **OR** semantics.
- **Planned External Tools (`playbooks/tools.yml`):**
  - **Auditd (`roles/tool_auditd/`):** Installs `auditd` from existing endpoint APT, manages `/etc/audit/rules.d/` coordinated with FIM who-data (avoid premature `-e 2` lock), pairs with Manager `<localfile>` for `/var/log/audit/audit.log`.
  - **Docker Listener (`roles/tool_docker_dependencies/`):** Docker hosts only — installs `python3-docker` (or offline PEP 668 venv if `docker`/`urllib3` compatibility requires it) without installing or controlling host `docker.service`.
  - **YARA (`roles/tool_yara/`):** Installs `yara`, deploys rules and Active Response script to `/var/ossec/active-response/bin/` (`0750`), requires approved local `<active-response>` enabled + Manager FIM exclusions + Indexer Alerting monitor.
  - **ClamAV (`roles/tool_clamav/`):** Installs `clamav`, configures offline signature updates, requires Manager FIM exclusions on `/var/lib/clamav` & quarantine paths before activation.
  - **Rustinel (`roles/tool_rustinel/`):** Preserved in the approved external tools roadmap as an independent endpoint tool **alongside official Wazuh 5.0.0 Sigma and CTI/IOC detection**, without replacing or duplicating Wazuh Manager/Indexer detection pipelines.

---

## 6. Endpoint-Local Configuration Coverage & Remaining Gaps

- **Implemented in Native Step 3 (`79425c8`) via ownership-safe `xml_managed_block` markers (`<!-- BEGIN/END SOC5 MANAGED: <section>/<name> -->`):**
  1. **Local `<localfile>` blocks (`localfile/<name>.xml`)** — including local command/full_command and file log collectors while `logcollector.remote_commands=0` stays locked.
  2. **Local `<wodle>` blocks (`wodle/<name>.xml`)** — including local `<wodle name="command">` and `<wodle name="docker-listener">` while `wazuh_command.remote_commands=0` stays locked (banned 4.x wodles and `syscollector` remain rejected).
  3. **Local `<socket>` blocks (`socket/<name>.xml`)** — local Unix/UDP/TCP socket definitions while `logcollector.remote_commands=0` stays locked.

- **Remaining Documented Local-Only Items (Not Yet Implemented — Planned in Slice 5):**
  1. **Local custom SCA policy files (`/var/ossec/ruleset/sca/soc5_*.yml`):** required if custom SCA command checks (`c:...`) must run while `sca.remote_commands=0` stays locked; deploy via native `ansible.builtin.copy` (`0640 root:wazuh`) in `roles/wazuh_local_sca/` after verifying WPK upgrade retention.
  2. **Custom Active Response executables (`/var/ossec/active-response/bin/`):** Wazuh Manager cannot distribute executable binaries/scripts via `shared/`; deploy via native `ansible.builtin.copy` (`0750 root:wazuh`) in `roles/wazuh_active_response_bin/` or the specific tool role that requires them.
  3. **Custom WPK CA `.pem` file distribution & optional `wazuh-agent.service.d/` systemd drop-ins:** deploy via native `ansible.builtin.copy` (+ `systemd` daemon-reload) only if required.

---

## 7. Deprecated Wazuh 4.x Options Banned from SOC5

Never introduce any of these into Ansible templates or Manager `agent.conf`:
- `<client>`, `<client_buffer>`, `<protocol>`, `<max_retries>`, `<retry_interval>`, `<time-reconnect>`, `<ip_update_interval>`, `<force_reconnect_interval>`, `<crypto_method>`, `<local_ip>`
- `WAZUH_REGISTRATION_PASSWORD` / `/var/ossec/etc/authd.pass`
- `<agent><disable-active-response>` (ignored on Linux; use `<active-response><disabled>yes</disabled></active-response>`)
- `<agent-upgrade>` `notification_wait_*` options
- Removed modules: `cis-cat`, `open-scap`, `osquery`
- Legacy 4.x XML `decoders/` and `rules/` files (Wazuh 5.0 uses WCS YAML integrations in Engine + Sigma-like rules in Indexer Security Analytics)
