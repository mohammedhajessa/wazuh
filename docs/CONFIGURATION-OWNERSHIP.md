# SOC5-ANSIBLE — Wazuh 5.0.0 Configuration Ownership Matrix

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
| **`<agent>`** *(excluding `<batch>`)* | **No** (Manager rejects other `<agent>` elements with `Invalid element in the configuration`) | Local only | **Enrollment** (connection/TLS) + **Ansible `wazuh_local_config`** (approved local flags) | Scoped edits only (`<config-profile>`, `<stats_report>`, `<config_report>`, `<auto_restart>`, `<notify_time>`) | Pending org approval | Replaces 4.x `<client>`. Omit `<ssl><certificate_authorities>` so Manager CA updates propagate automatically to `etc/certs/root-ca.pem`. Leave `WAZUH_SSL_VERIFICATION` unset on fresh token install (setting `full`/`certificate` fails agent start). `<disable-active-response>` is deprecated and ignored on Linux. |
| **`<agent><batch>`** | **Yes** *(only `<agent>` child allowed centrally)* | Single-value override (`size`, `interval`) | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** | Manager policy | Replaces 4.x `<client_buffer>` (ignored in 5.0). Default: `size=1M`, `interval=10s`, in-memory cap `4× size`. |
| **`<client>`** | **No** | 4.x fallback only | **Banned in 5.0.0** | **Do not use** | Locked rule | Replaced by `<agent>`. |
| **`<agent-info>`** | **Yes** | **Full-section reset** (omitted sub-options reset to defaults) | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** | Manager policy | Defaults: `interval=60`, `integrity_interval=86400`. |
| **`<agent-upgrade>`** | **No** (**silently ignored** in `agent.conf` without warning) | Local only | **Official DEB default** (Ansible `wazuh_local_config` only if overriding) | Keep default unless org changes `<enabled>` / `<ca_store>` | Pending org approval | Controls native Manager WPK upgrades (`<enabled>yes</enabled>`, `etc/wpk_root.pem`). 4.x `notification_wait_*` options are deprecated. |
| **`<active-response>`** | **No** (**silently ignored** in `agent.conf` without warning) | Local only | **Ansible `wazuh_local_config`** (`<disabled>`, `<repeated_offenders>`) + **Indexer** (Alerting monitors) | Manage local `<disabled>` posture per device class; future tool roles deploy scripts to `/var/ossec/active-response/bin/` | **Pending org approval** + **Lab verify `block-ip` on ufw/nftables** | Enabled by default in official DEB. Must set `<disabled>yes</disabled>` locally where AR is not approved. Default Linux scripts: `block-ip`, `disable-account`. Manager cannot push binary scripts via `shared/`. |
| **`<anti_tampering>`** | **Yes** | Single-value override (`agent.conf` wins over local) | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** (check locally via `wazuh-agentd --uninstall-check`) | Deferred until recovery & WPK proven | Requires `55000/TCP` Manager API authentication for authorized uninstall. |
| **`<logging>`** | **No** | Local only | **Official DEB default** (`plain`) or **Ansible `wazuh_local_config`** | Touch only if `plain,json` approved | Pending org approval | Controls `/var/ossec/logs/ossec.log` / `ossec.json` format. Debug verbosity lives in `local_internal_options.conf`. |
| **`<labels>`** | **No** (ignored with warning in `agent.conf`) | Local only | **Ansible `wazuh_local_config`** *(optional)* | Touch only if static local labels are required | Pending org approval | Never use mutable labels for security authorization. |
| **`<syscheck>` (FIM)** | **Yes** | Single-value overrides; **repeatable `<directories>` and `<ignore>` append/stack** across `ossec.conf` + all groups | **Wazuh Manager** (`agent.conf`) | **Do not duplicate paths in Ansible** (Phase 2 `auditd` role only if `audit` provider chosen) | **Lab verify native `ebpf` who-data `(6048)`** | Leave official DEB default `ossec.conf` `<syscheck>` untouched so Manager baselines do not create duplicate watches. Native `<whodata><provider>ebpf</provider></whodata>` requires no `auditd` (15-char process-name limit). |
| **`<wodle name="syscollector">`** | **Yes** | Single-value override | **Wazuh Manager** (`agent.conf`) | **Do not touch in Ansible** | Manager policy | Enabled by default; feeds central **Vulnerability Detection**. **Warning:** disabling Syscollector or `<packages>` purges inventory and vulnerabilities from Indexer. |
| **`<sca>`** | **Yes** | Single-value override; **repeatable `<policy>` appends** | **Wazuh Manager** (`agent.conf` + `shared/*.yml`); **Ansible** only if `sca.remote_commands=1` approved | Stock CIS policies auto-install in DEB; no local policy copy needed | Pending org approval for remote commands | Official DEB ships `cis_ubuntu24-04` (v1.0.0), `cis_ubuntu26-04` (v1.0.0), `cis_debian13` (v1.1.0). |
| **`<rootcheck>`** | **Yes** | Single-value override; `<ignore>` appends | **Wazuh Manager** (`agent.conf`) + **Ansible `wazuh_local_config`** for `rootcheck.max_pid` | Set `rootcheck.max_pid=4194304` in `local_internal_options.conf` | **Strongly recommended (5.0.0 doc requirement)** — pending org approval | Anomaly-only in 5.0 (no trojan signatures). Default `max_pid=32768` misses high PIDs on Ubuntu 24/26 & Debian 13. |
| **`<localfile>`** | **Yes** | **Repeatable blocks append**, EXCEPT filtered **`journald`** overrides unfiltered local default | **Wazuh Manager** (`agent.conf`) | **Do not duplicate log paths in Ansible** (only manage `logcollector.remote_commands` if approved) | Manager policy | Official DEB adds `dpkg.log`, `apt/history.log`, `audit.log` only if present at install time. One invalid `multi-line-regex` block causes the agent to reject the **entire** `agent.conf` (always gate on Manager with `verify-agent-conf -f`). |
| **`<socket>`** | **Yes** *(gated by `logcollector.remote_commands=1`)* | Ignored unless local opt-in enabled | **Not needed in Phase 1** | None | Not in scope | Only relevant for external Unix/UDP/TCP socket forwarding. |
| **`<wodle name="command">`** | **Yes** *(gated by `wazuh_command.remote_commands=1`)* | Ignored unless local opt-in enabled | **Wazuh Manager** (`agent.conf`) + **Ansible** local opt-in | Keep disabled (`0`) unless explicitly approved | Pending org approval | Wazuh 5.0 removed legacy default `netstat` / `last` commands. |
| **`<wodle name="docker-listener">`** | **Yes** | Single-value override | **Phase 2** (Manager `cap-docker` + Ansible Docker tool role on Docker hosts only) | Deferred to Phase 2 (`tools.yml`) | Deferred (Phase 2) | Ubuntu 24/26 & Debian 13 enforce PEP 668 -> requires offline venv + `dpkg` trigger protecting `DockerListener` shebang across WPK upgrades. |
| **Cloud modules** (`aws-s3`, `azure-logs`, `gcp-*`, `github`, `ms-graph`, `office365`) | Yes | N/A | **Out of scope** | None | Out of scope | Requires internet/cloud APIs; excluded for offline endpoints. |

---

## 2. Local Internal Options (`/var/ossec/etc/local_internal_options.conf`)

`/var/ossec/etc/local_internal_options.conf` is **100% endpoint-local** (cannot be managed via `agent.conf`) and takes effect only on `wazuh-agent` restart. Ansible must manage only explicitly approved keys (e.g., via `lineinfile` / delimited block), preserving unmanaged temporary troubleshooting keys or reporting them as drift.

| Key | Wazuh 5.0.0 Default | Candidate SOC5 Value | Owner | Status | Rationale |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `rootcheck.max_pid` | `32768` | `4194304` | Ansible `wazuh_local_config` | Pending org approval *(5.0 doc guidance)* | Matches 64-bit Linux `kernel.pid_max` on Ubuntu 24.04/26.04 and Debian 13 so hidden high-PID processes are scanned. |
| `sca.remote_commands` | `0` | `0` | Ansible `wazuh_local_config` | Pending org approval | Security boundary: blocks centrally pushed custom SCA policies from running shell commands unless opted in. Stock local CIS policies do not require `1`. |
| `wazuh_command.remote_commands` | `0` | `0` | Ansible `wazuh_local_config` | Pending org approval | Security boundary: blocks centrally pushed `<wodle name="command">` executions unless opted in. |
| `logcollector.remote_commands` | `0` | `0` | Ansible `wazuh_local_config` | Pending org approval | Security boundary: blocks centrally pushed `<localfile>` command/socket blocks unless opted in. |
| `wazuh_modules.unmask_credentials` | `0` | `0` | Locked default | Locked rule | Prevents credentials from appearing unmasked in `<config_report>`. |
| `*.debug` (`agent.debug`, etc.) | `0` | Unmanaged (`0` baseline) | Ops troubleshooting | Do not leave enabled in prod | Flag non-zero values during drift/validation checks without blindly deleting active ops debug sessions. |

---

## 3. Protected Out-of-Band & Non-Negotiable Files

Ansible configuration tasks must **never** overwrite, delete, or commit these files:

| Path | Owner | Rule |
| :--- | :--- | :--- |
| `/var/ossec/etc/client.keys` | Wazuh Enrollment | Preserved across all maintenance; non-empty required. |
| `/var/ossec/etc/certs/root-ca.pem` | Wazuh Enrollment / Manager CA sync | Preserved; must contain valid PEM certificate. |
| `/var/ossec/etc/certs/.anchor-committed` | Wazuh Enrollment | Must stay paired with `root-ca.pem` (marker without anchor causes fatal error `4125`). |
| `/var/ossec/etc/reenroll.secret` | Wazuh Enrollment | Preserved; expected mode `0640` (new in 5.0.0). |
| `/etc/apt/preferences.d/*wazuh*` *(if approved)* | Ansible `wazuh_local_config` | Coordinates OS APT upgrades with Manager-owned native WPK upgrades (must be tested in lab before adoption). |

---

## 4. Target OS Compatibility & Lab Verification Items

| Capability | Ubuntu 24.04 LTS | Ubuntu 26.04 LTS | Debian 13 (Trixie) | Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| Official `wazuh-agent` 5.0.0 DEB | Supported | Supported | Supported | Verify offline deps + `_gpgbuilder` signature in lab |
| Stock CIS SCA policy | `cis_ubuntu24-04` v1.0.0 | `cis_ubuntu26-04` v1.0.0 | `cis_debian13` v1.1.0 | Verify auto-activation in lab |
| Vulnerability Detection (central CTI) | Officially listed | **Not yet listed in 5.0.0 VD matrix** | Officially listed | **Must verify Ubuntu 26.04 CTI coverage in lab** |
| Native FIM eBPF who-data | Kernel >= 5.8 + BTF | Kernel >= 5.8 + BTF | Kernel >= 5.8 + BTF | **Verify `(6048)` healthcheck on all 3 OSes** |
| Default `block-ip` Active Response | `ufw` / `nftables` default | `ufw` / `nftables` default | `nftables` default | **Verify fallback behavior in lab** |
| Config validators (`-c <staged> -t`) | Test `wazuh-agentd` + component daemons | Test on `192.168.123.166` | Test on Debian 13 | **Verify valid + invalid staged configs before coding `wazuh_local_config`** |

---

## 5. Phase 2 External Tools (Deferred — Modular Roles Under `playbooks/tools.yml`)

External tools are **not** implemented during initial Phase 1 core rollout. When approved, each gets an independent Ansible role using existing Nexus APT sources, paired with Manager-side central configuration:

- **Auditd (`roles/tool_auditd/`):** Installs `auditd` from Nexus, manages `/etc/audit/rules.d/` coordinated with FIM who-data (avoid premature `-e 2` lock), pairs with Manager `cap-auditd` `<localfile>` for `/var/log/audit/audit.log`.
- **YARA (`roles/tool_yara/`):** Installs `yara` from Nexus, deploys rules & active-response script to `/var/ossec/active-response/bin/` (`0750`), requires approved local `<active-response>` enabled + Manager FIM exclusions + Indexer Alerting monitor.
- **ClamAV (`roles/tool_clamav/`):** Installs `clamav` from Nexus, configures internal offline signature updates, requires Manager FIM exclusions on `/var/lib/clamav` & quarantine paths **before** activation.
- **Docker Listener (`roles/tool_docker/`):** Docker hosts only — offline PEP 668 Python venv + `dpkg` file trigger preserving `/var/ossec/wodles/docker/DockerListener` shebang across Manager WPK upgrades.

---

## 6. Deprecated Wazuh 4.x Options Banned from SOC5

Never introduce any of these into Ansible templates or Manager `agent.conf`:
- `<client>`, `<client_buffer>`, `<protocol>`, `<max_retries>`, `<retry_interval>`, `<time-reconnect>`, `<ip_update_interval>`, `<force_reconnect_interval>`, `<crypto_method>`, `<local_ip>`
- `WAZUH_REGISTRATION_PASSWORD` / `/var/ossec/etc/authd.pass`
- `<agent><disable-active-response>` (ignored on Linux; use `<active-response><disabled>yes</disabled></active-response>`)
- `<agent-upgrade>` `notification_wait_*` options
- Removed modules: `cis-cat`, `open-scap`, `osquery`
- Legacy 4.x XML `decoders/` and `rules/` files (Wazuh 5.0 uses WCS YAML integrations in Engine + Sigma-like rules in Indexer Security Analytics)
