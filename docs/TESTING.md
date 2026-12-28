# SOC5-ANSIBLE — Testing & Verification Guide

> **Related Documents:** [README.md](../README.md) · [AGENTS.md](../AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [CONFIGURATION-OWNERSHIP.md](CONFIGURATION-OWNERSHIP.md) · [DECLARATIVE-CONFIG-ENGINE.md](DECLARATIVE-CONFIG-ENGINE.md) · [PROJECT-ROADMAP.md](PROJECT-ROADMAP.md) · [OPERATIONS.md](OPERATIONS.md)

---

## 1. Mandatory Distinction: Automated Dev-VM Tests vs. Real Endpoint Verification

SOC5-ANSIBLE enforces a strict reporting boundary between two testing tiers:

1. **Automated Controller / Dev-VM Tests (Mocked Fixtures):** Run offline with Python `unittest` and real `ansible-playbook` against temporary mock Wazuh 5.0.0 directory trees (including realistic `#ifdef CLIENT` `wazuh-modulesd` stubs that reject `-c`). These prove code logic, schema validation, ownership guardrails, overlap detection, idempotency, and simulated rollback mechanics — **they do NOT prove live OS kernel, systemd, APT, or Wazuh Manager behavior**.
2. **Real Live Lab Endpoint Verification:** Executed from the lab Ansible Controller against live Ubuntu Server 24.04 LTS, Ubuntu Server 26.04 LTS, and Debian 13.x endpoints connected to a real Wazuh 5.0.0 Manager. **Required before merging any feature branch into `main`.**

---

## 2. Offline Automated Test Suite (Controller / Dev-VM)

### Run All Python Unit Tests (48 Tests Across 7 Files)

```bash
python3 -m unittest discover -s tests -v
```

| Test File | Coverage |
| :--- | :--- |
| `tests/test_os_detection.py` | Debian `13.x` major-version matching, exact Ubuntu `24.04`/`26.04` matching, inventory OS classification contract, no bare inline `if` in `assert.that` |
| `tests/test_wazuh_validation.py` | 5-layer validation, 4-stage telemetry honesty (startup vs. scan vs. sync vs. delivery), midnight daily `.log.gz` rotation recovery across local timezones, placeholder Manager rejection, disconnected/inconsistent identity safety |
| `tests/test_config_engine.py` | Generic XML/KV engine, YAML-only extensibility, overlap/conflict rejection, canonical path enforcement, symlink rejection, concurrent modification detection, full-lifecycle transaction leases, verified rollback |
| `tests/test_wazuh_local_config.py` | Isolated mount-namespace `wazuh-modulesd -t` validation probe (valid accepted & invalid rejected; live file untouched), single-unit non-interference, unified WPK CA migration + APT pin + rollback, permanent security locks |
| `tests/test_native_config_pilot.py` | Step 1 native `logging.xml` & `internal-options.conf`, 5-tier precedence (`host` > `group` > `os` > `common` > YAML fallback), explicit `logging` removal, lock & path-traversal rejection |
| `tests/test_native_config_step2.py` | Step 2 native `active-response.xml`, `labels.xml`, `agent-local-flags.xml`, `agent-upgrade.xml`, default native baseline auto-selection, deferred removal protection for `labels`/`agent-local-flags`, WPK CA preservation |
| `tests/test_native_config_step3.py` | Step 3 multi-instance `localfile/<name>`, `wodle/<name>`, `socket/<name>` coexistence, independent update, ownership-safe removal, unmanaged fingerprinting, banned 4.x wodles & `syscollector` rejection, corrupted marker fail-closed |

### Run Playbook Syntax Checks (4 Playbooks)

```bash
for pb in playbooks/precheck.yml playbooks/install.yml playbooks/configure.yml playbooks/validate.yml; do
  ansible-playbook --syntax-check "$pb"
done
```

### Run Real Ansible Integration Suites (6 Suites)

```bash
for it in \
  tests/integration/test_os_detection.yml \
  tests/integration/test_wazuh_validation.yml \
  tests/integration/test_wazuh_local_config.yml \
  tests/integration/test_native_config_pilot.yml \
  tests/integration/test_native_config_step2.yml \
  tests/integration/test_native_config_step3.yml; do
  ansible-playbook -i tests/integration/inventory.yml "$it"
done
```

| Integration Playbook | What It Executes End-to-End Through `ansible-playbook` |
| :--- | :--- |
| `tests/integration/test_os_detection.yml` | Real `os_check.yml` across Ubuntu 24.04, Ubuntu 26.04, Debian 13.8 (pass) and unsupported OSs (fail) |
| `tests/integration/test_wazuh_validation.yml` | Real `roles/wazuh_validation` against healthy, rotated-log, disconnected, stopped, and inconsistent-identity fixtures |
| `tests/integration/test_wazuh_local_config.yml` | Real `roles/wazuh_local_config` + `soc5_config_engine`: single-unit isolation, full baseline + WPK migration, Layer 5 unavailable passing Core gate, APT pin zero-restart, `rollback_verified_recovered`, `rollback_failed_manual_intervention_required`, concurrent lock intruder blocked during restart, lease cleanup, YAML-only extensibility & overlap rejection |
| `tests/integration/test_native_config_pilot.yml` | Real native `logging.xml` OS/group/host precedence, explicit `logging` removal, additive multi-dimension selection, `internal-options.conf` + unmanaged `agent.debug=1`, locked-key rejection & lease cleanup |
| `tests/integration/test_native_config_step2.yml` | Real native baseline + WPK CA preservation, opt-in `labels.xml` & `agent-local-flags.xml`, deferred removal fail-closed, protected `<agent><manager>` rejection & lease cleanup |
| `tests/integration/test_native_config_step3.yml` | Real multi-instance `localfile`/`wodle`/`socket` coexistence, precedence, idempotency, independent update, ownership-safe removal preserving stock `<localfile>`, banned `osquery` rejection & lease cleanup |

---

## 3. Live Lab Acceptance Checklist (Ubuntu 24.04, Ubuntu 26.04, Debian 13)

Before approving any feature branch for merge into `main`:

1. **Access & Precheck:** `./scripts/verify-lab-access.sh <host> <0|1>` passes certificate-only auth; `playbooks/precheck.yml` reports `failed=0, changed=0`.
2. **Dry-Run Preview:** `playbooks/configure.yml --check --diff` shows expected unified diffs only, isolated staged validation passes, and zero files change.
3. **Apply & Idempotency:** First apply succeeds; second identical run returns `changed=0, failed=0, unreachable=0, rescued=0` and `service_restarted=false`.
4. **Non-Interference:** Targeted single-component runs leave unrelated `ossec.conf` sections, `<config-profile>`, 4-file identity, and `local_internal_options.conf` untouched.
5. **5-Layer Validation:** `playbooks/validate.yml` passes across all three target OSs (`overall_status=passed`, all 5 Wazuh agent daemons running, Manager connected).
6. **Zero Stale Leases:** `ansible <targets> -b -m ansible.builtin.stat -a "path=/var/lock/soc5-config-engine.lock.lease"` confirms `exists: false` on every host.

---

## 4. Known Live Verification Gaps (Tracked Honestly)

| Item | Current Status |
| :--- | :--- |
| **WPK upgrade compatibility with APT protection pin** | **Not yet executed live.** `wazuh_local_config_apt_protection_state` stays `unmanaged` by default until a real Manager WPK upgrade succeeds with `/etc/apt/preferences.d/99-soc5-wazuh-agent` active. |
| **Automatic live fault-injection rollback** | **Simulated only** (dev-VM unit + Ansible integration). Manual `--rollback` byte-for-byte restoration was verified live during Step 2 reversible testing. |
| **Ubuntu 26.04 Vulnerability Detection CTI coverage** | **Not yet verified live** in Wazuh 5.0.0 central CTI feed. |
| **`rootcheck.max_pid` performance benchmark** | **Not yet executed live.** Kept at `32768` until benchmarked across all three target OSs. |
| **Native FIM eBPF who-data `(6048)` across all 3 OSs** | Verified on Ubuntu 26.04; still pending confirmation on Ubuntu 24.04 and Debian 13. |
