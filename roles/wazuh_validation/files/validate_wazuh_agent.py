#!/usr/bin/env python3
"""SOC5-ANSIBLE — Strictly Read-Only 5-Layer Wazuh 5.0.0 Agent Validator.

Supports Ubuntu 24.04, Ubuntu 26.04, and Debian 13 endpoints.
Performs ZERO writes, ZERO mutations, ZERO service restarts, and NEVER prints
secret material (client.keys, reenroll.secret, or root-ca.pem body).

Canonical check statuses:
  - passed          : Check ran and met all criteria.
  - failed          : Check ran and detected an error, violation, or inconsistency.
  - disabled        : Check or capability is explicitly disabled by config/policy.
  - not_applicable  : Check does not apply to this endpoint's state or OS.
  - unavailable     : Evidence/source is not yet available (e.g., initial scan warm-up).

Outputs a single structured JSON object to stdout for Ansible consumption.
"""

import argparse
import base64
import datetime
import glob
import json
import os
import re
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

DAEMONS = (
    "wazuh-agentd",
    "wazuh-execd",
    "wazuh-logcollector",
    "wazuh-modulesd",
    "wazuh-syscheckd",
)

STOCK_CIS_SCA_MAP = {
    ("Ubuntu", "24.04"): "cis_ubuntu24-04.yml",
    ("Ubuntu", "26.04"): "cis_ubuntu26-04.yml",
    ("Debian", "13"): "cis_debian13.yml",
}

DEPRECATED_4X_PATTERNS = (
    (r"<\s*client_buffer\b", "<client_buffer> (replaced by <agent><batch> in 5.0)"),
    (r"<\s*disable-active-response\b", "<disable-active-response> (ignored on Linux in 5.0)"),
    (r"<\s*notification_wait_start\b", "<notification_wait_start> (deprecated in 5.0)"),
    (r'name\s*=\s*["\']cis-cat["\']', "wodle cis-cat (removed in 5.0)"),
    (r'name\s*=\s*["\']open-scap["\']', "wodle open-scap (removed in 5.0)"),
    (r'name\s*=\s*["\']osquery["\']', "wodle osquery (removed in 5.0)"),
)

AGENT_CONF_ERROR_PATTERNS = (
    "Invalid element in the configuration",
    "Error reading XML file 'etc/shared/agent.conf'",
    "Error reading XML file '/var/ossec/etc/shared/agent.conf'",
)


def make_check(status: str, detail: str, facts: dict | None = None) -> dict:
    entry = {"status": status, "detail": detail}
    if facts:
        entry["facts"] = facts
    return entry


def resolve_os_match_version(
    os_distribution: str,
    os_version: str,
    os_major_version: str | None = None,
) -> str:
    """Resolve the OS version token used for SOC5 policy matching.

    - Debian: matches on distribution_major_version so all 13.x point releases
      (e.g. 13.0, 13.8) resolve to '13'.
    - Ubuntu (and other distros): retains exact distribution_version matching
      (e.g. '24.04', '26.04').
    """
    if os_distribution == "Debian":
        major = str(os_major_version).strip() if os_major_version is not None else ""
        if major:
            return major
        version_str = str(os_version).strip() if os_version is not None else ""
        return version_str.split(".", 1)[0] if version_str else ""
    return str(os_version).strip() if os_version is not None else ""


def run_cmd(argv: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"Binary not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(argv)}"


def lstat_info(path: str) -> dict:
    try:
        st = os.lstat(path)
    except OSError:
        return {"exists": False, "isreg": False, "islnk": False, "size": None, "mode": "absent"}
    mode = stat.S_IMODE(st.st_mode)
    return {
        "exists": True,
        "isreg": stat.S_ISREG(st.st_mode),
        "islnk": stat.S_ISLNK(st.st_mode),
        "size": st.st_size,
        "mode": f"{mode:04o}",
        "mode_int": mode,
    }


def file_contains_pem_header(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return "BEGIN CERTIFICATE" in fh.read()
    except OSError:
        return False


def read_tail_text(path: str, max_bytes: int = 524288) -> str | None:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None


def strip_xml_comments(xml_text: str) -> str:
    return re.sub(r"<!--.*?-->", "", xml_text, flags=re.S)


def extract_xml_blocks(xml_text: str) -> list[ET.Element]:
    """Parse one or more root elements (ossec.conf / agent.conf may have multiple roots)."""
    cleaned = strip_xml_comments(xml_text).strip()
    if not cleaned:
        return []
    wrapped = f"<soc5_root>{cleaned}</soc5_root>"
    try:
        root = ET.fromstring(wrapped)
        return list(root)
    except ET.ParseError:
        return []


def check_section_disabled(xml_texts: list[str], section: str, wodle_name: str | None = None) -> bool | None:
    """Return True if last matching section sets <disabled>yes</disabled>, False if no, None if absent."""
    result = None
    for text in xml_texts:
        for block in extract_xml_blocks(text):
            candidates = []
            if wodle_name:
                for el in block.iter("wodle"):
                    if el.attrib.get("name") == wodle_name:
                        candidates.append(el)
            else:
                candidates.extend(block.iter(section))
            for elem in candidates:
                disabled_el = elem.find("disabled")
                if disabled_el is not None and disabled_el.text:
                    val = disabled_el.text.strip().lower()
                    if val == "yes":
                        result = True
                    elif val == "no":
                        result = False
    return result


def extract_configured_manager_endpoint(ossec_conf_text: str) -> str:
    for block in extract_xml_blocks(ossec_conf_text):
        # Wazuh 5.0 primary: <agent><manager><endpoint> or <agent><manager><address>
        for agent in block.iter("agent"):
            mgr = agent.find("manager")
            if mgr is not None:
                for tag in ("endpoint", "address"):
                    el = mgr.find(tag)
                    if el is not None and el.text and el.text.strip():
                        return el.text.strip()
            srv = agent.find("server")
            if srv is not None:
                el = srv.find("address")
                if el is not None and el.text and el.text.strip():
                    return el.text.strip()
        # Legacy fallback check: <client><server><address>
        for client in block.iter("client"):
            srv = client.find("server")
            if srv is not None:
                el = srv.find("address")
                if el is not None and el.text and el.text.strip():
                    return el.text.strip()
    return ""


def parse_local_internal_options(path: str) -> tuple[bool, dict[str, str]]:
    if not os.path.isfile(path):
        return False, {}
    opts: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if not line or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                opts[k.strip()] = v.strip()
    except OSError:
        return False, {}
    return True, opts


def check_layer1_package(cfg: dict) -> tuple[dict, bool]:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]
    expected_ver = cfg["expected_version"]

    rc, out, err = run_cmd(["dpkg-query", "-W", "-f=${Status}|${Version}\n", "wazuh-agent"])
    installed = rc == 0 and "install ok installed" in out
    installed_ver = out.split("|", 1)[1].strip() if (rc == 0 and "|" in out) else "not_installed"

    if not installed:
        checks["dpkg_installed"] = make_check(
            "failed",
            f"wazuh-agent package is not installed cleanly ({out.strip() or err.strip()}).",
            {"installed": False, "version": installed_ver},
        )
    elif expected_ver and not re.match(rf"^{re.escape(expected_ver)}(-|$)", installed_ver):
        checks["dpkg_installed"] = make_check(
            "failed",
            f"Installed wazuh-agent version '{installed_ver}' does not match expected '{expected_ver}'.",
            {"installed": True, "version": installed_ver, "expected_version": expected_ver},
        )
    else:
        checks["dpkg_installed"] = make_check(
            "passed",
            f"wazuh-agent {installed_ver} is installed cleanly.",
            {"installed": True, "version": installed_ver},
        )

    if not installed:
        checks["core_binaries"] = make_check("not_applicable", "Skipped because wazuh-agent is not installed.")
    else:
        required_bins = ["wazuh-control", "wazuh-agent-auth", *DAEMONS]
        missing = []
        for b in required_bins:
            p = os.path.join(base_dir, "bin", b)
            if not (os.path.isfile(p) and os.access(p, os.X_OK)):
                missing.append(b)
        if missing:
            checks["core_binaries"] = make_check(
                "failed",
                f"Missing or non-executable Wazuh binaries: {', '.join(missing)}.",
                {"missing": missing},
            )
        else:
            checks["core_binaries"] = make_check(
                "passed",
                f"All {len(required_bins)} Wazuh 5.0.0 agent binaries present and executable.",
            )

    # APT hold/pin coordination (read-only informational unless required)
    if not installed:
        checks["apt_upgrade_protection"] = make_check("not_applicable", "Skipped because wazuh-agent is not installed.")
    else:
        hold_rc, hold_out, _ = run_cmd(["apt-mark", "showhold", "wazuh-agent"])
        is_held = hold_rc == 0 and "wazuh-agent" in hold_out.split()
        pin_files = []
        for pf in sorted(glob.glob("/etc/apt/preferences.d/*")):
            if os.path.isfile(pf):
                txt = read_tail_text(pf, max_bytes=32768) or ""
                if "wazuh-agent" in txt:
                    pin_files.append(os.path.basename(pf))
        protected = is_held or bool(pin_files)
        facts = {"apt_mark_hold": is_held, "apt_pin_files": pin_files}
        if not cfg["require_apt_protection"]:
            checks["apt_upgrade_protection"] = make_check(
                "disabled",
                f"APT hold/pin enforcement not required yet (currently {'protected' if protected else 'unpinned'}).",
                facts,
            )
        elif protected:
            checks["apt_upgrade_protection"] = make_check(
                "passed",
                "wazuh-agent is protected from unintended ordinary APT upgrades.",
                facts,
            )
        else:
            checks["apt_upgrade_protection"] = make_check(
                "failed",
                "wazuh-agent is neither held via apt-mark nor pinned in /etc/apt/preferences.d/.",
                facts,
            )

    return checks, installed


def check_layer2_identity(cfg: dict, installed: bool) -> tuple[dict, str]:
    checks: dict[str, dict] = {}
    id_files = cfg["identity_files"]

    ck = lstat_info(id_files["client_keys"])
    ca = lstat_info(id_files["root_ca"])
    anc = lstat_info(id_files["anchor_committed"])
    ree = lstat_info(id_files["reenroll_secret"])

    ca_pem_ok = ca["exists"] and ca["isreg"] and (not ca["islnk"]) and (ca["size"] or 0) > 0 and file_contains_pem_header(id_files["root_ca"])
    ck_uninit = (not ck["exists"]) or (ck["exists"] and ck["isreg"] and (not ck["islnk"]) and ck["size"] == 0)
    other_three_absent = (not ca["exists"]) and (not anc["exists"]) and (not ree["exists"])
    all_four_absent = (not ck["exists"]) and other_three_absent

    ck_valid = ck["exists"] and ck["isreg"] and (not ck["islnk"]) and (ck["size"] or 0) > 0
    anc_valid = anc["exists"] and anc["isreg"] and (not anc["islnk"])
    ree_valid = ree["exists"] and ree["isreg"] and (not ree["islnk"]) and (ree["size"] or 0) > 0

    if (not installed) and all_four_absent:
        identity_state = "clean_not_installed"
    elif installed and ck_uninit and other_three_absent:
        identity_state = "installed_not_enrolled"
    elif installed and ck_valid and ca_pem_ok and anc_valid and ree_valid:
        identity_state = "enrolled_complete"
    else:
        identity_state = "inconsistent_identity"

    id_facts = {
        "identity_state": identity_state,
        "client_keys": {k: ck[k] for k in ("exists", "isreg", "islnk", "size", "mode")},
        "root_ca": {**{k: ca[k] for k in ("exists", "isreg", "islnk", "size", "mode")}, "pem_valid": ca_pem_ok},
        "anchor_committed": {k: anc[k] for k in ("exists", "isreg", "islnk", "size", "mode")},
        "reenroll_secret": {k: ree[k] for k in ("exists", "isreg", "islnk", "size", "mode")},
    }

    if identity_state == "enrolled_complete":
        checks["four_file_identity"] = make_check(
            "passed",
            "All 4 Wazuh 5.0.0 identity files are present, regular non-symlinks, and valid.",
            id_facts,
        )
    elif identity_state == "installed_not_enrolled" and not cfg["require_enrolled"]:
        checks["four_file_identity"] = make_check(
            "passed",
            "Host is cleanly installed and un-enrolled (require_enrolled=false).",
            id_facts,
        )
    elif identity_state == "installed_not_enrolled":
        checks["four_file_identity"] = make_check(
            "failed",
            "wazuh-agent is installed but not enrolled (require_enrolled=true).",
            id_facts,
        )
    elif identity_state == "clean_not_installed":
        checks["four_file_identity"] = make_check(
            "not_applicable",
            "wazuh-agent is not installed and no identity files exist.",
            id_facts,
        )
    else:
        checks["four_file_identity"] = make_check(
            "failed",
            "Partial, malformed, symlinked, or inconsistent Wazuh 5.0.0 identity state detected.",
            id_facts,
        )

    # reenroll.secret permissions check (no world-readable bits; expected 0640 or stricter)
    if identity_state != "enrolled_complete":
        checks["reenroll_secret_permissions"] = make_check(
            "not_applicable",
            f"Skipped because identity_state is '{identity_state}'.",
        )
    else:
        mode_int = ree.get("mode_int", 0o777)
        if (mode_int & 0o007) == 0 and (mode_int & 0o022) == 0:
            checks["reenroll_secret_permissions"] = make_check(
                "passed",
                f"reenroll.secret permissions are appropriately restricted ({ree['mode']}).",
                {"mode": ree["mode"]},
            )
        else:
            checks["reenroll_secret_permissions"] = make_check(
                "failed",
                f"reenroll.secret permissions are too permissive ({ree['mode']}; expected 0640 or stricter).",
                {"mode": ree["mode"]},
            )

    # Check for leftover SOC5 staging/token temp directories in /tmp
    leftover = sorted(glob.glob("/tmp/soc5-wazuh-install-*") + glob.glob("/tmp/soc5-wazuh-enroll-*"))
    if leftover:
        checks["leftover_temp_artifacts"] = make_check(
            "failed",
            f"Found leftover temporary SOC5 staging directories in /tmp: {', '.join(leftover)}.",
            {"paths": leftover},
        )
    else:
        checks["leftover_temp_artifacts"] = make_check(
            "passed",
            "No leftover SOC5 installation or enrollment token temp directories found in /tmp.",
        )

    return checks, identity_state


def check_layer3_service(cfg: dict, installed: bool, identity_state: str, ossec_conf_text: str) -> dict:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]

    if not installed or (identity_state == "installed_not_enrolled" and not cfg["require_enrolled"]):
        reason = "wazuh-agent is not installed." if not installed else "Host is intentionally un-enrolled (require_enrolled=false)."
        for key in ("systemd_unit", "wazuh_daemons", "agent_connection", "manager_endpoint_configured"):
            checks[key] = make_check("not_applicable", reason)
        return checks

    # 1. systemd unit enabled & active
    act_rc, act_out, _ = run_cmd(["systemctl", "is-active", "wazuh-agent"])
    en_rc, en_out, _ = run_cmd(["systemctl", "is-enabled", "wazuh-agent"])
    active_state = act_out.strip() or f"rc={act_rc}"
    enabled_state = en_out.strip() or f"rc={en_rc}"
    if act_rc == 0 and en_rc == 0:
        checks["systemd_unit"] = make_check(
            "passed",
            f"wazuh-agent.service is {active_state} and {enabled_state}.",
            {"active": active_state, "enabled": enabled_state},
        )
    else:
        checks["systemd_unit"] = make_check(
            "failed",
            f"wazuh-agent.service state invalid (active={active_state}, enabled={enabled_state}).",
            {"active": active_state, "enabled": enabled_state},
        )

    # 2. All 5 Wazuh 5.0.0 Linux agent daemons via wazuh-control status
    ctl_path = os.path.join(base_dir, "bin", "wazuh-control")
    if not os.path.isfile(ctl_path):
        checks["wazuh_daemons"] = make_check("unavailable", f"{ctl_path} not found.")
    else:
        _, ctl_out, ctl_err = run_cmd([ctl_path, "status"])
        running, not_running = [], []
        for d in DAEMONS:
            if re.search(rf"^{re.escape(d)} is running\b", ctl_out, flags=re.M):
                running.append(d)
            else:
                not_running.append(d)
        if not not_running:
            checks["wazuh_daemons"] = make_check(
                "passed",
                f"All {len(DAEMONS)} Wazuh 5.0.0 daemons are running.",
                {"running": running, "not_running": []},
            )
        else:
            checks["wazuh_daemons"] = make_check(
                "failed",
                f"Daemon(s) not running: {', '.join(not_running)}.",
                {"running": running, "not_running": not_running, "stderr": ctl_err.strip()},
            )

    # 3. Bounded-retry read of wazuh-agentd.state for status='connected'
    state_file = cfg["state_file"]
    retries = max(1, int(cfg["connect_retries"]))
    delay = max(0, int(cfg["connect_delay"]))
    parsed_state: dict[str, str] = {}
    state_exists = False
    for attempt in range(retries):
        if os.path.isfile(state_file):
            state_exists = True
            parsed_state = {}
            txt = read_tail_text(state_file, max_bytes=16384) or ""
            for line in txt.splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    parsed_state[k.strip()] = v.strip().strip("'\"")
            if parsed_state.get("status") == "connected":
                break
        if attempt + 1 < retries and delay > 0:
            time.sleep(delay)

    conn_status = parsed_state.get("status", "missing")
    conn_facts = {
        "status": conn_status,
        "last_keepalive": parsed_state.get("last_keepalive", ""),
        "last_ack": parsed_state.get("last_ack", ""),
    }
    if not state_exists:
        checks["agent_connection"] = make_check(
            "unavailable",
            f"State file {state_file} does not exist yet.",
            conn_facts,
        )
    elif conn_status == "connected":
        checks["agent_connection"] = make_check(
            "passed",
            "wazuh-agentd reports status='connected' to Wazuh Manager.",
            conn_facts,
        )
    else:
        checks["agent_connection"] = make_check(
            "failed",
            f"wazuh-agentd status is '{conn_status}' (expected 'connected').",
            conn_facts,
        )

    # 4. Configured Manager endpoint present in ossec.conf (no hardcoded address!)
    configured_ep = extract_configured_manager_endpoint(ossec_conf_text)
    expected_mgr = cfg.get("expected_manager_address", "").strip()
    if not configured_ep:
        checks["manager_endpoint_configured"] = make_check(
            "failed",
            "No Manager endpoint/address found in /var/ossec/etc/ossec.conf.",
        )
    elif expected_mgr and expected_mgr.lower() != configured_ep.lower().split(":", 1)[0].strip("[]"):
        checks["manager_endpoint_configured"] = make_check(
            "failed",
            f"Configured ossec.conf endpoint '{configured_ep}' differs from optional expected '{expected_mgr}'.",
            {"configured_endpoint": configured_ep, "expected_manager_address": expected_mgr},
        )
    else:
        checks["manager_endpoint_configured"] = make_check(
            "passed",
            f"Manager endpoint configured in ossec.conf: '{configured_ep}'.",
            {"configured_endpoint": configured_ep},
        )

    return checks


def check_layer4_config(cfg: dict, installed: bool, ossec_conf_text: str, ossec_log_tail: str | None) -> dict:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]

    if not installed:
        for key in ("daemon_config_tests", "central_agent_conf_sync", "local_internal_options_audit", "deprecated_4x_syntax"):
            checks[key] = make_check("not_applicable", "wazuh-agent is not installed.")
        return checks

    # 1. All 5 daemon -t config validators (read-only)
    failed_daemons: dict[str, str] = {}
    passed_daemons: list[str] = []
    for d in DAEMONS:
        bin_path = os.path.join(base_dir, "bin", d)
        if not os.path.isfile(bin_path):
            failed_daemons[d] = "binary missing"
            continue
        rc, out, err = run_cmd([bin_path, "-t"])
        if rc == 0:
            passed_daemons.append(d)
        else:
            msg = (err.strip() or out.strip() or f"exit {rc}").splitlines()[-1]
            failed_daemons[d] = msg

    if not failed_daemons:
        checks["daemon_config_tests"] = make_check(
            "passed",
            f"All {len(passed_daemons)} Wazuh 5.0.0 daemon -t configuration checks passed.",
            {"passed_daemons": passed_daemons},
        )
    else:
        checks["daemon_config_tests"] = make_check(
            "failed",
            f"Daemon configuration validation failed for: {', '.join(failed_daemons.keys())}.",
            {"passed_daemons": passed_daemons, "failed_daemons": failed_daemons},
        )

    # 2. Central agent.conf sync & error check
    agent_conf_path = os.path.join(base_dir, "etc", "shared", "agent.conf")
    ac_stat = lstat_info(agent_conf_path)
    conf_errors = []
    if ossec_log_tail:
        for pat in AGENT_CONF_ERROR_PATTERNS:
            if pat in ossec_log_tail:
                conf_errors.append(pat)

    if conf_errors:
        checks["central_agent_conf_sync"] = make_check(
            "failed",
            f"Detected centralized configuration error(s) in ossec.log: {', '.join(conf_errors)}.",
            {"agent_conf_exists": ac_stat["exists"], "errors": conf_errors},
        )
    elif not ac_stat["exists"]:
        checks["central_agent_conf_sync"] = make_check(
            "unavailable",
            "etc/shared/agent.conf is not present yet (no Manager centralized group config synced).",
            {"agent_conf_exists": False},
        )
    elif not ac_stat["isreg"] or ac_stat["islnk"]:
        checks["central_agent_conf_sync"] = make_check(
            "failed",
            "etc/shared/agent.conf exists but is not a regular non-symlink file.",
            {"agent_conf_exists": True, "isreg": ac_stat["isreg"], "islnk": ac_stat["islnk"]},
        )
    else:
        checks["central_agent_conf_sync"] = make_check(
            "passed",
            f"etc/shared/agent.conf present ({ac_stat['size']} bytes) with no parse/rejection errors in ossec.log.",
            {"agent_conf_exists": True, "size": ac_stat["size"]},
        )

    # 3. local_internal_options.conf security & optional expected-key audit
    lio_path = os.path.join(base_dir, "etc", "local_internal_options.conf")
    lio_exists, lio_opts = parse_local_internal_options(lio_path)
    expected_lio: dict = cfg.get("expected_local_internal_options") or {}
    debug_keys = {k: v for k, v in lio_opts.items() if k.endswith(".debug") and v not in ("0", "")}

    if lio_opts.get("wazuh_modules.unmask_credentials") == "1":
        checks["local_internal_options_audit"] = make_check(
            "failed",
            "Security violation: wazuh_modules.unmask_credentials=1 is enabled in local_internal_options.conf.",
            {"file_exists": lio_exists, "debug_keys": debug_keys},
        )
    elif expected_lio:
        mismatches = {}
        for k, exp_v in expected_lio.items():
            actual_v = lio_opts.get(k)
            if str(actual_v) != str(exp_v):
                mismatches[k] = {"expected": str(exp_v), "actual": actual_v}
        if mismatches:
            checks["local_internal_options_audit"] = make_check(
                "failed",
                f"local_internal_options.conf drift detected on {len(mismatches)} expected key(s).",
                {"mismatches": mismatches, "debug_keys": debug_keys},
            )
        else:
            checks["local_internal_options_audit"] = make_check(
                "passed",
                f"All {len(expected_lio)} expected local_internal_options.conf key(s) match.",
                {"checked_keys": list(expected_lio.keys()), "debug_keys": debug_keys},
            )
    else:
        checks["local_internal_options_audit"] = make_check(
            "disabled",
            "No expected local_internal_options.conf baseline configured yet (security check passed: unmask_credentials not enabled).",
            {
                "file_exists": lio_exists,
                "active_overrides_count": len(lio_opts),
                "rootcheck_max_pid": lio_opts.get("rootcheck.max_pid", "default(32768)"),
                "debug_keys": debug_keys,
            },
        )

    # 4. Deprecated 4.x syntax check in local ossec.conf
    if not ossec_conf_text:
        checks["deprecated_4x_syntax"] = make_check(
            "failed",
            f"Local configuration file {os.path.join(base_dir, 'etc', 'ossec.conf')} is missing or empty.",
        )
    else:
        cleaned_ossec = strip_xml_comments(ossec_conf_text)
        found_deprecated = []
        for pat, label in DEPRECATED_4X_PATTERNS:
            if re.search(pat, cleaned_ossec):
                found_deprecated.append(label)
        if found_deprecated:
            checks["deprecated_4x_syntax"] = make_check(
                "failed",
                f"Found deprecated/removed Wazuh 4.x option(s) in ossec.conf: {'; '.join(found_deprecated)}.",
                {"deprecated_options": found_deprecated},
            )
        else:
            checks["deprecated_4x_syntax"] = make_check(
                "passed",
                "No deprecated Wazuh 4.x options found in local ossec.conf.",
            )

    return checks


def check_layer5_telemetry(cfg: dict, installed: bool, identity_state: str, xml_texts: list[str], ossec_log_tail: str | None) -> dict:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]

    if not cfg["check_telemetry"]:
        for key in ("stock_cis_sca_policy", "sca_telemetry", "syscollector_telemetry", "fim_telemetry", "fim_ebpf_whodata", "logcollector_telemetry", "rootcheck_telemetry"):
            checks[key] = make_check("disabled", "Telemetry checks disabled by wazuh_validation_check_telemetry=false.")
        return checks

    if not installed:
        for key in ("stock_cis_sca_policy", "sca_telemetry", "syscollector_telemetry", "fim_telemetry", "fim_ebpf_whodata", "logcollector_telemetry", "rootcheck_telemetry"):
            checks[key] = make_check("not_applicable", "wazuh-agent is not installed.")
        return checks

    # 1. OS-appropriate stock CIS SCA policy present in /var/ossec/ruleset/sca/
    matched_os_version = resolve_os_match_version(
        cfg["os_distribution"],
        cfg["os_version"],
        cfg.get("os_major_version"),
    )
    os_key = (cfg["os_distribution"], matched_os_version)
    expected_sca = STOCK_CIS_SCA_MAP.get(os_key)
    if not expected_sca:
        checks["stock_cis_sca_policy"] = make_check(
            "not_applicable",
            f"No stock CIS SCA policy mapping defined for {cfg['os_distribution']} {cfg['os_version']} (matched '{matched_os_version}').",
        )
    else:
        sca_path = os.path.join(base_dir, "ruleset", "sca", expected_sca)
        st = lstat_info(sca_path)
        if st["exists"] and st["isreg"] and (not st["islnk"]) and (st["size"] or 0) > 0:
            checks["stock_cis_sca_policy"] = make_check(
                "passed",
                f"Stock CIS SCA policy present: {expected_sca} ({st['size']} bytes).",
                {"policy_file": expected_sca, "size": st["size"]},
            )
        else:
            checks["stock_cis_sca_policy"] = make_check(
                "failed",
                f"Expected stock CIS SCA policy missing or invalid: {sca_path}.",
                {"policy_file": expected_sca},
            )

    if identity_state == "installed_not_enrolled" and not cfg["require_enrolled"]:
        for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "fim_ebpf_whodata", "logcollector_telemetry", "rootcheck_telemetry"):
            checks[key] = make_check("not_applicable", "Host is intentionally un-enrolled (require_enrolled=false).")
        return checks

    if ossec_log_tail is None:
        for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "fim_ebpf_whodata", "logcollector_telemetry", "rootcheck_telemetry"):
            checks[key] = make_check("unavailable", f"Log file {os.path.join(base_dir, 'logs', 'ossec.log')} is not readable yet.")
        return checks

    def eval_module(section: str | None, wodle_name: str | None, pass_patterns: list[str], label: str) -> dict:
        if section is not None and check_section_disabled(xml_texts, section, wodle_name=wodle_name) is True:
            return make_check("disabled", f"{label} is explicitly disabled in effective agent configuration.")
        for pat in pass_patterns:
            if re.search(pat, ossec_log_tail):
                return make_check("passed", f"{label} runtime activity observed in ossec.log.")
        return make_check("unavailable", f"No recent {label} runtime event found in ossec.log tail yet (initial scan may still be pending).")

    checks["sca_telemetry"] = eval_module(
        "sca",
        None,
        [r"wazuh-modulesd:sca: INFO: (Evaluation finished|Starting evaluation of policy|Loaded policy)"],
        "SCA",
    )
    checks["syscollector_telemetry"] = eval_module(
        "wodle",
        "syscollector",
        [r"wazuh-modulesd:syscollector: INFO: (Evaluation finished|Starting evaluation|Module started)"],
        "Syscollector",
    )
    checks["fim_telemetry"] = eval_module(
        "syscheck",
        None,
        [r"wazuh-syscheckd: INFO: \((6008|6009|6000|6003)\)"],
        "FIM (syscheck)",
    )

    # FIM eBPF who-data check: only applicable when eBPF who-data is actually configured or logged
    ebpf_configured = any(re.search(r"<\s*provider\s*>\s*ebpf\s*<\s*/\s*provider\s*>", strip_xml_comments(t), re.I) for t in xml_texts)
    ebpf_ok = bool(re.search(r"wazuh-syscheckd:.*\(6048\)", ossec_log_tail))
    ebpf_fallback = bool(re.search(r"wazuh-syscheckd:.*\(6959\)", ossec_log_tail))
    if ebpf_fallback:
        checks["fim_ebpf_whodata"] = make_check(
            "failed",
            "FIM eBPF who-data healthcheck failed and fell back to audit (log code 6959).",
        )
    elif ebpf_ok:
        checks["fim_ebpf_whodata"] = make_check(
            "passed",
            "FIM eBPF who-data healthcheck succeeded (log code 6048).",
        )
    elif ebpf_configured:
        checks["fim_ebpf_whodata"] = make_check(
            "unavailable",
            "FIM eBPF who-data is configured, but log code (6048) has not been observed yet.",
        )
    else:
        checks["fim_ebpf_whodata"] = make_check(
            "not_applicable",
            "FIM eBPF who-data provider is not configured on this endpoint.",
        )

    # Logcollector has repeatable <localfile> blocks rather than a single global <disabled> toggle
    checks["logcollector_telemetry"] = eval_module(
        None,
        None,
        [r"wazuh-logcollector: INFO: \((1950|1957|1960)\)|wazuh-logcollector: INFO: Analyzing (file|journald)"],
        "Logcollector",
    )
    checks["rootcheck_telemetry"] = eval_module(
        "rootcheck",
        None,
        [r"wazuh-syscheckd: INFO: (Starting|Ending) rootcheck scan|rootcheck: INFO:"],
        "Rootcheck",
    )

    return checks


def summarize_layer(checks: dict[str, dict]) -> str:
    statuses = [c["status"] for c in checks.values()]
    if "failed" in statuses:
        return "failed"
    if all(s == "disabled" for s in statuses):
        return "disabled"
    if all(s == "not_applicable" for s in statuses):
        return "not_applicable"
    if all(s in ("disabled", "not_applicable") for s in statuses):
        return "not_applicable"
    if all(s in ("unavailable", "disabled", "not_applicable") for s in statuses):
        return "unavailable"
    if "unavailable" in statuses:
        return "passed_with_unavailable"
    return "passed"


def build_report(cfg: dict) -> dict:
    base_dir = cfg["base_dir"]
    ossec_conf_path = os.path.join(base_dir, "etc", "ossec.conf")
    agent_conf_path = os.path.join(base_dir, "etc", "shared", "agent.conf")
    ossec_log_path = os.path.join(base_dir, "logs", "ossec.log")

    ossec_conf_text = read_tail_text(ossec_conf_path, max_bytes=262144) or ""
    agent_conf_text = read_tail_text(agent_conf_path, max_bytes=262144) or ""
    ossec_log_tail = read_tail_text(ossec_log_path, max_bytes=524288)
    xml_texts = [t for t in (ossec_conf_text, agent_conf_text) if t]

    layer1, installed = check_layer1_package(cfg)
    layer2, identity_state = check_layer2_identity(cfg, installed)
    layer3 = check_layer3_service(cfg, installed, identity_state, ossec_conf_text)
    layer4 = check_layer4_config(cfg, installed, ossec_conf_text, ossec_log_tail)
    layer5 = check_layer5_telemetry(cfg, installed, identity_state, xml_texts, ossec_log_tail)

    layers = {
        "package": {"status": summarize_layer(layer1), "checks": layer1},
        "identity": {"status": summarize_layer(layer2), "checks": layer2},
        "service": {"status": summarize_layer(layer3), "checks": layer3},
        "config": {"status": summarize_layer(layer4), "checks": layer4},
        "telemetry": {"status": summarize_layer(layer5), "checks": layer5},
    }

    counts = {"passed": 0, "failed": 0, "disabled": 0, "not_applicable": 0, "unavailable": 0}
    for layer in layers.values():
        for chk in layer["checks"].values():
            counts[chk["status"]] = counts.get(chk["status"], 0) + 1

    if counts["failed"] > 0:
        overall = "failed"
    elif cfg["fail_on_unavailable"] and counts["unavailable"] > 0:
        overall = "failed"
    elif counts["unavailable"] > 0:
        overall = "passed_with_unavailable"
    else:
        overall = "passed"

    return {
        "host": cfg["host"],
        "os": f"{cfg['os_distribution']} {cfg['os_version']}",
        "arch": cfg["arch"],
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "identity_state": identity_state,
        "overall_status": overall,
        "counts": counts,
        "layers": layers,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only 5-layer Wazuh 5.0.0 agent validator.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--config-json", help="JSON string of non-secret validation parameters.")
    group.add_argument("--config-b64", help="Base64-encoded UTF-8 JSON of non-secret validation parameters.")
    args = parser.parse_args()

    if args.config_b64:
        cfg = json.loads(base64.b64decode(args.config_b64).decode("utf-8"))
    else:
        cfg = json.loads(args.config_json)

    report = build_report(cfg)
    sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
