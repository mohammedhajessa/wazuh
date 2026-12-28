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
from collections import deque
import datetime
import glob
import gzip
import json
import os
import re
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment]

DAEMONS = (
    "wazuh-agentd",
    "wazuh-execd",
    "wazuh-logcollector",
    "wazuh-modulesd",
    "wazuh-syscheckd",
)

# Exact C-locale month directory names used by wazuh/wazuh@v5.0.0 src/shared/src/log_rotate.c
WAZUH_MONTHS = (
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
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

# Official Wazuh 5.0.0 default ossec-agent.conf uses <endpoint>IP:1517/wazuh-manager/</endpoint>;
# reject it and other placeholder, wildcard, loopback, or template Manager endpoints.
PLACEHOLDER_MANAGER_HOSTS = frozenset({
    "ip",
    "manager_ip",
    "manager-ip",
    "wazuh_manager",
    "wazuh-manager",
    "wazuh_manager_ip",
    "wazuh-manager-ip",
    "your_manager_ip",
    "your-manager-ip",
    "server_ip",
    "server-ip",
    "placeholder",
    "changeme",
    "change_me",
    "replace_me",
    "replace-me",
    "tbd",
    "none",
    "null",
    "localhost",
    "0.0.0.0",
    "::",
    "127.0.0.1",
    "::1",
    "example.com",
    "example.org",
    "example.net",
})

PLACEHOLDER_MANAGER_SUFFIXES = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".example",
    ".invalid",
    ".localhost",
)

OSSEC_LOG_TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$")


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
    """Return True if last matching section disables the feature (<disabled>yes</disabled> or <enabled>no</enabled>)."""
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
                enabled_el = elem.find("enabled")
                if enabled_el is not None and enabled_el.text:
                    val = enabled_el.text.strip().lower()
                    if val == "no":
                        result = True
                    elif val == "yes":
                        result = False
    return result


def has_configured_localfiles(xml_texts: list[str]) -> bool:
    """Return True if effective config defines at least one <localfile> block."""
    for text in xml_texts:
        for block in extract_xml_blocks(text):
            if any(True for _ in block.iter("localfile")):
                return True
    return False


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


def extract_endpoint_host(endpoint: str) -> str:
    """Extract normalized host/IP from `<HOST>[:<PORT>][/<PREFIX>]` or URL-like endpoint."""
    raw = endpoint.strip()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    authority = raw.split("/", 1)[0].strip()
    if not authority:
        return ""
    if authority.startswith("["):
        end = authority.find("]")
        if end != -1:
            return authority[1:end].strip()
        return authority.strip("[]")
    if authority.count(":") == 1:
        return authority.split(":", 1)[0].strip()
    return authority


def is_placeholder_manager_endpoint(endpoint: str) -> tuple[bool, str]:
    """Reject Wazuh 5.0.0 default placeholder (IP:1517/wazuh-manager/) and non-production endpoints."""
    raw = endpoint.strip()
    if not raw:
        return True, "empty endpoint"
    if any(ch in raw for ch in ("<", ">", "{", "}", "$")) or any(ch.isspace() for ch in raw):
        return True, "contains unrendered template markers or whitespace"
    host = extract_endpoint_host(raw).lower()
    if not host:
        return True, "missing host portion"
    if host in PLACEHOLDER_MANAGER_HOSTS:
        return True, f"placeholder/non-routable host '{host}'"
    if host.startswith("127."):
        return True, f"loopback host '{host}'"
    for suffix in PLACEHOLDER_MANAGER_SUFFIXES:
        if host.endswith(suffix):
            return True, f"placeholder/reserved domain suffix '{suffix}'"
    return False, ""


def resolve_endpoint_tz(cfg: dict) -> datetime.tzinfo:
    """Return the endpoint's local timezone (or explicit test override via endpoint_timezone)."""
    tz_name = str(cfg.get("endpoint_timezone") or "").strip()
    if tz_name and ZoneInfo is not None:
        try:
            return ZoneInfo(tz_name)
        except Exception:
            pass
    return datetime.datetime.now().astimezone().tzinfo or datetime.timezone.utc


def parse_ossec_log_entries(
    ossec_log_text: str | None,
    endpoint_tz: datetime.tzinfo | None = None,
) -> list[tuple[float | None, str]]:
    """Parse Wazuh ossec.log lines into (epoch_or_None, line) tuples using endpoint local timezone."""
    if not ossec_log_text:
        return []
    tz = endpoint_tz or (datetime.datetime.now().astimezone().tzinfo or datetime.timezone.utc)
    entries: list[tuple[float | None, str]] = []
    for raw_line in ossec_log_text.splitlines():
        m = OSSEC_LOG_TS_RE.match(raw_line)
        ts: float | None = None
        if m:
            try:
                dt = datetime.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=tz)
                ts = dt.timestamp()
            except ValueError:
                ts = None
        entries.append((ts, raw_line))
    return entries


def read_bounded_archive_text(path: str, max_bytes: int = 2097152) -> str | None:
    """Safely read a regular plain or .gz rotated log file with strict memory & byte bounds."""
    st = lstat_info(path)
    if not (st["exists"] and st["isreg"] and not st["islnk"]):
        return None
    if not path.endswith(".gz"):
        return read_tail_text(path, max_bytes=max_bytes)

    max_stream_bytes = max(max_bytes * 4, 4194304)
    chunks: deque[bytes] = deque()
    buffered = 0
    total_streamed = 0
    truncated = False
    try:
        with gzip.open(path, "rb") as fh:
            while total_streamed < max_stream_bytes:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total_streamed += len(chunk)
                chunks.append(chunk)
                buffered += len(chunk)
                while buffered > max_bytes and chunks:
                    dropped = chunks.popleft()
                    buffered -= len(dropped)
                    truncated = True
    except (OSError, EOFError, gzip.BadGzipFile):
        if not chunks:
            return None

    text = b"".join(chunks).decode("utf-8", errors="replace")
    if truncated and "\n" in text:
        text = text.split("\n", 1)[1]
    return text


def discover_rotated_ossec_archives(
    base_dir: str,
    now_epoch: float,
    max_age_seconds: int,
    max_archive_days: int,
    max_archive_files: int,
    endpoint_tz: datetime.tzinfo,
) -> list[str]:
    """Discover bounded rotated Wazuh agent logs under logs/wazuh/YYYY/Mon/ossec-DD*.log[.gz].

    Matches wazuh/wazuh@v5.0.0 src/shared/src/log_rotate.c:
    - Uses C-locale English month folders (Jan..Dec) in endpoint local time.
    - Orders files chronologically (oldest date -> newest date; ossec-DD before ossec-DD-001, -002...).
    - Skips symlinks and non-regular files.
    """
    if max_archive_days <= 0 or max_archive_files <= 0:
        return []

    now_local = datetime.datetime.fromtimestamp(now_epoch, tz=endpoint_tz)
    if max_age_seconds > 0:
        floor_local = datetime.datetime.fromtimestamp(now_epoch - float(max_age_seconds), tz=endpoint_tz)
        needed_days = max(1, (now_local.date() - floor_local.date()).days)
    else:
        needed_days = 1
    days_back = min(max_archive_days, needed_days)

    ordered_paths: list[str] = []
    for offset in range(days_back, -1, -1):
        day = now_local.date() - datetime.timedelta(days=offset)
        month_dir = os.path.join(base_dir, "logs", "wazuh", f"{day.year:04d}", WAZUH_MONTHS[day.month - 1])
        if not os.path.isdir(month_dir):
            continue

        day_prefix = f"ossec-{day.day:02d}"
        # Base slot (first rotation of that calendar day): prefer .gz, fall back to uncompressed .log
        base_gz = os.path.join(month_dir, f"{day_prefix}.log.gz")
        base_plain = os.path.join(month_dir, f"{day_prefix}.log")
        base_st_gz = lstat_info(base_gz)
        base_st_plain = lstat_info(base_plain)
        if base_st_gz["exists"] and base_st_gz["isreg"] and not base_st_gz["islnk"]:
            ordered_paths.append(base_gz)
        elif base_st_plain["exists"] and base_st_plain["isreg"] and not base_st_plain["islnk"]:
            ordered_paths.append(base_plain)

        # Multi-rotation slots: ossec-DD-001.log[.gz], ossec-DD-002.log[.gz], ... (ascending = oldest -> newest)
        slot_re = re.compile(rf"^{re.escape(day_prefix)}-(\d+)\.log(\.gz)?$")
        slots: dict[int, str] = {}
        try:
            dir_entries = os.listdir(month_dir)
        except OSError:
            dir_entries = []
        for fname in dir_entries:
            m = slot_re.match(fname)
            if not m:
                continue
            slot_num = int(m.group(1))
            full_path = os.path.join(month_dir, fname)
            st = lstat_info(full_path)
            if not (st["exists"] and st["isreg"] and not st["islnk"]):
                continue
            # Prefer .gz when both compressed and uncompressed forms exist for the same slot
            if slot_num not in slots or fname.endswith(".gz"):
                slots[slot_num] = full_path
        for slot_num in sorted(slots.keys()):
            ordered_paths.append(slots[slot_num])

    return ordered_paths[-max_archive_files:]


def collect_wazuh_log_entries(
    cfg: dict,
    now_epoch: float,
    endpoint_tz: datetime.tzinfo,
) -> tuple[list[tuple[float | None, str]], dict]:
    """Read bounded rotated archive logs followed by current ossec.log in chronological order."""
    base_dir = cfg["base_dir"]
    max_age = int(cfg.get("telemetry_max_age_seconds", 86400))
    max_days = int(cfg.get("telemetry_max_archive_days", 2))
    max_files = int(cfg.get("telemetry_max_archive_files", 4))
    max_archive_bytes = int(cfg.get("telemetry_max_archive_bytes", 2097152))

    archive_paths = discover_rotated_ossec_archives(
        base_dir=base_dir,
        now_epoch=now_epoch,
        max_age_seconds=max_age,
        max_archive_days=max_days,
        max_archive_files=max_files,
        endpoint_tz=endpoint_tz,
    )

    entries: list[tuple[float | None, str]] = []
    archives_read: list[str] = []
    for apath in archive_paths:
        txt = read_bounded_archive_text(apath, max_bytes=max_archive_bytes)
        if txt is not None:
            archives_read.append(os.path.relpath(apath, base_dir))
            entries.extend(parse_ossec_log_entries(txt, endpoint_tz=endpoint_tz))

    current_log_path = os.path.join(base_dir, "logs", "ossec.log")
    current_tail = read_tail_text(current_log_path, max_bytes=524288)
    if current_tail is not None:
        entries.extend(parse_ossec_log_entries(current_tail, endpoint_tz=endpoint_tz))

    meta = {
        "current_log_readable": current_tail is not None,
        "archives_scanned": archives_read,
        "any_log_readable": (current_tail is not None) or bool(archives_read),
    }
    return entries, meta


def get_systemd_service_start_epoch(cfg: dict, now_epoch: float) -> float | None:
    """Return current wazuh-agent.service start epoch (timezone-independent via monotonic clock)."""
    if cfg.get("service_start_epoch") is not None:
        return float(cfg["service_start_epoch"])
    rc, out, _ = run_cmd(["systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "wazuh-agent"])
    if rc != 0:
        return None
    val = out.strip()
    if not val.isdigit():
        return None
    mono_usec = int(val)
    if mono_usec <= 0:
        return None
    elapsed = time.monotonic() - (mono_usec / 1_000_000.0)
    if elapsed < 0:
        return None
    return now_epoch - elapsed


def split_fresh_and_stale_entries(
    entries: list[tuple[float | None, str]],
    daemon_names: str | tuple[str, ...] | None,
    now_epoch: float,
    max_age_seconds: int,
    service_start_epoch: float | None,
) -> tuple[list[str], list[str]]:
    """Separate current-session fresh log lines from pre-restart or expired stale log lines."""
    if not entries:
        return [], []

    session_start_idx = 0
    if daemon_names:
        names = (daemon_names,) if isinstance(daemon_names, str) else tuple(daemon_names)
        escaped = "|".join(re.escape(n) for n in names)
        start_re = re.compile(rf"\b(?:{escaped}): INFO: Started \(pid: (\d+)\)\.")
        last_start_pid: str | None = None
        for idx, (_, line) in enumerate(entries):
            m = start_re.search(line)
            if m:
                pid = m.group(1)
                if pid != last_start_pid:
                    session_start_idx = idx
                    last_start_pid = pid

    floors: list[float] = []
    if service_start_epoch is not None:
        floors.append(service_start_epoch - 5.0)
    if max_age_seconds > 0:
        floors.append(now_epoch - float(max_age_seconds))
    min_epoch = max(floors) if floors else None

    fresh: list[str] = []
    stale: list[str] = []
    for idx, (ts, line) in enumerate(entries):
        if idx < session_start_idx:
            stale.append(line)
        elif ts is not None and min_epoch is not None and ts < min_epoch:
            stale.append(line)
        else:
            fresh.append(line)
    return fresh, stale


def read_logcollector_state(
    base_dir: str,
    now_epoch: float,
    max_age_seconds: int,
    service_start_epoch: float | None,
) -> dict:
    """Read /var/ossec/var/run/wazuh-logcollector.state (JSON) and check freshness."""
    state_path = os.path.join(base_dir, "var", "run", "wazuh-logcollector.state")
    info = {
        "exists": False,
        "fresh": False,
        "stale": False,
        "monitored_locations": 0,
        "total_events": 0,
        "total_bytes": 0,
        "total_drops": 0,
        "end_utc": "",
    }
    if not os.path.isfile(state_path):
        return info
    info["exists"] = True
    raw = read_tail_text(state_path, max_bytes=262144)
    if not raw:
        return info
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return info

    section = data.get("global") if isinstance(data, dict) else None
    if not isinstance(section, dict):
        return info

    end_str = str(section.get("end", "")).strip()
    info["end_utc"] = end_str
    state_epoch: float | None = None
    if end_str:
        try:
            dt = datetime.datetime.strptime(end_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
            state_epoch = dt.timestamp()
        except ValueError:
            state_epoch = None
    if state_epoch is None:
        try:
            state_epoch = os.stat(state_path).st_mtime
        except OSError:
            state_epoch = None

    floors: list[float] = []
    if service_start_epoch is not None:
        floors.append(service_start_epoch - 5.0)
    if max_age_seconds > 0:
        floors.append(now_epoch - float(max_age_seconds))
    min_epoch = max(floors) if floors else None

    if state_epoch is not None and min_epoch is not None and state_epoch < min_epoch:
        info["stale"] = True
        info["fresh"] = False
    else:
        info["fresh"] = True

    files = section.get("files") or []
    if isinstance(files, list):
        info["monitored_locations"] = len(files)
        for entry in files:
            if not isinstance(entry, dict):
                continue
            info["total_events"] += int(entry.get("events") or 0)
            info["total_bytes"] += int(entry.get("bytes") or 0)
            for tgt in entry.get("targets") or []:
                if isinstance(tgt, dict):
                    info["total_drops"] += int(tgt.get("drops") or 0)
    return info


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


def check_layer3_service(
    cfg: dict,
    installed: bool,
    identity_state: str,
    ossec_conf_text: str,
    now_epoch: float | None = None,
) -> tuple[dict, dict]:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]
    now_ts = float(now_epoch) if now_epoch is not None else float(cfg.get("reference_now_epoch", time.time()))
    service_ctx: dict = {
        "service_active": False,
        "daemons_running": set(),
        "agent_connected": False,
        "agent_status": "missing",
        "agent_msg_count": None,
        "service_start_epoch": None,
    }

    if not installed or (identity_state == "installed_not_enrolled" and not cfg["require_enrolled"]):
        reason = "wazuh-agent is not installed." if not installed else "Host is intentionally un-enrolled (require_enrolled=false)."
        for key in ("systemd_unit", "wazuh_daemons", "agent_connection", "manager_endpoint_configured"):
            checks[key] = make_check("not_applicable", reason)
        return checks, service_ctx

    # 1. systemd unit enabled & active
    act_rc, act_out, _ = run_cmd(["systemctl", "is-active", "wazuh-agent"])
    en_rc, en_out, _ = run_cmd(["systemctl", "is-enabled", "wazuh-agent"])
    active_state = act_out.strip() or f"rc={act_rc}"
    enabled_state = en_out.strip() or f"rc={en_rc}"
    service_ctx["service_active"] = (act_rc == 0 and active_state == "active")
    if service_ctx["service_active"]:
        service_ctx["service_start_epoch"] = get_systemd_service_start_epoch(cfg, now_ts)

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
        service_ctx["daemons_running"] = set(running)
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
    agentd_running = service_ctx["service_active"] and ("wazuh-agentd" in service_ctx["daemons_running"])
    retries = max(1, int(cfg["connect_retries"])) if agentd_running else 1
    delay = max(0, int(cfg["connect_delay"])) if agentd_running else 0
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
    msg_count_raw = parsed_state.get("msg_count", "")
    msg_count: int | None = int(msg_count_raw) if msg_count_raw.isdigit() else None
    service_ctx["agent_status"] = conn_status
    service_ctx["agent_msg_count"] = msg_count

    conn_facts = {
        "status": conn_status,
        "last_keepalive": parsed_state.get("last_keepalive", ""),
        "last_ack": parsed_state.get("last_ack", ""),
        "msg_count": msg_count,
        "agentd_running": agentd_running,
    }
    if not agentd_running:
        service_ctx["agent_connected"] = False
        checks["agent_connection"] = make_check(
            "failed",
            f"wazuh-agentd is not running (service_active={service_ctx['service_active']}); "
            f"wazuh-agentd.state (status='{conn_status}') cannot prove live Manager connectivity.",
            conn_facts,
        )
    elif not state_exists:
        service_ctx["agent_connected"] = False
        checks["agent_connection"] = make_check(
            "unavailable",
            f"State file {state_file} does not exist yet.",
            conn_facts,
        )
    elif conn_status == "connected":
        service_ctx["agent_connected"] = True
        checks["agent_connection"] = make_check(
            "passed",
            "wazuh-agentd reports status='connected' to Wazuh Manager.",
            conn_facts,
        )
    else:
        service_ctx["agent_connected"] = False
        checks["agent_connection"] = make_check(
            "failed",
            f"wazuh-agentd status is '{conn_status}' (expected 'connected').",
            conn_facts,
        )

    # 4. Configured Manager endpoint present and non-placeholder in ossec.conf (no hardcoded address!)
    configured_ep = extract_configured_manager_endpoint(ossec_conf_text)
    configured_host = extract_endpoint_host(configured_ep)
    expected_mgr = cfg.get("expected_manager_address", "").strip()
    expected_host = extract_endpoint_host(expected_mgr) if expected_mgr else ""
    is_placeholder, placeholder_reason = is_placeholder_manager_endpoint(configured_ep)

    if not configured_ep:
        checks["manager_endpoint_configured"] = make_check(
            "failed",
            "No Manager endpoint/address found in /var/ossec/etc/ossec.conf.",
        )
    elif is_placeholder:
        checks["manager_endpoint_configured"] = make_check(
            "failed",
            f"Manager endpoint '{configured_ep}' in ossec.conf is a placeholder/invalid endpoint ({placeholder_reason}).",
            {"configured_endpoint": configured_ep, "configured_host": configured_host, "placeholder_reason": placeholder_reason},
        )
    elif expected_host and expected_host.lower() != configured_host.lower():
        checks["manager_endpoint_configured"] = make_check(
            "failed",
            f"Configured ossec.conf endpoint '{configured_ep}' (host '{configured_host}') differs from optional expected '{expected_mgr}'.",
            {"configured_endpoint": configured_ep, "configured_host": configured_host, "expected_manager_address": expected_mgr},
        )
    else:
        checks["manager_endpoint_configured"] = make_check(
            "passed",
            f"Manager endpoint configured in ossec.conf: '{configured_ep}'.",
            {"configured_endpoint": configured_ep, "configured_host": configured_host},
        )

    return checks, service_ctx


def check_layer4_config(
    cfg: dict,
    installed: bool,
    ossec_conf_text: str,
    ossec_log_tail: str | None,
    identity_state: str = "enrolled_complete",
    service_ctx: dict | None = None,
    now_epoch: float | None = None,
    log_entries: list[tuple[float | None, str]] | None = None,
    endpoint_tz: datetime.tzinfo | None = None,
) -> dict:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]
    now_ts = float(now_epoch) if now_epoch is not None else float(cfg.get("reference_now_epoch", time.time()))
    max_age = int(cfg.get("telemetry_max_age_seconds", 86400))
    svc_start = service_ctx.get("service_start_epoch") if service_ctx else cfg.get("service_start_epoch")
    tz = endpoint_tz or resolve_endpoint_tz(cfg)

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

    # 2. Central agent.conf sync & fresh error check
    if identity_state == "installed_not_enrolled" and not cfg.get("require_enrolled", True):
        checks["central_agent_conf_sync"] = make_check(
            "not_applicable",
            "Host is intentionally un-enrolled (require_enrolled=false).",
        )
    else:
        agent_conf_path = os.path.join(base_dir, "etc", "shared", "agent.conf")
        ac_stat = lstat_info(agent_conf_path)
        entries = log_entries if log_entries is not None else parse_ossec_log_entries(ossec_log_tail, endpoint_tz=tz)
        fresh_lines, _ = split_fresh_and_stale_entries(entries, None, now_ts, max_age, svc_start)
        fresh_text = "\n".join(fresh_lines)
        conf_errors = []
        if fresh_text:
            for pat in AGENT_CONF_ERROR_PATTERNS:
                if pat in fresh_text:
                    conf_errors.append(pat)

        if conf_errors:
            checks["central_agent_conf_sync"] = make_check(
                "failed",
                f"Detected centralized configuration error(s) in current ossec.log: {', '.join(conf_errors)}.",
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
                f"etc/shared/agent.conf present ({ac_stat['size']} bytes) with no parse/rejection errors in current ossec.log.",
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


def _find_last_match(lines: list[str], patterns: list[str]) -> str | None:
    """Return the most recent line matching any regex in patterns, or None."""
    compiled = [re.compile(p) for p in patterns]
    for line in reversed(lines):
        for pat in compiled:
            if pat.search(line):
                return line.strip()
    return None


def check_layer5_telemetry(
    cfg: dict,
    installed: bool,
    identity_state: str,
    xml_texts: list[str],
    ossec_log_tail: str | None,
    service_ctx: dict | None = None,
    now_epoch: float | None = None,
    log_entries: list[tuple[float | None, str]] | None = None,
    log_sources: dict | None = None,
    endpoint_tz: datetime.tzinfo | None = None,
) -> dict:
    checks: dict[str, dict] = {}
    base_dir = cfg["base_dir"]
    now_ts = float(now_epoch) if now_epoch is not None else float(cfg.get("reference_now_epoch", time.time()))
    max_age = int(cfg.get("telemetry_max_age_seconds", 86400))
    require_delivery = bool(cfg.get("require_telemetry_delivery", False))
    tz = endpoint_tz or resolve_endpoint_tz(cfg)

    if service_ctx is None:
        service_ctx = {
            "service_active": True,
            "daemons_running": set(DAEMONS),
            "agent_connected": True,
            "agent_status": "connected",
            "agent_msg_count": None,
            "service_start_epoch": cfg.get("service_start_epoch"),
        }

    svc_active = bool(service_ctx.get("service_active", False))
    daemons_running = set(service_ctx.get("daemons_running") or set())
    agent_connected = bool(service_ctx.get("agent_connected", False))
    svc_start = service_ctx.get("service_start_epoch")

    runtime_keys = (
        "sca_telemetry",
        "syscollector_telemetry",
        "fim_telemetry",
        "fim_ebpf_whodata",
        "logcollector_telemetry",
        "rootcheck_telemetry",
    )

    if not cfg["check_telemetry"]:
        for key in ("stock_cis_sca_policy",) + runtime_keys:
            checks[key] = make_check("disabled", "Telemetry checks disabled by wazuh_validation_check_telemetry=false.")
        return checks

    if not installed:
        for key in ("stock_cis_sca_policy",) + runtime_keys:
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

    # Respect enrollment state before trusting any runtime telemetry logs
    if identity_state == "installed_not_enrolled":
        reason = (
            "Host is intentionally un-enrolled (require_enrolled=false)."
            if not cfg.get("require_enrolled", True)
            else "Agent is not enrolled (identity_state=installed_not_enrolled); telemetry validation skipped."
        )
        for key in runtime_keys:
            checks[key] = make_check("not_applicable", reason)
        return checks

    if identity_state != "enrolled_complete":
        for key in runtime_keys:
            checks[key] = make_check(
                "unavailable",
                f"Telemetry cannot be trusted while agent identity is '{identity_state}'.",
            )
        return checks

    if log_entries is None:
        entries = parse_ossec_log_entries(ossec_log_tail, endpoint_tz=tz)
        sources_meta = {
            "current_log_readable": ossec_log_tail is not None,
            "archives_scanned": [],
            "any_log_readable": ossec_log_tail is not None,
        }
    else:
        entries = log_entries
        sources_meta = log_sources or {
            "current_log_readable": ossec_log_tail is not None,
            "archives_scanned": [],
            "any_log_readable": bool(entries) or (ossec_log_tail is not None),
        }

    archives_scanned = list(sources_meta.get("archives_scanned") or [])
    any_log_readable = bool(sources_meta.get("any_log_readable", False))

    def eval_four_stage_module(
        *,
        label: str,
        owning_daemon: str,
        session_daemons: tuple[str, ...],
        section: str | None,
        wodle_name: str | None,
        delivery_model: str,
        startup_patterns: list[str],
        scan_patterns: list[str],
        sync_patterns: list[str],
        confirmed_delivery_patterns: list[str],
        disabled_log_patterns: list[str] | None = None,
        deferred_log_patterns: list[str] | None = None,
    ) -> dict:
        # 1. Config-disabled check always takes precedence (even if service stopped or old logs exist)
        if section is not None and check_section_disabled(xml_texts, section, wodle_name=wodle_name) is True:
            return make_check(
                "disabled",
                f"{label} is explicitly disabled in effective agent configuration.",
                {"owning_daemon": owning_daemon, "config_disabled": True},
            )

        # 2. Service & owning daemon liveness check (never treat old logs as passed when stopped)
        daemon_running = svc_active and (owning_daemon in daemons_running)
        if not daemon_running:
            return make_check(
                "unavailable",
                f"{label} cannot be verified because {owning_daemon} / wazuh-agent.service is not running.",
                {
                    "owning_daemon": owning_daemon,
                    "service_running": False,
                    "agent_connected": agent_connected,
                    "delivery_verification": delivery_model,
                    "freshness": "none",
                    "evidence_level": "none",
                    "stages": {
                        "startup": False,
                        "scan": False,
                        "synchronization": False,
                        "confirmed_delivery": False,
                    },
                    "archives_scanned": archives_scanned,
                },
            )

        if not any_log_readable:
            return make_check(
                "unavailable",
                f"Neither {os.path.join(base_dir, 'logs', 'ossec.log')} nor recent rotated archives are readable yet.",
                {
                    "owning_daemon": owning_daemon,
                    "service_running": True,
                    "agent_connected": agent_connected,
                    "delivery_verification": delivery_model,
                    "freshness": "none",
                    "evidence_level": "none",
                    "stages": {
                        "startup": False,
                        "scan": False,
                        "synchronization": False,
                        "confirmed_delivery": False,
                    },
                    "archives_scanned": archives_scanned,
                },
            )

        fresh_lines, stale_lines = split_fresh_and_stale_entries(
            entries, session_daemons, now_ts, max_age, svc_start
        )

        # 3. Runtime disabled log message in current session
        if disabled_log_patterns and _find_last_match(fresh_lines, disabled_log_patterns):
            return make_check(
                "disabled",
                f"{label} reported itself disabled in current ossec.log session.",
                {"owning_daemon": owning_daemon, "service_running": True},
            )

        startup_ev = _find_last_match(fresh_lines, startup_patterns) if startup_patterns else None
        scan_ev = _find_last_match(fresh_lines, scan_patterns) if scan_patterns else None
        sync_ev = _find_last_match(fresh_lines, sync_patterns) if sync_patterns else None
        delivery_ev = _find_last_match(fresh_lines, confirmed_delivery_patterns) if confirmed_delivery_patterns else None
        deferred_ev = _find_last_match(fresh_lines, deferred_log_patterns) if deferred_log_patterns else None

        stale_ev = _find_last_match(
            stale_lines,
            confirmed_delivery_patterns + sync_patterns + scan_patterns + startup_patterns,
        )

        has_startup = bool(startup_ev or scan_ev or sync_ev or delivery_ev)
        has_scan = bool(scan_ev)
        has_sync = bool(sync_ev or delivery_ev)
        # Confirmed delivery requires an explicit sync-protocol completion log AND live Manager connection;
        # never fabricated from local counters or connectivity alone.
        has_confirmed_delivery = bool(delivery_model == "sync_protocol" and delivery_ev and agent_connected)

        facts = {
            "owning_daemon": owning_daemon,
            "service_running": True,
            "agent_connected": agent_connected,
            "delivery_verification": delivery_model,
            "stages": {
                "startup": has_startup,
                "scan": has_scan,
                "synchronization": has_sync,
                "confirmed_delivery": has_confirmed_delivery,
            },
            "stale_evidence_detected": bool(stale_ev),
            "sync_deferred": bool(deferred_ev),
            "archives_scanned": archives_scanned,
        }

        if has_confirmed_delivery:
            facts["freshness"] = "fresh"
            facts["evidence_level"] = "confirmed_delivery"
            return make_check(
                "passed",
                f"{label} scan/sync and Manager sync-protocol delivery confirmed in current session.",
                facts,
            )

        if has_sync:
            facts["freshness"] = "fresh"
            facts["evidence_level"] = "synchronization"
            if not agent_connected:
                return make_check(
                    "unavailable",
                    f"{label} synchronization activity observed, but Manager delivery cannot be confirmed while agent is disconnected.",
                    facts,
                )
            if require_delivery:
                return make_check(
                    "unavailable",
                    f"{label} synchronization cycle observed, but no confirmed data delivery ('finished successfully') occurred within the freshness window.",
                    facts,
                )
            return make_check(
                "passed",
                f"{label} synchronization cycle verified in current session (no new delta delivery confirmed in freshness window).",
                facts,
            )

        if has_scan:
            facts["freshness"] = "fresh"
            facts["evidence_level"] = "scan"
            if not agent_connected:
                return make_check(
                    "unavailable",
                    f"{label} local scan observed, but agent is disconnected from Wazuh Manager.",
                    facts,
                )
            if require_delivery:
                if delivery_model == "endpoint_local_only":
                    return make_check(
                        "unavailable",
                        f"{label} local scan verified, but Manager receipt cannot be confirmed from endpoint-only telemetry.",
                        facts,
                    )
                return make_check(
                    "unavailable",
                    f"{label} local scan observed in current session, awaiting Manager sync-protocol delivery confirmation.",
                    facts,
                )
            if delivery_model == "endpoint_local_only":
                return make_check(
                    "passed",
                    f"{label} local scan verified on connected agent (Manager receipt is not verifiable from endpoint-only logs).",
                    facts,
                )
            return make_check(
                "passed",
                f"{label} scan observed in current session (Manager synchronization/delivery not yet observed).",
                facts,
            )

        if has_startup:
            facts["freshness"] = "fresh"
            facts["evidence_level"] = "startup"
            return make_check(
                "unavailable",
                f"{label} startup observed, but no scan, synchronization, or delivery recorded yet (startup alone is not proof of collection or delivery).",
                facts,
            )

        if stale_ev:
            facts["freshness"] = "stale"
            facts["evidence_level"] = "stale"
            return make_check(
                "unavailable",
                f"Only stale pre-restart or expired {label} log evidence found; no fresh activity in current session.",
                facts,
            )

        facts["freshness"] = "none"
        facts["evidence_level"] = "none"
        return make_check(
            "unavailable",
            f"No {label} scan, synchronization, or delivery evidence found in current freshness window.",
            facts,
        )

    # SCA — verified against wazuh/wazuh@v5.0.0 src/wazuh_modules/sca/sca_impl/src/sca_impl.cpp
    checks["sca_telemetry"] = eval_four_stage_module(
        label="SCA",
        owning_daemon="wazuh-modulesd",
        session_daemons=("wazuh-modulesd",),
        section="sca",
        wodle_name=None,
        delivery_model="sync_protocol",
        startup_patterns=[
            r"wazuh-modulesd:sca: INFO: (Module started|Loaded policy|Policy .* loaded)",
        ],
        scan_patterns=[
            r"wazuh-modulesd:sca: INFO: (Scan started\.|Scan ended\.|Starting evaluation of policy|Evaluation finished)",
        ],
        sync_patterns=[
            r"wazuh-modulesd:sca: INFO: (Starting SCA synchronization\.|SCA synchronization finished: nothing to send\.)",
        ],
        confirmed_delivery_patterns=[
            r"wazuh-modulesd:sca: INFO: (SCA synchronization finished successfully\.|Recovery of index .* completed\.)",
        ],
        disabled_log_patterns=[
            r"wazuh-modulesd:sca: INFO: SCA module is disabled\.",
        ],
        deferred_log_patterns=[
            r"wazuh-modulesd:sca: (INFO|WARNING|ERROR): SCA .* deferred:",
        ],
    )

    # Syscollector — verified against wazuh/wazuh@v5.0.0 src/wazuh_modules/syscollector/src/syscollectorImp.cpp
    checks["syscollector_telemetry"] = eval_four_stage_module(
        label="Syscollector",
        owning_daemon="wazuh-modulesd",
        session_daemons=("wazuh-modulesd",),
        section="wodle",
        wodle_name="syscollector",
        delivery_model="sync_protocol",
        startup_patterns=[
            r"wazuh-modulesd:syscollector: INFO: Module started\.?",
        ],
        scan_patterns=[
            r"wazuh-modulesd:syscollector: INFO: (Starting evaluation\.|Evaluation finished\.)",
        ],
        sync_patterns=[
            r"wazuh-modulesd:syscollector: INFO: (Starting inventory synchronization\.|Syscollector synchronization process finished: nothing to send\.)",
        ],
        confirmed_delivery_patterns=[
            r"wazuh-modulesd:syscollector: INFO: (Syscollector synchronization process finished successfully\.|VD first sync completed, metadata marker persisted\.|Syscollector flush completed successfully|Recovery of index .* completed\.)",
        ],
        disabled_log_patterns=[
            r"wazuh-modulesd:syscollector: INFO: All collectors are disabled\.",
        ],
        deferred_log_patterns=[
            r"wazuh-modulesd:syscollector: (INFO|WARNING|ERROR): Syscollector .* deferred",
        ],
    )

    # FIM (syscheckd) — verified against wazuh/wazuh@v5.0.0 src/syscheckd/src/run_check.c & live Debian 13.8 logs
    checks["fim_telemetry"] = eval_four_stage_module(
        label="FIM (syscheck)",
        owning_daemon="wazuh-syscheckd",
        session_daemons=("wazuh-syscheckd",),
        section="syscheck",
        wodle_name=None,
        delivery_model="sync_protocol",
        startup_patterns=[
            r"wazuh-syscheckd: INFO: (Started \(pid: \d+\)\.|(\(6000\)|\(6003\)|\(6012\)|\(6019\)):)",
        ],
        scan_patterns=[
            r"wazuh-syscheckd: INFO: \((6008|6009)\):",
        ],
        sync_patterns=[
            r"wazuh-syscheckd: INFO: (Starting FIM synchronization.*|FIM synchronization( requested by agent-info)? finished: nothing to send\.)",
        ],
        confirmed_delivery_patterns=[
            r"wazuh-syscheckd: INFO: (FIM synchronization( requested by agent-info)? finished successfully\.|Recovery of index '.*' completed\.)",
        ],
        disabled_log_patterns=[
            r"wazuh-syscheckd: INFO: (\(6001\): File integrity monitoring disabled\.|Syscheck is disabled\.)",
        ],
        deferred_log_patterns=[
            r"wazuh-syscheckd: (INFO|WARNING|ERROR): FIM synchronization.* deferred:",
        ],
    )

    # FIM eBPF who-data check: respects syscheck disabled, daemon liveness, and fresh session logs
    ebpf_configured = any(re.search(r"<\s*provider\s*>\s*ebpf\s*<\s*/\s*provider\s*>", strip_xml_comments(t), re.I) for t in xml_texts)
    syscheck_disabled = check_section_disabled(xml_texts, "syscheck") is True
    syscheck_running = svc_active and ("wazuh-syscheckd" in daemons_running)
    if syscheck_disabled and ebpf_configured:
        checks["fim_ebpf_whodata"] = make_check(
            "disabled",
            "FIM (syscheck) is disabled in effective agent configuration.",
        )
    elif not ebpf_configured and not syscheck_running:
        checks["fim_ebpf_whodata"] = make_check(
            "not_applicable",
            "FIM eBPF who-data provider is not configured on this endpoint.",
        )
    elif not syscheck_running:
        checks["fim_ebpf_whodata"] = make_check(
            "unavailable",
            "FIM eBPF who-data is configured, but wazuh-syscheckd / wazuh-agent.service is not running.",
        )
    else:
        fim_fresh, _ = split_fresh_and_stale_entries(entries, ("wazuh-syscheckd",), now_ts, max_age, svc_start)
        ebpf_ok = bool(_find_last_match(fim_fresh, [r"wazuh-syscheckd:.*\(6048\)"]))
        ebpf_fallback = bool(_find_last_match(fim_fresh, [r"wazuh-syscheckd:.*\(6959\)"]))
        if ebpf_fallback:
            checks["fim_ebpf_whodata"] = make_check(
                "failed",
                "FIM eBPF who-data healthcheck failed and fell back to audit (log code 6959).",
            )
        elif ebpf_ok:
            checks["fim_ebpf_whodata"] = make_check(
                "passed",
                "FIM eBPF who-data healthcheck succeeded in current session (log code 6048).",
            )
        elif ebpf_configured:
            checks["fim_ebpf_whodata"] = make_check(
                "unavailable",
                "FIM eBPF who-data is configured, but log code (6048) has not been observed in current session yet.",
            )
        else:
            checks["fim_ebpf_whodata"] = make_check(
                "not_applicable",
                "FIM eBPF who-data provider is not configured on this endpoint.",
            )

    # Logcollector — verified against wazuh/wazuh@v5.0.0 logcollector.c + state.c
    # Endpoint-local state proves startup and local collection only; it does NOT claim Manager receipt.
    lc_has_localfiles = has_configured_localfiles(xml_texts)
    lc_running = svc_active and ("wazuh-logcollector" in daemons_running)
    if xml_texts and not lc_has_localfiles:
        checks["logcollector_telemetry"] = make_check(
            "disabled",
            "No <localfile> inputs are configured in effective agent configuration.",
            {"owning_daemon": "wazuh-logcollector", "config_disabled": True},
        )
    elif not lc_running:
        checks["logcollector_telemetry"] = make_check(
            "unavailable",
            "Logcollector cannot be verified because wazuh-logcollector / wazuh-agent.service is not running.",
            {
                "owning_daemon": "wazuh-logcollector",
                "service_running": False,
                "agent_connected": agent_connected,
                "delivery_verification": "endpoint_local_only",
                "freshness": "none",
                "evidence_level": "none",
                "stages": {
                    "startup": False,
                    "scan": False,
                    "synchronization": False,
                    "confirmed_delivery": False,
                },
                "archives_scanned": archives_scanned,
            },
        )
    else:
        lc_fresh, lc_stale = split_fresh_and_stale_entries(entries, ("wazuh-logcollector",), now_ts, max_age, svc_start)
        lc_startup_patterns = [
            r"wazuh-logcollector: INFO: Started \(pid: \d+\)\.",
            r"wazuh-logcollector: INFO: Startup completed\.",
            r"wazuh-logcollector: INFO: \((1950|1951|1952|1957|9203)\):",
        ]
        lc_startup_ev = _find_last_match(lc_fresh, lc_startup_patterns)
        lc_stale_ev = _find_last_match(lc_stale, lc_startup_patterns)
        lc_state = read_logcollector_state(base_dir, now_ts, max_age, svc_start)

        has_startup = bool(lc_startup_ev) or (lc_state["fresh"] and lc_state["monitored_locations"] > 0)
        has_collection = bool(lc_state["fresh"] and (lc_state["total_events"] > 0 or lc_state["total_bytes"] > 0))
        all_dropped = bool(has_collection and lc_state["total_events"] > 0 and lc_state["total_drops"] >= lc_state["total_events"])
        stale_detected = bool(lc_stale_ev) or bool(lc_state["stale"])

        lc_facts = {
            "owning_daemon": "wazuh-logcollector",
            "service_running": True,
            "agent_connected": agent_connected,
            "delivery_verification": "endpoint_local_only",
            "stages": {
                "startup": has_startup,
                "scan": has_collection,
                "synchronization": False,
                "confirmed_delivery": False,
            },
            "state_file_exists": lc_state["exists"],
            "state_file_fresh": lc_state["fresh"],
            "monitored_locations": lc_state["monitored_locations"],
            "total_events": lc_state["total_events"],
            "total_bytes": lc_state["total_bytes"],
            "total_drops": lc_state["total_drops"],
            "stale_evidence_detected": stale_detected,
            "archives_scanned": archives_scanned,
        }

        if all_dropped:
            lc_facts["freshness"] = "fresh"
            lc_facts["evidence_level"] = "scan"
            checks["logcollector_telemetry"] = make_check(
                "failed",
                f"Logcollector collected {lc_state['total_events']} event(s) but dropped {lc_state['total_drops']} (100% dropped).",
                lc_facts,
            )
        elif has_collection:
            lc_facts["freshness"] = "fresh"
            lc_facts["evidence_level"] = "scan"
            if not agent_connected:
                checks["logcollector_telemetry"] = make_check(
                    "unavailable",
                    f"Logcollector collected {lc_state['total_events']} event(s) locally, but agent is disconnected from Wazuh Manager.",
                    lc_facts,
                )
            elif require_delivery:
                checks["logcollector_telemetry"] = make_check(
                    "unavailable",
                    f"Logcollector collected {lc_state['total_events']} event(s) locally, but Manager receipt cannot be confirmed from endpoint-only state.",
                    lc_facts,
                )
            else:
                checks["logcollector_telemetry"] = make_check(
                    "passed",
                    f"Logcollector collected {lc_state['total_events']} event(s) ({lc_state['total_bytes']} bytes, {lc_state['total_drops']} drops) locally on connected agent (Manager receipt is not verifiable from endpoint-only state).",
                    lc_facts,
                )
        elif has_startup:
            lc_facts["freshness"] = "fresh"
            lc_facts["evidence_level"] = "startup"
            checks["logcollector_telemetry"] = make_check(
                "unavailable",
                "Logcollector startup completed, but no collected log events observed in fresh wazuh-logcollector.state yet (startup alone is not proof of collection or delivery).",
                lc_facts,
            )
        elif stale_detected:
            lc_facts["freshness"] = "stale"
            lc_facts["evidence_level"] = "stale"
            checks["logcollector_telemetry"] = make_check(
                "unavailable",
                "Only stale pre-restart or expired Logcollector evidence found; no fresh collection in current session.",
                lc_facts,
            )
        else:
            lc_facts["freshness"] = "none"
            lc_facts["evidence_level"] = "none"
            checks["logcollector_telemetry"] = make_check(
                "unavailable",
                "No Logcollector startup or event collection evidence found in current session yet.",
                lc_facts,
            )

    # Rootcheck — verified against live Debian 13.8 Wazuh 5.0.0 logs (`wazuh-rootcheck: INFO: ...`)
    # Runs inside wazuh-syscheckd; endpoint logs prove startup/scan only (never Manager receipt).
    checks["rootcheck_telemetry"] = eval_four_stage_module(
        label="Rootcheck",
        owning_daemon="wazuh-syscheckd",
        session_daemons=("wazuh-syscheckd", "wazuh-rootcheck"),
        section="rootcheck",
        wodle_name=None,
        delivery_model="endpoint_local_only",
        startup_patterns=[
            r"wazuh-rootcheck: INFO: (Started \(pid: \d+\)\.|Hidden process check:)",
            r"wazuh-syscheckd: INFO: Starting rootcheck real-time monitoring\.",
        ],
        scan_patterns=[
            r"(wazuh-rootcheck|wazuh-syscheckd|rootcheck): INFO: (Starting rootcheck scan\.?|Rootcheck scan ended\.?|Ending rootcheck scan\.?)",
        ],
        sync_patterns=[],
        confirmed_delivery_patterns=[],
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
    now_epoch = float(cfg.get("reference_now_epoch", time.time()))
    endpoint_tz = resolve_endpoint_tz(cfg)
    ossec_conf_path = os.path.join(base_dir, "etc", "ossec.conf")
    agent_conf_path = os.path.join(base_dir, "etc", "shared", "agent.conf")

    ossec_conf_text = read_tail_text(ossec_conf_path, max_bytes=262144) or ""
    agent_conf_text = read_tail_text(agent_conf_path, max_bytes=262144) or ""
    xml_texts = [t for t in (ossec_conf_text, agent_conf_text) if t]

    log_entries, log_sources = collect_wazuh_log_entries(cfg, now_epoch=now_epoch, endpoint_tz=endpoint_tz)

    layer1, installed = check_layer1_package(cfg)
    layer2, identity_state = check_layer2_identity(cfg, installed)
    layer3, service_ctx = check_layer3_service(cfg, installed, identity_state, ossec_conf_text, now_epoch=now_epoch)
    layer4 = check_layer4_config(
        cfg,
        installed,
        ossec_conf_text,
        None,
        identity_state=identity_state,
        service_ctx=service_ctx,
        now_epoch=now_epoch,
        log_entries=log_entries,
        endpoint_tz=endpoint_tz,
    )
    layer5 = check_layer5_telemetry(
        cfg,
        installed,
        identity_state,
        xml_texts,
        None,
        service_ctx=service_ctx,
        now_epoch=now_epoch,
        log_entries=log_entries,
        log_sources=log_sources,
        endpoint_tz=endpoint_tz,
    )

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
        "log_sources": log_sources,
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
