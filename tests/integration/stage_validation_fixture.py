#!/usr/bin/env python3
"""Helper script for tests/integration/test_wazuh_validation.yml.

Stages an isolated temporary mock Wazuh 5.0.0 directory tree and stub
dpkg-query / systemctl / wazuh-control binaries for read-only Ansible
integration testing. Never modifies any host OS or live Wazuh files.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path


def load_test_helpers():
    helper_path = Path(__file__).resolve().parent.parent / "test_wazuh_validation.py"
    spec = importlib.util.spec_from_file_location("test_wazuh_validation", helper_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def hash_tree(root: str) -> str:
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in sorted(os.walk(root)):
        dirnames.sort()
        for fname in sorted(filenames):
            fpath = os.path.join(dirpath, fname)
            digest.update(os.path.relpath(fpath, root).encode("utf-8"))
            if os.path.islink(fpath):
                digest.update(os.readlink(fpath).encode("utf-8"))
            else:
                with open(fpath, "rb") as fh:
                    digest.update(fh.read())
    return digest.hexdigest()


def stage(root: str, sc: dict) -> dict:
    tv = load_test_helpers()
    tz = tv.ZoneInfo("UTC") if tv.ZoneInfo is not None else tv.datetime.timezone.utc
    now = float(sc["reference_now_epoch"])
    svc = float(sc["service_start_epoch"])
    sc_dir = os.path.join(root, sc["name"])
    ossec_dir = os.path.join(sc_dir, "ossec")
    stub_dir = os.path.join(sc_dir, "stubs")
    os.makedirs(stub_dir, exist_ok=True)

    log_mode = sc.get("log_mode", "full")
    if log_mode == "startup_only":
        log_txt = "\n".join([
            f"{tv.fmt_ossec_ts(svc + 1, tz)} wazuh-agentd: INFO: Started (pid: 3001).",
            f"{tv.fmt_ossec_ts(svc + 2, tz)} wazuh-logcollector: INFO: Started (pid: 3002).",
            f"{tv.fmt_ossec_ts(svc + 3, tz)} wazuh-logcollector: INFO: Startup completed. Runtime-discovered files will be read from beginning.",
            f"{tv.fmt_ossec_ts(svc + 4, tz)} wazuh-rootcheck: INFO: Started (pid: 3003).",
            f"{tv.fmt_ossec_ts(svc + 4, tz)} wazuh-syscheckd: INFO: Started (pid: 3003).",
            f"{tv.fmt_ossec_ts(svc + 4, tz)} wazuh-syscheckd: INFO: (6000): Starting daemon...",
            f"{tv.fmt_ossec_ts(svc + 5, tz)} wazuh-modulesd: INFO: Started (pid: 3004).",
            f"{tv.fmt_ossec_ts(svc + 6, tz)} wazuh-modulesd:sca: INFO: Module started.",
            f"{tv.fmt_ossec_ts(svc + 7, tz)} wazuh-modulesd:syscollector: INFO: Module started.",
        ]) + "\n"
    elif log_mode == "stale_pre_restart":
        old = svc - 7200.0
        log_txt = (
            tv.make_full_wazuh5_log_fixture(old, tz=tz)
            + f"{tv.fmt_ossec_ts(svc + 1, tz)} wazuh-agentd: INFO: Started (pid: 4001).\n"
            + f"{tv.fmt_ossec_ts(svc + 2, tz)} wazuh-rootcheck: INFO: Started (pid: 4002).\n"
            + f"{tv.fmt_ossec_ts(svc + 2, tz)} wazuh-syscheckd: INFO: Started (pid: 4002).\n"
            + f"{tv.fmt_ossec_ts(svc + 3, tz)} wazuh-modulesd: INFO: Started (pid: 4003).\n"
        )
    elif log_mode == "midnight_rotated_gz":
        # Live Debian 13.8 pattern: Dec 27 14:18 archived into ossec-27.log.gz, checked Dec 28 06:34 UTC
        svc = tv.datetime.datetime(2026, 12, 27, 14, 18, 31, tzinfo=tz).timestamp()
        now = tv.datetime.datetime(2026, 12, 28, 6, 34, 0, tzinfo=tz).timestamp()
        log_txt = (
            "2026/12/28 06:28:43 wazuh-syscheckd: INFO: Starting FIM synchronization.\n"
            "2026/12/28 06:28:43 wazuh-syscheckd: INFO: FIM synchronization finished: nothing to send.\n"
        )
    elif log_mode == "stale_rotated_gz":
        # Archive from Dec 26 20:00 (> 24h old at Dec 28 06:34 UTC)
        now = tv.datetime.datetime(2026, 12, 28, 6, 34, 0, tzinfo=tz).timestamp()
        svc = now - 120.0
        log_txt = (
            f"{tv.fmt_ossec_ts(svc + 1, tz)} wazuh-agentd: INFO: Started (pid: 5001).\n"
            f"{tv.fmt_ossec_ts(svc + 2, tz)} wazuh-syscheckd: INFO: Started (pid: 5002).\n"
            f"{tv.fmt_ossec_ts(svc + 2, tz)} wazuh-rootcheck: INFO: Started (pid: 5002).\n"
            f"{tv.fmt_ossec_ts(svc + 3, tz)} wazuh-modulesd: INFO: Started (pid: 5003).\n"
        )
    else:
        log_txt = tv.make_full_wazuh5_log_fixture(svc, tz=tz)

    lc_events = int(sc.get("lc_events", 18))
    lc_end = (now - 15) if log_mode != "stale_rotated_gz" else (now - 100000)
    lc_state = tv.make_logcollector_state_fixture(lc_end, events=lc_events, bytes_read=lc_events * 120)
    cfg = tv.build_mock_env(
        ossec_dir,
        os_dist=sc["os_dist"],
        os_ver=sc["os_ver"],
        os_major=sc["os_major"],
        manager_endpoint=sc.get("manager_endpoint", "10.20.30.40:1517/wazuh-manager"),
        identity_mode=sc.get("identity_mode", "enrolled_complete"),
        agent_status=sc.get("agent_status", "connected"),
        ossec_log=log_txt,
        logcollector_state=lc_state,
        agent_conf=None if sc.get("identity_mode") == "installed_not_enrolled" else "<agent_config></agent_config>\n",
        sca_enabled=sc.get("sca_enabled", "yes"),
        include_localfile=sc.get("include_localfile", True),
        require_enrolled=sc.get("require_enrolled", True),
        reference_now_epoch=now,
        service_start_epoch=svc,
    )
    cfg["endpoint_timezone"] = "UTC"

    if log_mode == "midnight_rotated_gz":
        tv.write_rotated_archive(
            ossec_dir,
            tv.datetime.date(2026, 12, 27),
            tv.make_full_wazuh5_log_fixture(svc, tz=tz),
            compressed=True,
        )
    elif log_mode == "stale_rotated_gz":
        old_ts = tv.datetime.datetime(2026, 12, 27, 2, 0, 0, tzinfo=tz).timestamp()
        tv.write_rotated_archive(
            ossec_dir,
            tv.datetime.date(2026, 12, 27),
            tv.make_full_wazuh5_log_fixture(old_ts, tz=tz),
            compressed=True,
        )

    svc_active = sc.get("service_active", True)

    dpkg_stub = os.path.join(stub_dir, "dpkg-query")
    with open(dpkg_stub, "w", encoding="utf-8") as fh:
        fh.write('#!/bin/sh\necho "install ok installed|5.0.0-1"\n')
    os.chmod(dpkg_stub, 0o755)

    sys_stub = os.path.join(stub_dir, "systemctl")
    with open(sys_stub, "w", encoding="utf-8") as fh:
        if svc_active:
            fh.write('#!/bin/sh\ncase "$1" in\n  is-active) echo active; exit 0;;\n  is-enabled) echo enabled; exit 0;;\n  show) echo 0; exit 0;;\nesac\nexit 0\n')
        else:
            fh.write('#!/bin/sh\ncase "$1" in\n  is-active) echo inactive; exit 3;;\n  is-enabled) echo disabled; exit 1;;\n  show) echo 0; exit 0;;\nesac\nexit 1\n')
    os.chmod(sys_stub, 0o755)

    ctl_path = os.path.join(ossec_dir, "bin", "wazuh-control")
    with open(ctl_path, "w", encoding="utf-8") as fh:
        if svc_active:
            fh.write('#!/bin/sh\nfor d in wazuh-agentd wazuh-execd wazuh-logcollector wazuh-modulesd wazuh-syscheckd; do echo "$d is running..."; done\n')
        else:
            fh.write('#!/bin/sh\nfor d in wazuh-agentd wazuh-execd wazuh-logcollector wazuh-modulesd wazuh-syscheckd; do echo "$d not running..."; done\n')
    os.chmod(ctl_path, 0o755)

    return {"cfg": cfg, "stub_dir": stub_dir, "ossec_dir": ossec_dir}


def main() -> int:
    cmd = sys.argv[1]
    if cmd == "stage":
        result = stage(sys.argv[2], json.loads(sys.argv[3]))
        sys.stdout.write(json.dumps(result) + "\n")
    elif cmd == "hash":
        sys.stdout.write(hash_tree(sys.argv[2]) + "\n")
    else:
        raise SystemExit(f"Unknown command: {cmd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
