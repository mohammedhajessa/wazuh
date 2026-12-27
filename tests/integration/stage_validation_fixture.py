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
    now = float(sc["reference_now_epoch"])
    svc = float(sc["service_start_epoch"])
    sc_dir = os.path.join(root, sc["name"])
    ossec_dir = os.path.join(sc_dir, "ossec")
    stub_dir = os.path.join(sc_dir, "stubs")
    os.makedirs(stub_dir, exist_ok=True)

    log_mode = sc.get("log_mode", "full")
    if log_mode == "startup_only":
        log_txt = "\n".join([
            f"{tv.fmt_ossec_ts(svc + 1)} wazuh-agentd: INFO: Started (pid: 3001).",
            f"{tv.fmt_ossec_ts(svc + 2)} wazuh-logcollector: INFO: Started (pid: 3002).",
            f"{tv.fmt_ossec_ts(svc + 3)} wazuh-logcollector: INFO: Startup completed. Runtime-discovered files will be read from beginning.",
            f"{tv.fmt_ossec_ts(svc + 4)} wazuh-syscheckd: INFO: Started (pid: 3003).",
            f"{tv.fmt_ossec_ts(svc + 4)} wazuh-syscheckd: INFO: (6000): Starting daemon...",
            f"{tv.fmt_ossec_ts(svc + 5)} wazuh-modulesd: INFO: Started (pid: 3004).",
            f"{tv.fmt_ossec_ts(svc + 6)} wazuh-modulesd:sca: INFO: Module started.",
            f"{tv.fmt_ossec_ts(svc + 7)} wazuh-modulesd:syscollector: INFO: Module started.",
        ]) + "\n"
    elif log_mode == "stale_pre_restart":
        old = svc - 7200.0
        log_txt = (
            tv.make_full_wazuh5_log_fixture(old)
            + f"{tv.fmt_ossec_ts(svc + 1)} wazuh-agentd: INFO: Started (pid: 4001).\n"
            + f"{tv.fmt_ossec_ts(svc + 2)} wazuh-syscheckd: INFO: Started (pid: 4002).\n"
            + f"{tv.fmt_ossec_ts(svc + 3)} wazuh-modulesd: INFO: Started (pid: 4003).\n"
        )
    else:
        log_txt = tv.make_full_wazuh5_log_fixture(svc)

    lc_events = int(sc.get("lc_events", 18))
    lc_state = tv.make_logcollector_state_fixture(now - 15, events=lc_events, bytes_read=lc_events * 120)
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
