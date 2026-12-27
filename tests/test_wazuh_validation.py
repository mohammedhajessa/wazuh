#!/usr/bin/env python3
"""Unit and regression tests for SOC5 5-layer Wazuh 5.0.0 agent validation.

Uses actual Wazuh 5.0.0 log fixtures (verified against wazuh/wazuh@v5.0.0) and
isolated temporary directories with mocked command execution so all failure,
disconnected, stale-evidence, and inconsistent-identity scenarios are tested
safely without touching any live endpoint.

Run locally or on the Ansible Controller:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import datetime
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
VALIDATOR_PATH = REPO_ROOT / "roles" / "wazuh_validation" / "files" / "validate_wazuh_agent.py"


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_wazuh_agent", VALIDATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def fmt_ossec_ts(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch).strftime("%Y/%m/%d %H:%M:%S")


def fmt_utc_state_ts(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def build_mock_env(
    root: str,
    *,
    os_dist: str = "Debian",
    os_ver: str = "13.8",
    os_major: str = "13",
    manager_endpoint: str = "10.20.30.40:1517/wazuh-manager",
    identity_mode: str = "enrolled_complete",
    reenroll_mode: int = 0o640,
    agent_status: str = "connected",
    agent_msg_count: str | None = "42",
    create_state_file: bool = True,
    ossec_log: str | None = None,
    logcollector_state: dict | None = None,
    agent_conf: str | None = "<agent_config></agent_config>\n",
    sca_enabled: str = "yes",
    syscollector_disabled: str = "no",
    syscheck_disabled: str = "no",
    rootcheck_disabled: str = "no",
    include_localfile: bool = True,
    local_internal_options: str = "",
    require_enrolled: bool = True,
    require_delivery: bool = False,
    telemetry_max_age_seconds: int = 86400,
    reference_now_epoch: float = 1798400000.0,
    service_start_epoch: float | None = 1798399000.0,
) -> dict:
    """Create a complete isolated mock /var/ossec tree for safe read-only validator tests."""
    for rel in ("bin", "etc/certs", "etc/shared", "logs", "ruleset/sca", "var/run"):
        os.makedirs(os.path.join(root, rel), exist_ok=True)

    # Create mock daemon binaries + wazuh-control + wazuh-agent-auth
    for bin_name in (
        "wazuh-control",
        "wazuh-agent-auth",
        "wazuh-agentd",
        "wazuh-execd",
        "wazuh-logcollector",
        "wazuh-modulesd",
        "wazuh-syscheckd",
    ):
        p = os.path.join(root, "bin", bin_name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)

    # Stock CIS SCA policies for all 3 target OSs
    for policy in ("cis_ubuntu24-04.yml", "cis_ubuntu26-04.yml", "cis_debian13.yml"):
        with open(os.path.join(root, "ruleset", "sca", policy), "w", encoding="utf-8") as fh:
            fh.write(f"policy:\n  id: {policy}\n")

    # Local ossec.conf
    localfile_xml = (
        "  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n"
        if include_localfile
        else ""
    )
    ossec_conf = f"""<ossec_config>
  <agent>
    <manager>
      <endpoint>{manager_endpoint}</endpoint>
    </manager>
  </agent>
  <sca>
    <enabled>{sca_enabled}</enabled>
  </sca>
  <wodle name="syscollector">
    <disabled>{syscollector_disabled}</disabled>
  </wodle>
  <syscheck>
    <disabled>{syscheck_disabled}</disabled>
  </syscheck>
  <rootcheck>
    <disabled>{rootcheck_disabled}</disabled>
  </rootcheck>
{localfile_xml}</ossec_config>
"""
    with open(os.path.join(root, "etc", "ossec.conf"), "w", encoding="utf-8") as fh:
        fh.write(ossec_conf)

    if agent_conf is not None:
        with open(os.path.join(root, "etc", "shared", "agent.conf"), "w", encoding="utf-8") as fh:
            fh.write(agent_conf)

    if local_internal_options:
        with open(os.path.join(root, "etc", "local_internal_options.conf"), "w", encoding="utf-8") as fh:
            fh.write(local_internal_options)

    id_files = {
        "client_keys": os.path.join(root, "etc", "client.keys"),
        "root_ca": os.path.join(root, "etc", "certs", "root-ca.pem"),
        "anchor_committed": os.path.join(root, "etc", "certs", ".anchor-committed"),
        "reenroll_secret": os.path.join(root, "etc", "reenroll.secret"),
    }

    if identity_mode == "enrolled_complete":
        with open(id_files["client_keys"], "w", encoding="utf-8") as fh:
            fh.write("001 mock-host any synthetic-test-key\n")
        with open(id_files["root_ca"], "w", encoding="utf-8") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n")
        with open(id_files["anchor_committed"], "w", encoding="utf-8") as fh:
            fh.write("committed\n")
        with open(id_files["reenroll_secret"], "w", encoding="utf-8") as fh:
            fh.write("mock-secret-placeholder\n")
        os.chmod(id_files["reenroll_secret"], reenroll_mode)
    elif identity_mode == "installed_not_enrolled":
        with open(id_files["client_keys"], "w", encoding="utf-8") as fh:
            fh.write("")
        os.chmod(id_files["client_keys"], 0o640)
    elif identity_mode == "missing_anchor":
        with open(id_files["client_keys"], "w", encoding="utf-8") as fh:
            fh.write("001 mock-host any synthetic-test-key\n")
        with open(id_files["root_ca"], "w", encoding="utf-8") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n")
        with open(id_files["reenroll_secret"], "w", encoding="utf-8") as fh:
            fh.write("mock-secret-placeholder\n")
        os.chmod(id_files["reenroll_secret"], reenroll_mode)
    elif identity_mode == "client_keys_only":
        with open(id_files["client_keys"], "w", encoding="utf-8") as fh:
            fh.write("001 mock-host any synthetic-test-key\n")
    elif identity_mode == "symlink_client_keys":
        target = os.path.join(root, "etc", "rogue.keys")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("001 rogue any key\n")
        os.symlink(target, id_files["client_keys"])
        with open(id_files["root_ca"], "w", encoding="utf-8") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n")
        with open(id_files["anchor_committed"], "w", encoding="utf-8") as fh:
            fh.write("committed\n")
        with open(id_files["reenroll_secret"], "w", encoding="utf-8") as fh:
            fh.write("mock-secret-placeholder\n")
        os.chmod(id_files["reenroll_secret"], reenroll_mode)
    elif identity_mode == "bad_pem_root_ca":
        with open(id_files["client_keys"], "w", encoding="utf-8") as fh:
            fh.write("001 mock-host any synthetic-test-key\n")
        with open(id_files["root_ca"], "w", encoding="utf-8") as fh:
            fh.write("NOT A VALID PEM FILE\n")
        with open(id_files["anchor_committed"], "w", encoding="utf-8") as fh:
            fh.write("committed\n")
        with open(id_files["reenroll_secret"], "w", encoding="utf-8") as fh:
            fh.write("mock-secret-placeholder\n")
        os.chmod(id_files["reenroll_secret"], reenroll_mode)

    state_file = os.path.join(root, "var", "run", "wazuh-agentd.state")
    if create_state_file:
        lines = [
            f"status='{agent_status}'",
            "last_keepalive='2026-12-27 19:15:00'",
        ]
        if agent_msg_count is not None:
            lines.append(f"msg_count='{agent_msg_count}'")
        with open(state_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    if ossec_log is not None:
        with open(os.path.join(root, "logs", "ossec.log"), "w", encoding="utf-8") as fh:
            fh.write(ossec_log)

    if logcollector_state is not None:
        with open(os.path.join(root, "var", "run", "wazuh-logcollector.state"), "w", encoding="utf-8") as fh:
            json.dump(logcollector_state, fh)

    return {
        "host": f"lab-{os_dist.lower()}-{os_ver}",
        "os_distribution": os_dist,
        "os_version": os_ver,
        "os_major_version": os_major,
        "arch": "x86_64",
        "base_dir": root,
        "state_file": state_file,
        "identity_files": id_files,
        "expected_version": "5.0.0",
        "require_enrolled": require_enrolled,
        "require_apt_protection": False,
        "expected_local_internal_options": {},
        "expected_manager_address": "",
        "connect_retries": 1,
        "connect_delay": 0,
        "check_telemetry": True,
        "telemetry_max_age_seconds": telemetry_max_age_seconds,
        "require_telemetry_delivery": require_delivery,
        "fail_on_unavailable": False,
        "reference_now_epoch": reference_now_epoch,
        "service_start_epoch": service_start_epoch,
    }


def make_run_cmd_mock(
    *,
    installed: bool = True,
    service_active: bool = True,
    service_enabled: bool = True,
    running_daemons: tuple[str, ...] = (
        "wazuh-agentd",
        "wazuh-execd",
        "wazuh-logcollector",
        "wazuh-modulesd",
        "wazuh-syscheckd",
    ),
):
    def fake_run_cmd(argv: list[str], timeout: int = 15):
        if argv[:2] == ["dpkg-query", "-W"]:
            if installed:
                return 0, "install ok installed|5.0.0-1\n", ""
            return 1, "", "dpkg-query: no packages found matching wazuh-agent"
        if argv[:2] == ["systemctl", "is-active"]:
            return (0, "active\n", "") if service_active else (3, "inactive\n", "")
        if argv[:2] == ["systemctl", "is-enabled"]:
            return (0, "enabled\n", "") if service_enabled else (1, "disabled\n", "")
        if argv[:2] == ["systemctl", "show"]:
            return 0, "0\n", ""
        if argv[0].endswith("wazuh-control") and argv[1:] == ["status"]:
            out_lines = []
            for d in ("wazuh-agentd", "wazuh-execd", "wazuh-logcollector", "wazuh-modulesd", "wazuh-syscheckd"):
                if d in running_daemons:
                    out_lines.append(f"{d} is running...")
                else:
                    out_lines.append(f"{d} not running...")
            return 0, "\n".join(out_lines) + "\n", ""
        if len(argv) == 2 and argv[1] == "-t":
            return 0, "", ""
        return 0, "", ""

    return fake_run_cmd


def make_full_wazuh5_log_fixture(start_ts: float) -> str:
    """Authentic Wazuh 5.0.0 GA ossec.log fixture verified against wazuh/wazuh@v5.0.0."""
    return "\n".join([
        f"{fmt_ossec_ts(start_ts + 1)} wazuh-agentd: INFO: Started (pid: 1201).",
        f"{fmt_ossec_ts(start_ts + 2)} wazuh-logcollector: INFO: Started (pid: 1202).",
        f"{fmt_ossec_ts(start_ts + 3)} wazuh-logcollector: INFO: Startup completed. Runtime-discovered files will be read from beginning.",
        f"{fmt_ossec_ts(start_ts + 4)} wazuh-syscheckd: INFO: Started (pid: 1203).",
        f"{fmt_ossec_ts(start_ts + 4)} wazuh-syscheckd: INFO: (6000): Starting daemon...",
        f"{fmt_ossec_ts(start_ts + 5)} wazuh-syscheckd: INFO: (6003): Monitoring path: '/etc', with options 'scheduled'.",
        f"{fmt_ossec_ts(start_ts + 6)} wazuh-syscheckd: INFO: (6008): File integrity monitoring scan started.",
        f"{fmt_ossec_ts(start_ts + 12)} wazuh-syscheckd: INFO: (6009): File integrity monitoring scan ended.",
        f"{fmt_ossec_ts(start_ts + 13)} wazuh-syscheckd: INFO: FIM synchronization finished successfully.",
        f"{fmt_ossec_ts(start_ts + 14)} wazuh-syscheckd: INFO: Starting rootcheck scan.",
        f"{fmt_ossec_ts(start_ts + 18)} wazuh-syscheckd: INFO: Ending rootcheck scan.",
        f"{fmt_ossec_ts(start_ts + 20)} wazuh-modulesd: INFO: Started (pid: 1204).",
        f"{fmt_ossec_ts(start_ts + 21)} wazuh-modulesd:syscollector: INFO: Module started.",
        f"{fmt_ossec_ts(start_ts + 22)} wazuh-modulesd:syscollector: INFO: Starting evaluation.",
        f"{fmt_ossec_ts(start_ts + 26)} wazuh-modulesd:syscollector: INFO: Evaluation finished.",
        f"{fmt_ossec_ts(start_ts + 27)} wazuh-modulesd:syscollector: INFO: Syscollector synchronization process finished successfully.",
        f"{fmt_ossec_ts(start_ts + 28)} wazuh-modulesd:sca: INFO: Module started.",
        f"{fmt_ossec_ts(start_ts + 29)} wazuh-modulesd:sca: INFO: Scan started.",
        f"{fmt_ossec_ts(start_ts + 35)} wazuh-modulesd:sca: INFO: Scan ended.",
        f"{fmt_ossec_ts(start_ts + 36)} wazuh-modulesd:sca: INFO: SCA synchronization finished successfully.",
    ]) + "\n"


def make_logcollector_state_fixture(end_ts: float, events: int = 18, bytes_read: int = 2410, drops: int = 0) -> dict:
    return {
        "global": {
            "start": fmt_utc_state_ts(end_ts - 300),
            "end": fmt_utc_state_ts(end_ts),
            "files": [
                {
                    "location": "/var/log/auth.log",
                    "events": events,
                    "bytes": bytes_read,
                    "targets": [{"name": "agent", "drops": drops}],
                }
            ],
        }
    }


class TestWazuh5Validation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_validator()

    def test_full_healthy_wazuh5_delivery_across_all_three_target_oses(self):
        now = 1798400000.0
        svc_start = now - 600.0
        for dist, ver, major, expected_sca in (
            ("Ubuntu", "24.04", "24", "cis_ubuntu24-04.yml"),
            ("Ubuntu", "26.04", "26", "cis_ubuntu26-04.yml"),
            ("Debian", "13.8", "13", "cis_debian13.yml"),
        ):
            with self.subTest(os=f"{dist} {ver}"), tempfile.TemporaryDirectory() as tmp:
                cfg = build_mock_env(
                    tmp,
                    os_dist=dist,
                    os_ver=ver,
                    os_major=major,
                    ossec_log=make_full_wazuh5_log_fixture(svc_start),
                    logcollector_state=make_logcollector_state_fixture(now - 30),
                    reference_now_epoch=now,
                    service_start_epoch=svc_start,
                )
                with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                    report = self.mod.build_report(cfg)

                self.assertEqual(report["overall_status"], "passed")
                self.assertEqual(report["os"], f"{dist} {ver}")
                t_checks = report["layers"]["telemetry"]["checks"]
                self.assertEqual(t_checks["stock_cis_sca_policy"]["status"], "passed")
                self.assertEqual(t_checks["stock_cis_sca_policy"]["facts"]["policy_file"], expected_sca)
                for key in (
                    "sca_telemetry",
                    "syscollector_telemetry",
                    "fim_telemetry",
                    "logcollector_telemetry",
                    "rootcheck_telemetry",
                ):
                    self.assertEqual(t_checks[key]["status"], "passed", f"{key} failed on {dist} {ver}")
                    self.assertEqual(t_checks[key]["facts"]["evidence_level"], "delivery")
                    self.assertEqual(
                        t_checks[key]["facts"]["stages"],
                        {"startup": True, "runtime_activity": True, "data_delivery": True},
                    )

    def test_startup_alone_never_passes_as_collection_or_delivery(self):
        now = 1798400000.0
        svc_start = now - 300.0
        startup_only_log = "\n".join([
            f"{fmt_ossec_ts(svc_start + 1)} wazuh-agentd: INFO: Started (pid: 2001).",
            f"{fmt_ossec_ts(svc_start + 2)} wazuh-logcollector: INFO: Started (pid: 2002).",
            f"{fmt_ossec_ts(svc_start + 3)} wazuh-logcollector: INFO: Startup completed. Runtime-discovered files will be read from beginning.",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-syscheckd: INFO: Started (pid: 2003).",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-syscheckd: INFO: (6000): Starting daemon...",
            f"{fmt_ossec_ts(svc_start + 5)} wazuh-syscheckd: INFO: (6003): Monitoring path: '/etc', with options 'scheduled'.",
            f"{fmt_ossec_ts(svc_start + 6)} wazuh-syscheckd: INFO: Starting rootcheck real-time monitoring.",
            f"{fmt_ossec_ts(svc_start + 7)} wazuh-modulesd: INFO: Started (pid: 2004).",
            f"{fmt_ossec_ts(svc_start + 8)} wazuh-modulesd:syscollector: INFO: Module started.",
            f"{fmt_ossec_ts(svc_start + 9)} wazuh-modulesd:sca: INFO: Module started.",
        ]) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            cfg = build_mock_env(
                tmp,
                ossec_log=startup_only_log,
                logcollector_state=make_logcollector_state_fixture(now - 20, events=0, bytes_read=0),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            self.assertEqual(report["overall_status"], "passed_with_unavailable")
            t_checks = report["layers"]["telemetry"]["checks"]
            for key in (
                "sca_telemetry",
                "syscollector_telemetry",
                "fim_telemetry",
                "logcollector_telemetry",
                "rootcheck_telemetry",
            ):
                self.assertEqual(t_checks[key]["status"], "unavailable", f"{key} must not pass on startup alone")
                self.assertEqual(t_checks[key]["facts"]["evidence_level"], "startup")
                self.assertTrue(t_checks[key]["facts"]["stages"]["startup"])
                self.assertFalse(t_checks[key]["facts"]["stages"]["runtime_activity"])
                self.assertFalse(t_checks[key]["facts"]["stages"]["data_delivery"])

    def test_distinguishes_runtime_activity_from_data_delivery(self):
        now = 1798400000.0
        svc_start = now - 300.0
        runtime_only_log = "\n".join([
            f"{fmt_ossec_ts(svc_start + 1)} wazuh-logcollector: INFO: Started (pid: 2102).",
            f"{fmt_ossec_ts(svc_start + 2)} wazuh-logcollector: INFO: Startup completed.",
            f"{fmt_ossec_ts(svc_start + 3)} wazuh-syscheckd: INFO: Started (pid: 2103).",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-syscheckd: INFO: (6008): File integrity monitoring scan started.",
            f"{fmt_ossec_ts(svc_start + 5)} wazuh-syscheckd: INFO: (6009): File integrity monitoring scan ended.",
            f"{fmt_ossec_ts(svc_start + 6)} wazuh-syscheckd: INFO: Starting rootcheck scan.",
            f"{fmt_ossec_ts(svc_start + 7)} wazuh-modulesd: INFO: Started (pid: 2104).",
            f"{fmt_ossec_ts(svc_start + 8)} wazuh-modulesd:syscollector: INFO: Starting evaluation.",
            f"{fmt_ossec_ts(svc_start + 9)} wazuh-modulesd:syscollector: INFO: Evaluation finished.",
            f"{fmt_ossec_ts(svc_start + 10)} wazuh-modulesd:sca: INFO: Scan started.",
            f"{fmt_ossec_ts(svc_start + 11)} wazuh-modulesd:sca: INFO: Scan ended.",
        ]) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            # Default require_delivery=False: runtime_activity passes but explicitly sets data_delivery=False
            cfg_default = build_mock_env(
                tmp,
                ossec_log=runtime_only_log,
                logcollector_state=make_logcollector_state_fixture(now - 20, events=5, bytes_read=500),
                agent_msg_count="0",
                require_delivery=False,
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                rep_default = self.mod.build_report(cfg_default)

            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                chk = rep_default["layers"]["telemetry"]["checks"][key]
                self.assertEqual(chk["status"], "passed")
                self.assertEqual(chk["facts"]["evidence_level"], "runtime_activity")
                self.assertTrue(chk["facts"]["stages"]["runtime_activity"])
                self.assertFalse(chk["facts"]["stages"]["data_delivery"])

            # Strict require_delivery=True: runtime_activity without delivery becomes unavailable
            cfg_strict = dict(cfg_default, require_telemetry_delivery=True)
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                rep_strict = self.mod.build_report(cfg_strict)

            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                chk = rep_strict["layers"]["telemetry"]["checks"][key]
                self.assertEqual(chk["status"], "unavailable")
                self.assertEqual(chk["facts"]["evidence_level"], "runtime_activity")

    def test_rejects_placeholder_and_loopback_manager_endpoints(self):
        invalid_endpoints = (
            "IP:1517/wazuh-manager/",
            "MANAGER_IP",
            "manager_ip:1517/wazuh-manager",
            "0.0.0.0:1517",
            "127.0.0.1:1517/wazuh-manager",
            "127.0.1.1:1517",
            "localhost:1517/wazuh-manager",
            "[::1]:1517/wazuh-manager",
            "wazuh.example.com:1517",
            "mgr.invalid:1517",
            "<MANAGER_IP>:1517",
            "{{ wazuh_manager_address }}:1517",
            "placeholder",
        )
        for ep in invalid_endpoints:
            with self.subTest(endpoint=ep), tempfile.TemporaryDirectory() as tmp:
                cfg = build_mock_env(tmp, manager_endpoint=ep)
                with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                    report = self.mod.build_report(cfg)
                chk = report["layers"]["service"]["checks"]["manager_endpoint_configured"]
                self.assertEqual(chk["status"], "failed", f"Endpoint '{ep}' must be rejected")
                self.assertEqual(report["overall_status"], "failed")

        valid_endpoints = (
            "10.20.30.40:1517/wazuh-manager",
            "192.168.123.10:1517/wazuh-manager/",
            "wazuh-mgr-01.corp.internal:1517/wazuh-manager",
            "[fd00:10::5]:1517/wazuh-manager",
        )
        for ep in valid_endpoints:
            with self.subTest(valid_endpoint=ep):
                is_ph, _ = self.mod.is_placeholder_manager_endpoint(ep)
                self.assertFalse(is_ph, f"Valid endpoint '{ep}' must not be rejected")

    def test_respects_disabled_features_including_sca_enabled_no_and_empty_localfiles(self):
        now = 1798400000.0
        svc_start = now - 300.0
        with tempfile.TemporaryDirectory() as tmp:
            # Even when logs exist, explicit config disabling must report 'disabled'
            cfg = build_mock_env(
                tmp,
                sca_enabled="no",
                syscollector_disabled="yes",
                syscheck_disabled="yes",
                rootcheck_disabled="yes",
                include_localfile=False,
                ossec_log=make_full_wazuh5_log_fixture(svc_start),
                logcollector_state=make_logcollector_state_fixture(now - 10),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            t_checks = report["layers"]["telemetry"]["checks"]
            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(t_checks[key]["status"], "disabled", f"{key} must report disabled")

    def test_rejects_stale_pre_restart_and_expired_evidence(self):
        now = 1798400000.0
        svc_start = now - 120.0
        # 1. Pre-restart evidence: delivery happened BEFORE service_start & newer Started (pid:)
        old_ts = svc_start - 3600.0
        pre_restart_log = (
            make_full_wazuh5_log_fixture(old_ts)
            + f"{fmt_ossec_ts(old_ts + 50)} wazuh-agentd: ERROR: Error reading XML file 'etc/shared/agent.conf'\n"
            + f"{fmt_ossec_ts(svc_start + 1)} wazuh-agentd: INFO: Started (pid: 9001).\n"
            + f"{fmt_ossec_ts(svc_start + 2)} wazuh-logcollector: INFO: Started (pid: 9002).\n"
            + f"{fmt_ossec_ts(svc_start + 3)} wazuh-syscheckd: INFO: Started (pid: 9003).\n"
            + f"{fmt_ossec_ts(svc_start + 4)} wazuh-modulesd: INFO: Started (pid: 9004).\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = build_mock_env(
                tmp,
                ossec_log=pre_restart_log,
                logcollector_state=make_logcollector_state_fixture(old_ts + 40, events=99, bytes_read=9999),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            # Stale pre-restart agent.conf error must NOT fail Layer 4 after clean restart
            self.assertEqual(report["layers"]["config"]["checks"]["central_agent_conf_sync"]["status"], "passed")

            # Layer 5 must NOT pass on pre-restart logs or stale logcollector.state
            t_checks = report["layers"]["telemetry"]["checks"]
            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(t_checks[key]["status"], "unavailable", f"{key} must not pass on pre-restart logs")
                self.assertTrue(t_checks[key]["facts"]["stale_evidence_detected"])

        # 2. Expired evidence (> telemetry_max_age_seconds) even with no restart marker
        very_old_ts = now - (48 * 3600.0)
        with tempfile.TemporaryDirectory() as tmp:
            cfg_exp = build_mock_env(
                tmp,
                ossec_log=make_full_wazuh5_log_fixture(very_old_ts),
                logcollector_state=make_logcollector_state_fixture(very_old_ts + 60, events=50, bytes_read=5000),
                telemetry_max_age_seconds=86400,
                reference_now_epoch=now,
                service_start_epoch=None,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                rep_exp = self.mod.build_report(cfg_exp)

            t_checks = rep_exp["layers"]["telemetry"]["checks"]
            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(t_checks[key]["status"], "unavailable")
                self.assertEqual(t_checks[key]["facts"]["freshness"], "stale")

    def test_stopped_service_blocks_false_positive_connection_and_telemetry(self):
        now = 1798400000.0
        svc_start = now - 300.0
        with tempfile.TemporaryDirectory() as tmp:
            # Disk still has old state file saying 'connected' and old delivery logs,
            # but systemd service & daemons are stopped.
            cfg = build_mock_env(
                tmp,
                agent_status="connected",
                ossec_log=make_full_wazuh5_log_fixture(svc_start),
                logcollector_state=make_logcollector_state_fixture(now - 10),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(
                self.mod,
                "run_cmd",
                side_effect=make_run_cmd_mock(service_active=False, running_daemons=()),
            ):
                report = self.mod.build_report(cfg)

            self.assertEqual(report["overall_status"], "failed")
            svc = report["layers"]["service"]["checks"]
            self.assertEqual(svc["systemd_unit"]["status"], "failed")
            self.assertEqual(svc["wazuh_daemons"]["status"], "failed")
            self.assertEqual(svc["agent_connection"]["status"], "failed")
            t_checks = report["layers"]["telemetry"]["checks"]
            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(t_checks[key]["status"], "unavailable")
                self.assertFalse(t_checks[key]["facts"]["service_running"])

    def test_safe_disconnected_and_pending_agent_states(self):
        now = 1798400000.0
        svc_start = now - 300.0
        for state_val, create_file, expected_conn_status in (
            ("disconnected", True, "failed"),
            ("pending", True, "failed"),
            ("missing", False, "unavailable"),
        ):
            with self.subTest(agent_state=state_val), tempfile.TemporaryDirectory() as tmp:
                cfg = build_mock_env(
                    tmp,
                    agent_status=state_val,
                    create_state_file=create_file,
                    ossec_log=make_full_wazuh5_log_fixture(svc_start),
                    logcollector_state=make_logcollector_state_fixture(now - 20, events=10, bytes_read=1000),
                    reference_now_epoch=now,
                    service_start_epoch=svc_start,
                )
                with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                    report = self.mod.build_report(cfg)

                self.assertEqual(
                    report["layers"]["service"]["checks"]["agent_connection"]["status"],
                    expected_conn_status,
                )
                # Telemetry must NOT claim 'passed' while agent is disconnected/pending
                t_checks = report["layers"]["telemetry"]["checks"]
                for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                    self.assertEqual(t_checks[key]["status"], "unavailable")
                    self.assertFalse(t_checks[key]["facts"]["agent_connected"])
                    self.assertFalse(t_checks[key]["facts"]["stages"]["data_delivery"])

    def test_safe_inconsistent_identity_states(self):
        now = 1798400000.0
        svc_start = now - 300.0
        for bad_mode in ("missing_anchor", "client_keys_only", "symlink_client_keys", "bad_pem_root_ca"):
            with self.subTest(identity_mode=bad_mode), tempfile.TemporaryDirectory() as tmp:
                cfg = build_mock_env(
                    tmp,
                    identity_mode=bad_mode,
                    ossec_log=make_full_wazuh5_log_fixture(svc_start),
                    logcollector_state=make_logcollector_state_fixture(now - 10),
                    reference_now_epoch=now,
                    service_start_epoch=svc_start,
                )
                with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                    report = self.mod.build_report(cfg)

                self.assertEqual(report["identity_state"], "inconsistent_identity")
                self.assertEqual(report["overall_status"], "failed")
                self.assertEqual(report["layers"]["identity"]["checks"]["four_file_identity"]["status"], "failed")
                # Telemetry must never pass when identity is inconsistent
                for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                    self.assertEqual(report["layers"]["telemetry"]["checks"][key]["status"], "unavailable")

        # Permissive reenroll.secret mode (0644) must fail Layer 2
        with tempfile.TemporaryDirectory() as tmp:
            cfg = build_mock_env(tmp, identity_mode="enrolled_complete", reenroll_mode=0o644)
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)
            self.assertEqual(report["layers"]["identity"]["checks"]["reenroll_secret_permissions"]["status"], "failed")
            self.assertEqual(report["overall_status"], "failed")

    def test_enrollment_state_gating_install_only_vs_required(self):
        now = 1798400000.0
        svc_start = now - 300.0
        with tempfile.TemporaryDirectory() as tmp:
            # Install-only (require_enrolled=False): clean pass with Layers 3 & 5 runtime not_applicable
            cfg_install_only = build_mock_env(
                tmp,
                identity_mode="installed_not_enrolled",
                manager_endpoint="IP:1517/wazuh-manager/",
                require_enrolled=False,
                agent_conf=None,
                ossec_log=make_full_wazuh5_log_fixture(svc_start),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock(service_active=False, running_daemons=())):
                rep_io = self.mod.build_report(cfg_install_only)

            self.assertEqual(rep_io["identity_state"], "installed_not_enrolled")
            self.assertEqual(rep_io["overall_status"], "passed")
            self.assertEqual(rep_io["layers"]["service"]["status"], "not_applicable")
            self.assertEqual(rep_io["layers"]["config"]["checks"]["central_agent_conf_sync"]["status"], "not_applicable")
            self.assertEqual(rep_io["layers"]["telemetry"]["checks"]["sca_telemetry"]["status"], "not_applicable")

            # Enrollment required (require_enrolled=True): Layer 2 & 3 fail, Layer 5 runtime not_applicable
            cfg_req = dict(cfg_install_only, require_enrolled=True)
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock(service_active=False, running_daemons=())):
                rep_req = self.mod.build_report(cfg_req)

            self.assertEqual(rep_req["overall_status"], "failed")
            self.assertEqual(rep_req["layers"]["identity"]["checks"]["four_file_identity"]["status"], "failed")
            self.assertEqual(rep_req["layers"]["service"]["checks"]["manager_endpoint_configured"]["status"], "failed")
            self.assertEqual(rep_req["layers"]["telemetry"]["checks"]["sca_telemetry"]["status"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
