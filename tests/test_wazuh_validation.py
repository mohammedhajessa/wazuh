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
import gzip
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment]


REPO_ROOT = Path(__file__).resolve().parent.parent
VALIDATOR_PATH = REPO_ROOT / "roles" / "wazuh_validation" / "files" / "validate_wazuh_agent.py"
WAZUH_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_wazuh_agent", VALIDATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def fmt_ossec_ts(epoch: float, tz: datetime.tzinfo | None = None) -> str:
    return datetime.datetime.fromtimestamp(epoch, tz=tz).strftime("%Y/%m/%d %H:%M:%S")


def fmt_utc_state_ts(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def write_rotated_archive(
    base_dir: str,
    day: datetime.date,
    content: str,
    *,
    compressed: bool = True,
    slot: int | None = None,
) -> str:
    month_dir = os.path.join(base_dir, "logs", "wazuh", f"{day.year:04d}", WAZUH_MONTHS[day.month - 1])
    os.makedirs(month_dir, exist_ok=True)
    suffix = f"-{slot:03d}" if slot is not None else ""
    ext = ".log.gz" if compressed else ".log"
    path = os.path.join(month_dir, f"ossec-{day.day:02d}{suffix}{ext}")
    if compressed:
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(content)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    return path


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


def make_full_wazuh5_log_fixture(start_ts: float, tz: datetime.tzinfo | None = None) -> str:
    """Authentic Wazuh 5.0.0 GA ossec.log fixture verified against wazuh/wazuh@v5.0.0 and live Debian 13.8."""
    return "\n".join([
        f"{fmt_ossec_ts(start_ts + 1, tz)} wazuh-agentd: INFO: Started (pid: 1201).",
        f"{fmt_ossec_ts(start_ts + 2, tz)} wazuh-logcollector: INFO: Started (pid: 1202).",
        f"{fmt_ossec_ts(start_ts + 3, tz)} wazuh-logcollector: INFO: Startup completed. Runtime-discovered files will be read from beginning.",
        f"{fmt_ossec_ts(start_ts + 4, tz)} wazuh-rootcheck: INFO: Hidden process check: checking PIDs up to 32768 ('rootcheck.max_pid').",
        f"{fmt_ossec_ts(start_ts + 4, tz)} wazuh-rootcheck: INFO: Started (pid: 1203).",
        f"{fmt_ossec_ts(start_ts + 4, tz)} wazuh-syscheckd: INFO: Started (pid: 1203).",
        f"{fmt_ossec_ts(start_ts + 4, tz)} wazuh-syscheckd: INFO: (6000): Starting daemon...",
        f"{fmt_ossec_ts(start_ts + 5, tz)} wazuh-syscheckd: INFO: (6003): Monitoring path: '/etc', with options 'scheduled'.",
        f"{fmt_ossec_ts(start_ts + 6, tz)} wazuh-syscheckd: INFO: (6008): File integrity monitoring scan started.",
        f"{fmt_ossec_ts(start_ts + 6, tz)} wazuh-rootcheck: INFO: Starting rootcheck scan.",
        f"{fmt_ossec_ts(start_ts + 12, tz)} wazuh-syscheckd: INFO: (6009): File integrity monitoring scan ended.",
        f"{fmt_ossec_ts(start_ts + 12, tz)} wazuh-syscheckd: INFO: Starting FIM synchronization.",
        f"{fmt_ossec_ts(start_ts + 13, tz)} wazuh-syscheckd: INFO: FIM synchronization finished successfully.",
        f"{fmt_ossec_ts(start_ts + 18, tz)} wazuh-rootcheck: INFO: Rootcheck scan ended.",
        f"{fmt_ossec_ts(start_ts + 20, tz)} wazuh-modulesd: INFO: Started (pid: 1204).",
        f"{fmt_ossec_ts(start_ts + 21, tz)} wazuh-modulesd:syscollector: INFO: Module started.",
        f"{fmt_ossec_ts(start_ts + 22, tz)} wazuh-modulesd:syscollector: INFO: Starting evaluation.",
        f"{fmt_ossec_ts(start_ts + 26, tz)} wazuh-modulesd:syscollector: INFO: Evaluation finished.",
        f"{fmt_ossec_ts(start_ts + 27, tz)} wazuh-modulesd:syscollector: INFO: Syscollector synchronization process finished successfully.",
        f"{fmt_ossec_ts(start_ts + 28, tz)} wazuh-modulesd:sca: INFO: Module started.",
        f"{fmt_ossec_ts(start_ts + 29, tz)} wazuh-modulesd:sca: INFO: Scan started.",
        f"{fmt_ossec_ts(start_ts + 35, tz)} wazuh-modulesd:sca: INFO: Scan ended.",
        f"{fmt_ossec_ts(start_ts + 36, tz)} wazuh-modulesd:sca: INFO: SCA synchronization finished successfully.",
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

                # Sync-protocol modules confirm delivery via Wazuh sync protocol
                for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry"):
                    self.assertEqual(t_checks[key]["status"], "passed", f"{key} failed on {dist} {ver}")
                    self.assertEqual(t_checks[key]["facts"]["evidence_level"], "confirmed_delivery")
                    self.assertEqual(t_checks[key]["facts"]["delivery_verification"], "sync_protocol")
                    self.assertEqual(
                        t_checks[key]["facts"]["stages"],
                        {"startup": True, "scan": True, "synchronization": True, "confirmed_delivery": True},
                    )

                # Endpoint-local event streams verify local collection/scan without claiming Manager receipt
                for key in ("logcollector_telemetry", "rootcheck_telemetry"):
                    self.assertEqual(t_checks[key]["status"], "passed", f"{key} failed on {dist} {ver}")
                    self.assertEqual(t_checks[key]["facts"]["evidence_level"], "scan")
                    self.assertEqual(t_checks[key]["facts"]["delivery_verification"], "endpoint_local_only")
                    self.assertEqual(
                        t_checks[key]["facts"]["stages"],
                        {"startup": True, "scan": True, "synchronization": False, "confirmed_delivery": False},
                    )

    def test_startup_alone_never_passes_as_collection_or_delivery(self):
        now = 1798400000.0
        svc_start = now - 300.0
        startup_only_log = "\n".join([
            f"{fmt_ossec_ts(svc_start + 1)} wazuh-agentd: INFO: Started (pid: 2001).",
            f"{fmt_ossec_ts(svc_start + 2)} wazuh-logcollector: INFO: Started (pid: 2002).",
            f"{fmt_ossec_ts(svc_start + 3)} wazuh-logcollector: INFO: Startup completed. Runtime-discovered files will be read from beginning.",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-rootcheck: INFO: Started (pid: 2003).",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-syscheckd: INFO: Started (pid: 2003).",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-syscheckd: INFO: (6000): Starting daemon...",
            f"{fmt_ossec_ts(svc_start + 5)} wazuh-syscheckd: INFO: (6003): Monitoring path: '/etc', with options 'scheduled'.",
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
                self.assertEqual(
                    t_checks[key]["facts"]["stages"],
                    {"startup": True, "scan": False, "synchronization": False, "confirmed_delivery": False},
                )

    def test_distinguishes_scan_synchronization_and_confirmed_delivery_and_never_claims_receipt_from_local_counters(self):
        now = 1798400000.0
        svc_start = now - 300.0
        # SCA: scan only (no sync yet)
        # Syscollector: scan + nothing-to-send sync (no confirmed delta delivery)
        # FIM: nothing-to-send sync ONLY (no scan in window, no confirmed delta delivery)
        # Logcollector + Rootcheck: local collection/scan with high msg_count + connected (must STILL have confirmed_delivery=False)
        mixed_log = "\n".join([
            f"{fmt_ossec_ts(svc_start + 1)} wazuh-logcollector: INFO: Started (pid: 2102).",
            f"{fmt_ossec_ts(svc_start + 2)} wazuh-logcollector: INFO: Startup completed.",
            f"{fmt_ossec_ts(svc_start + 3)} wazuh-rootcheck: INFO: Started (pid: 2103).",
            f"{fmt_ossec_ts(svc_start + 3)} wazuh-syscheckd: INFO: Started (pid: 2103).",
            f"{fmt_ossec_ts(svc_start + 4)} wazuh-syscheckd: INFO: Starting FIM synchronization.",
            f"{fmt_ossec_ts(svc_start + 5)} wazuh-syscheckd: INFO: FIM synchronization finished: nothing to send.",
            f"{fmt_ossec_ts(svc_start + 6)} wazuh-rootcheck: INFO: Starting rootcheck scan.",
            f"{fmt_ossec_ts(svc_start + 7)} wazuh-rootcheck: INFO: Rootcheck scan ended.",
            f"{fmt_ossec_ts(svc_start + 8)} wazuh-modulesd: INFO: Started (pid: 2104).",
            f"{fmt_ossec_ts(svc_start + 9)} wazuh-modulesd:syscollector: INFO: Starting evaluation.",
            f"{fmt_ossec_ts(svc_start + 10)} wazuh-modulesd:syscollector: INFO: Evaluation finished.",
            f"{fmt_ossec_ts(svc_start + 11)} wazuh-modulesd:syscollector: INFO: Syscollector synchronization process finished: nothing to send.",
            f"{fmt_ossec_ts(svc_start + 12)} wazuh-modulesd:sca: INFO: Scan started.",
            f"{fmt_ossec_ts(svc_start + 13)} wazuh-modulesd:sca: INFO: Scan ended.",
        ]) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            cfg_default = build_mock_env(
                tmp,
                ossec_log=mixed_log,
                logcollector_state=make_logcollector_state_fixture(now - 20, events=25, bytes_read=3500, drops=0),
                agent_msg_count="9999",
                require_delivery=False,
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                rep = self.mod.build_report(cfg_default)

            t = rep["layers"]["telemetry"]["checks"]
            # SCA: scan only
            self.assertEqual(t["sca_telemetry"]["status"], "passed")
            self.assertEqual(t["sca_telemetry"]["facts"]["evidence_level"], "scan")
            self.assertEqual(
                t["sca_telemetry"]["facts"]["stages"],
                {"startup": True, "scan": True, "synchronization": False, "confirmed_delivery": False},
            )
            # Syscollector: scan + sync (nothing to send), NOT confirmed_delivery
            self.assertEqual(t["syscollector_telemetry"]["status"], "passed")
            self.assertEqual(t["syscollector_telemetry"]["facts"]["evidence_level"], "synchronization")
            self.assertEqual(
                t["syscollector_telemetry"]["facts"]["stages"],
                {"startup": True, "scan": True, "synchronization": True, "confirmed_delivery": False},
            )
            # FIM: sync (nothing to send) without scan, NOT confirmed_delivery
            self.assertEqual(t["fim_telemetry"]["status"], "passed")
            self.assertEqual(t["fim_telemetry"]["facts"]["evidence_level"], "synchronization")
            self.assertEqual(
                t["fim_telemetry"]["facts"]["stages"],
                {"startup": True, "scan": False, "synchronization": True, "confirmed_delivery": False},
            )
            # Logcollector & Rootcheck: NEVER claim confirmed_delivery even with msg_count=9999 & connected
            for key in ("logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(t[key]["status"], "passed")
                self.assertEqual(t[key]["facts"]["evidence_level"], "scan")
                self.assertFalse(t[key]["facts"]["stages"]["confirmed_delivery"])

            # Strict require_telemetry_delivery=True: ALL five must be unavailable because none has confirmed Manager receipt
            cfg_strict = dict(cfg_default, require_telemetry_delivery=True)
            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                rep_strict = self.mod.build_report(cfg_strict)

            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(rep_strict["layers"]["telemetry"]["checks"][key]["status"], "unavailable")

    def test_midnight_log_rotation_recovers_compressed_gz_evidence(self):
        """Reproduce live Debian 13.8 midnight rotation: Dec 27 14:18 archived in ossec-27.log.gz, checked Dec 28 06:34."""
        tz = ZoneInfo("UTC") if ZoneInfo is not None else datetime.timezone.utc
        svc_start = datetime.datetime(2026, 12, 27, 14, 18, 31, tzinfo=tz).timestamp()
        now = datetime.datetime(2026, 12, 28, 6, 34, 0, tzinfo=tz).timestamp()

        dec27_archive_log = (
            f"2026/12/27 14:18:27 wazuh-syscheckd: INFO: (1756): Shutdown received. Releasing resources.\n"
            f"2026/12/27 14:18:27 wazuh-syscheckd: INFO: (1225): SIGNAL [(15)-(Terminated)] Received. Exit Cleaning...\n"
            + make_full_wazuh5_log_fixture(svc_start, tz=tz)
            + "2026/12/27 23:58:43 wazuh-syscheckd: INFO: Starting FIM synchronization.\n"
            + "2026/12/27 23:58:43 wazuh-syscheckd: INFO: FIM synchronization finished: nothing to send.\n"
        )
        # Current Dec 28 ossec.log only has post-midnight nothing-to-send sync lines (no scans or rootcheck!)
        dec28_current_log = (
            "2026/12/28 06:28:43 wazuh-syscheckd: INFO: Starting FIM synchronization.\n"
            "2026/12/28 06:28:43 wazuh-syscheckd: INFO: FIM synchronization finished: nothing to send.\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            cfg = build_mock_env(
                tmp,
                os_dist="Debian",
                os_ver="13.8",
                os_major="13",
                ossec_log=dec28_current_log,
                logcollector_state=make_logcollector_state_fixture(now - 30, events=14, bytes_read=1820),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            cfg["endpoint_timezone"] = "UTC"
            write_rotated_archive(tmp, datetime.date(2026, 12, 27), dec27_archive_log, compressed=True)

            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            self.assertEqual(report["overall_status"], "passed")
            self.assertIn("logs/wazuh/2026/Dec/ossec-27.log.gz", report["log_sources"]["archives_scanned"])

            t = report["layers"]["telemetry"]["checks"]
            # FIM recovered scan + confirmed delivery from ossec-27.log.gz + sync from ossec.log
            self.assertEqual(t["fim_telemetry"]["status"], "passed")
            self.assertEqual(t["fim_telemetry"]["facts"]["evidence_level"], "confirmed_delivery")
            self.assertEqual(
                t["fim_telemetry"]["facts"]["stages"],
                {"startup": True, "scan": True, "synchronization": True, "confirmed_delivery": True},
            )
            # Rootcheck recovered `wazuh-rootcheck: INFO: Rootcheck scan ended.` from ossec-27.log.gz
            self.assertEqual(t["rootcheck_telemetry"]["status"], "passed")
            self.assertEqual(t["rootcheck_telemetry"]["facts"]["evidence_level"], "scan")
            self.assertFalse(t["rootcheck_telemetry"]["facts"]["stages"]["confirmed_delivery"])
            # SCA & Syscollector recovered confirmed delivery from ossec-27.log.gz
            self.assertEqual(t["sca_telemetry"]["facts"]["evidence_level"], "confirmed_delivery")
            self.assertEqual(t["syscollector_telemetry"]["facts"]["evidence_level"], "confirmed_delivery")

    @unittest.skipIf(ZoneInfo is None, "zoneinfo unavailable")
    def test_endpoint_timezone_midnight_boundary_uses_local_date(self):
        """At 2026-12-28 00:15 Asia/Damascus (still Dec 27 21:15 UTC), rotated Dec 27 local archive must be found."""
        tz = ZoneInfo("Asia/Damascus")
        svc_start = datetime.datetime(2026, 12, 27, 22, 0, 0, tzinfo=tz).timestamp()
        now = datetime.datetime(2026, 12, 28, 0, 15, 0, tzinfo=tz).timestamp()

        with tempfile.TemporaryDirectory() as tmp:
            cfg = build_mock_env(
                tmp,
                ossec_log="2026/12/28 00:10:00 wazuh-syscheckd: INFO: FIM synchronization finished: nothing to send.\n",
                logcollector_state=make_logcollector_state_fixture(now - 20, events=5, bytes_read=400),
                reference_now_epoch=now,
                service_start_epoch=svc_start,
            )
            cfg["endpoint_timezone"] = "Asia/Damascus"
            write_rotated_archive(tmp, datetime.date(2026, 12, 27), make_full_wazuh5_log_fixture(svc_start, tz=tz), compressed=True)

            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            self.assertEqual(report["overall_status"], "passed")
            self.assertIn("logs/wazuh/2026/Dec/ossec-27.log.gz", report["log_sources"]["archives_scanned"])
            self.assertEqual(report["layers"]["telemetry"]["checks"]["sca_telemetry"]["facts"]["evidence_level"], "confirmed_delivery")
            self.assertEqual(report["layers"]["telemetry"]["checks"]["rootcheck_telemetry"]["status"], "passed")

    def test_multi_rotation_ordering_symlink_skip_and_corrupt_gz_safety(self):
        tz = ZoneInfo("UTC") if ZoneInfo is not None else datetime.timezone.utc
        old_start = datetime.datetime(2026, 12, 27, 10, 0, 0, tzinfo=tz).timestamp()
        new_start = datetime.datetime(2026, 12, 27, 20, 0, 0, tzinfo=tz).timestamp()
        now = datetime.datetime(2026, 12, 28, 2, 0, 0, tzinfo=tz).timestamp()

        with tempfile.TemporaryDirectory() as tmp:
            # Base slot ossec-27.log.gz has OLD pre-restart full delivery
            write_rotated_archive(tmp, datetime.date(2026, 12, 27), make_full_wazuh5_log_fixture(old_start, tz=tz), compressed=True)
            # Slot -001 has a LATER restart with startup only (must invalidate base slot!)
            slot1_log = (
                f"{fmt_ossec_ts(new_start + 1, tz)} wazuh-syscheckd: INFO: Started (pid: 7777).\n"
                f"{fmt_ossec_ts(new_start + 1, tz)} wazuh-rootcheck: INFO: Started (pid: 7777).\n"
                f"{fmt_ossec_ts(new_start + 2, tz)} wazuh-modulesd: INFO: Started (pid: 7778).\n"
                f"{fmt_ossec_ts(new_start + 2, tz)} wazuh-modulesd:sca: INFO: Module started.\n"
            )
            write_rotated_archive(tmp, datetime.date(2026, 12, 27), slot1_log, compressed=True, slot=1)

            # Corrupt .gz in slot -002 must NOT crash validator
            month_dir = os.path.join(tmp, "logs", "wazuh", "2026", "Dec")
            with open(os.path.join(month_dir, "ossec-27-002.log.gz"), "wb") as fh:
                fh.write(b"NOT_VALID_GZIP_BYTES")

            # Symlink in slot -003 must be skipped safely
            rogue = os.path.join(tmp, "rogue.log")
            with open(rogue, "w", encoding="utf-8") as fh:
                fh.write(make_full_wazuh5_log_fixture(new_start + 10, tz=tz))
            os.symlink(rogue, os.path.join(month_dir, "ossec-27-003.log"))

            cfg = build_mock_env(
                tmp,
                ossec_log="",
                logcollector_state=make_logcollector_state_fixture(now - 10, events=5, bytes_read=500),
                reference_now_epoch=now,
                service_start_epoch=new_start,
            )
            cfg["endpoint_timezone"] = "UTC"

            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            t = report["layers"]["telemetry"]["checks"]
            # Pre-restart base slot was invalidated by slot-001 restart, and symlink slot-003 was skipped!
            self.assertEqual(t["sca_telemetry"]["status"], "unavailable")
            self.assertEqual(t["sca_telemetry"]["facts"]["evidence_level"], "startup")
            self.assertTrue(t["sca_telemetry"]["facts"]["stale_evidence_detected"])
            self.assertEqual(t["fim_telemetry"]["status"], "unavailable")
            self.assertTrue(t["fim_telemetry"]["facts"]["stale_evidence_detected"])
            self.assertNotIn("logs/wazuh/2026/Dec/ossec-27-003.log", report["log_sources"]["archives_scanned"])

    def test_archived_stale_and_post_restart_evidence_rejected(self):
        """Archived logs older than telemetry_max_age_seconds must be rejected as stale, and older calendar days skipped."""
        tz = ZoneInfo("UTC") if ZoneInfo is not None else datetime.timezone.utc
        now = datetime.datetime(2026, 12, 28, 6, 0, 0, tzinfo=tz).timestamp()

        # 1. Yesterday's archive (Dec 27 02:00 UTC) is 28h old (> 24h max_age): scanned, marked freshness='stale'
        expired_yesterday_ts = datetime.datetime(2026, 12, 27, 2, 0, 0, tzinfo=tz).timestamp()
        with tempfile.TemporaryDirectory() as tmp:
            write_rotated_archive(
                tmp,
                datetime.date(2026, 12, 27),
                make_full_wazuh5_log_fixture(expired_yesterday_ts, tz=tz),
                compressed=True,
            )
            # Also place a 2-day-old archive (Dec 26) to verify bounded archive lookup skips out-of-window days
            older_ts = datetime.datetime(2026, 12, 26, 20, 0, 0, tzinfo=tz).timestamp()
            write_rotated_archive(
                tmp,
                datetime.date(2026, 12, 26),
                make_full_wazuh5_log_fixture(older_ts, tz=tz),
                compressed=True,
            )
            cfg = build_mock_env(
                tmp,
                ossec_log="",
                logcollector_state=make_logcollector_state_fixture(expired_yesterday_ts + 60, events=20, bytes_read=2000),
                telemetry_max_age_seconds=86400,
                reference_now_epoch=now,
                service_start_epoch=None,
            )
            cfg["endpoint_timezone"] = "UTC"

            with mock.patch.object(self.mod, "run_cmd", side_effect=make_run_cmd_mock()):
                report = self.mod.build_report(cfg)

            self.assertIn("logs/wazuh/2026/Dec/ossec-27.log.gz", report["log_sources"]["archives_scanned"])
            self.assertNotIn("logs/wazuh/2026/Dec/ossec-26.log.gz", report["log_sources"]["archives_scanned"])
            t = report["layers"]["telemetry"]["checks"]
            for key in ("sca_telemetry", "syscollector_telemetry", "fim_telemetry", "logcollector_telemetry", "rootcheck_telemetry"):
                self.assertEqual(t[key]["status"], "unavailable", f"{key} must reject 28h-old archived evidence")
                self.assertEqual(t[key]["facts"]["freshness"], "stale")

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
            + f"{fmt_ossec_ts(svc_start + 3)} wazuh-rootcheck: INFO: Started (pid: 9003).\n"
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
                    self.assertFalse(t_checks[key]["facts"]["stages"]["confirmed_delivery"])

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
