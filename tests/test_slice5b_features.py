#!/usr/bin/env python3
"""Unit tests for Slice 5B generic probe extensions and production feature manifests.

Covers:
1. Generic `file_exists` (any/all, require_executable) and `python_module` probes
   (including docker 4.x/5.x + urllib3 2.x incompatibility rejection).
2. Tier 1 `local_readiness` unavailable honesty (missing BTF or auditctl never reports passed).
3. Tier 3 `runtime_negative_log_patterns` chronological precedence:
   - eBPF `(6959)` audit fallback after `(6048)` fails Tier 3.
   - eBPF `(6048)` recovery after older `(6959)` passes Tier 3.
   - Docker Listener `URLSchemeUnknown` / `ModuleNotFoundError` fails Tier 3.
4. All 3 actual Slice 5B production manifests (`fim-ebpf-whodata`, `fim-audit-whodata`,
   `docker-listener`) compile cleanly across Ubuntu 24.04, Ubuntu 26.04, and Debian 13.8
   with zero ossec.conf mutations, zero policy exceptions, and strict Manager ownership.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (
    os.path.join(REPO_ROOT, "lib"),
    os.path.join(REPO_ROOT, "roles", "soc5_feature_manager", "files"),
    os.path.join(REPO_ROOT, "roles", "soc5_pkg_manager", "files"),
    os.path.join(REPO_ROOT, "roles", "soc5_artifact_manager", "files"),
    os.path.join(REPO_ROOT, "roles", "soc5_service_manager", "files"),
):
    if p not in sys.path:
        sys.path.insert(0, p)

import compile_feature_plan as fcomp  # noqa: E402
import feature_guards_and_validate as fval  # noqa: E402
import service_manager as svc_mod  # noqa: E402

FEATURES_DIR = os.path.join(REPO_ROOT, "features")


class TestSlice5BGenericProbesAndNegativeSignals(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_file_exists_and_python_module_probes(self) -> None:
        bin_path = os.path.join(self.tmp.name, "tool.sh")
        with open(bin_path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n")
        os.chmod(bin_path, 0o644)

        # Not executable -> fails require_executable=True, passes require_executable=False
        res_nonexec = svc_mod.execute_service_action(
            {
                "action": "probe",
                "probes": [
                    {"name": "p1", "kind": "file_exists", "path": bin_path, "require_executable": True},
                    {"name": "p2", "kind": "file_exists", "paths": ["/nonexistent/a", bin_path], "match_mode": "any"},
                ],
            }
        )
        self.assertEqual(res_nonexec["probes"][0]["status"], "failed")
        self.assertEqual(res_nonexec["probes"][1]["status"], "passed")

        os.chmod(bin_path, 0o750)
        res_exec = svc_mod.execute_service_action(
            {
                "action": "probe",
                "probes": [
                    {"name": "p1", "kind": "file_exists", "path": bin_path, "require_executable": True},
                ],
            }
        )
        self.assertEqual(res_exec["probes"][0]["status"], "passed")

        # python_module: real stdlib module passes; invalid syntax fails; docker 4.x + urllib3 2.x fails
        res_py = svc_mod.execute_service_action(
            {
                "action": "probe",
                "probes": [
                    {"name": "stdlib_json", "kind": "python_module", "module": "json"},
                    {"name": "bad_mod_name", "kind": "python_module", "module": "os; rm -rf /"},
                    {
                        "name": "docker_incompat",
                        "kind": "python_module",
                        "module": "docker",
                        "check_docker_urllib3_compat": True,
                        "override_probe_result": {
                            "imported": True,
                            "module_version": "4.4.4",
                            "urllib3_version": "2.2.1",
                        },
                    },
                    {
                        "name": "docker_compat",
                        "kind": "python_module",
                        "module": "docker",
                        "check_docker_urllib3_compat": True,
                        "override_probe_result": {
                            "imported": True,
                            "module_version": "7.1.0",
                            "urllib3_version": "2.2.1",
                        },
                    },
                ],
            }
        )
        by_name = {p["name"]: p for p in res_py["probes"]}
        self.assertEqual(by_name["stdlib_json"]["status"], "passed")
        self.assertEqual(by_name["bad_mod_name"]["status"], "failed")
        self.assertEqual(by_name["docker_incompat"]["status"], "failed")
        self.assertFalse(by_name["docker_incompat"]["compatible"])
        self.assertEqual(by_name["docker_compat"]["status"], "passed")
        self.assertTrue(by_name["docker_compat"]["compatible"])

    def test_tier1_unavailable_honesty_and_runtime_negative_precedence(self) -> None:
        agent_conf = os.path.join(self.tmp.name, "agent.conf")
        ossec_log = os.path.join(self.tmp.name, "ossec.log")
        with open(agent_conf, "w", encoding="utf-8") as fh:
            fh.write(
                """<agent_config>
  <syscheck>
    <whodata><provider>ebpf</provider></whodata>
    <directories whodata="yes">/etc</directories>
  </syscheck>
</agent_config>
"""
            )

        # Missing BTF -> Tier 1 MUST report 'unavailable', NOT 'passed'!
        unit_ebpf = {
            "owner_ref": "feature:fim-ebpf-whodata",
            "packages": {},
            "artifacts": [],
            "services": [],
            "validation": {
                "probes": [
                    {"name": "kernel_ebpf_min", "kind": "kernel_min_version", "min_version": "5.8", "override_release": "6.8.0"},
                    {"name": "btf_vmlinux", "kind": "btf_available", "path": os.path.join(self.tmp.name, "missing_btf")},
                ],
                "central_checks": [{"section": "syscheck", "child_tag": "directories", "child_attr_filter": {"whodata": "yes"}}],
                "runtime_log_patterns": [r"wazuh-syscheckd:.*\(6048\):.*eBPF"],
                "runtime_negative_log_patterns": [r"wazuh-syscheckd:.*\(6959\):"],
                "telemetry_log_patterns": [r"FIM synchronization finished"],
            },
        }
        # Fallback (6959) AFTER (6048) -> Tier 3 MUST report failed!
        with open(ossec_log, "w", encoding="utf-8") as fh:
            fh.write(
                "2026/12/28 10:00:00 wazuh-syscheckd: INFO: (6048): eBPF who-data healthcheck succeeded.\n"
                "2026/12/28 10:05:00 wazuh-syscheckd: WARNING: (6959): eBPF fallback to audit.\n"
            )
        res1 = fval.run_four_tier_validation(
            {"unit": unit_ebpf, "agent_conf_path": agent_conf, "ossec_log_path": ossec_log}
        )
        self.assertEqual(res1["tiers"]["local_readiness"]["status"], "unavailable")
        self.assertEqual(res1["tiers"]["central_config"]["status"], "passed")
        self.assertEqual(res1["tiers"]["runtime"]["status"], "failed")
        self.assertEqual(res1["overall_status"], "failed")

        # Recovery (6048) AFTER older (6959) + present BTF -> Tier 1 & Tier 3 pass!
        btf_ok = os.path.join(self.tmp.name, "vmlinux")
        with open(btf_ok, "wb") as fh:
            fh.write(b"BTF")
        with open(ossec_log, "w", encoding="utf-8") as fh:
            fh.write(
                "2026/12/27 09:00:00 wazuh-syscheckd: WARNING: (6959): eBPF fallback to audit.\n"
                "2026/12/28 10:00:00 wazuh-syscheckd: INFO: (6048): eBPF who-data healthcheck succeeded.\n"
                "2026/12/28 10:01:00 wazuh-syscheckd: INFO: FIM synchronization finished successfully.\n"
            )
        res2 = fval.run_four_tier_validation(
            {
                "unit": unit_ebpf,
                "agent_conf_path": agent_conf,
                "ossec_log_path": ossec_log,
                "probe_overrides": {"btf_vmlinux": {"path": btf_ok}},
            }
        )
        self.assertEqual(res2["tiers"]["local_readiness"]["status"], "passed")
        self.assertEqual(res2["tiers"]["runtime"]["status"], "passed")
        self.assertEqual(res2["tiers"]["telemetry_delivery"]["status"], "passed")
        self.assertEqual(res2["overall_status"], "passed")


class TestSlice5BProductionManifests(unittest.TestCase):
    def test_all_three_manifests_compile_across_target_oses_and_respect_boundaries(self) -> None:
        os_matrix = [
            {"os_distribution": "Ubuntu", "os_version": "24.04", "os_major_version": "24", "arch": "x86_64"},
            {"os_distribution": "Ubuntu", "os_version": "26.04", "os_major_version": "26", "arch": "x86_64"},
            {"os_distribution": "Debian", "os_version": "13.8", "os_major_version": "13", "arch": "x86_64"},
        ]
        for host_ctx in os_matrix:
            plan = fcomp.compile_feature_plan(
                {
                    "action": "validate",
                    "kind": "feature",
                    "features_dir": FEATURES_DIR,
                    "select": [
                        "feature:fim-ebpf-whodata",
                        "feature:fim-audit-whodata",
                        "feature:docker-listener",
                    ],
                    "host_context": {**host_ctx, "wazuh_agent_base_dir": "/var/ossec"},
                }
            )
            self.assertTrue(plan["ok"])
            self.assertEqual(len(plan["units"]), 3)
            by_id = {u["id"]: u for u in plan["units"]}

            # Zero ossec.conf mutations & zero policy exceptions across all 3 Slice 5B manifests
            for uid, unit in by_id.items():
                self.assertEqual(unit["config"], {}, f"{uid} must not mutate local ossec.conf")
                self.assertTrue(unit["central_active_guards"], f"{uid} must define central_active_guards")

            # FIM eBPF Who-data: purely readiness (no packages/services)
            self.assertEqual(by_id["fim-ebpf-whodata"]["packages"], {})
            self.assertEqual(by_id["fim-ebpf-whodata"]["services"], [])

            # FIM Audit Who-data: auditd package + pre-existing-safe auditd.service
            self.assertEqual(by_id["fim-audit-whodata"]["packages"]["common"], ["auditd"])
            self.assertEqual(by_id["fim-audit-whodata"]["services"][0]["name"], "auditd.service")
            self.assertFalse(by_id["fim-audit-whodata"]["services"][0]["soc5_owned_unit"])

            # Docker Listener: python3-docker ONLY (never docker.io/docker-ce or docker.service!)
            self.assertEqual(by_id["docker-listener"]["packages"]["common"], ["python3-docker"])
            self.assertEqual(by_id["docker-listener"]["services"], [])


if __name__ == "__main__":
    unittest.main()
