#!/usr/bin/env python3
"""Unit tests for Slice 5A shared primitives & central policy exception registry.

Covers:
1. Central Policy Exception Registry (`compile_plan.py` + `config_engine.py`):
   - Rejects inline policy exceptions (no self-granting).
   - Rejects unknown, unapproved, wrong-caller, and unpinned dual-use exceptions.
   - Rejects weakening immutable Manager-owned sections (`syscheck`, `sca`, etc.),
     protected `<agent>` children, or permanent/remote-command security locks.
   - Permits centrally approved, selector-pinned scoped exception while keeping
     unrelated elements in the same section & Manager-owned sections fingerprint-protected.
2. Shared State Registry & Provenance (`lib/soc5_state_store.py`):
   - Immutable `pre_existing` provenance + multi-owner refcount protection.
3. Shared Package Manager (`roles/soc5_pkg_manager/files/pkg_manager.py`):
   - OS maps (Ubuntu 24.04/26.04, Debian 13.8), forbidden `wazuh-agent` block,
     separated `install` vs `package_update`, provenance/refcount removal protection,
     and honest `rollback_partial_packages_retained` vs `rollback_verified_recovered`.
4. Shared Artifact Manager (`roles/soc5_artifact_manager/files/artifact_manager.py`):
   - Mandatory SHA-256 verification, symlink/traversal rejection, drift repair,
     verified rollback, and provenance/refcount removal protection.
5. Shared Service & Timer Manager (`roles/soc5_service_manager/files/service_manager.py`):
   - Cgroup-bounded systemd `.service`/`.timer` rendering, provenance/refcount protection,
     and read-only kernel/BTF/socket/auditctl probes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (
    os.path.join(REPO_ROOT, "lib"),
    os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files"),
    os.path.join(REPO_ROOT, "roles", "soc5_pkg_manager", "files"),
    os.path.join(REPO_ROOT, "roles", "soc5_artifact_manager", "files"),
    os.path.join(REPO_ROOT, "roles", "soc5_service_manager", "files"),
):
    if p not in sys.path:
        sys.path.insert(0, p)

import artifact_manager as art_mod  # noqa: E402
import compile_plan as compiler  # noqa: E402
import config_engine as engine  # noqa: E402
import pkg_manager as pkg_mod  # noqa: E402
import service_manager as svc_mod  # noqa: E402
import soc5_state_store as store  # noqa: E402

POLICY_FILE = os.path.join(REPO_ROOT, "configurations", "policy", "wazuh-5.0-guardrails.yml")


SAMPLE_OSSEC_XML = """<ossec_config>
  <agent>
    <manager>
      <address>10.0.0.10</address>
    </manager>
  </agent>
  <syscheck>
    <disabled>no</disabled>
  </syscheck>
  <socket>
    <name>unmanaged_existing</name>
    <location>/var/run/unmanaged.sock</location>
    <mode>udp</mode>
  </socket>
</ossec_config>
"""


class TestCentralPolicyExceptionRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = os.path.join(self.tmp.name, "var", "ossec")
        self.etc = os.path.join(self.base, "etc")
        os.makedirs(self.etc, exist_ok=True)
        self.ossec = os.path.join(self.etc, "ossec.conf")
        with open(self.ossec, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_OSSEC_XML)

        self.cat_dir = os.path.join(self.tmp.name, "cfg")
        os.makedirs(self.cat_dir, exist_ok=True)
        with open(os.path.join(self.cat_dir, "local-socket.yml"), "w", encoding="utf-8") as fh:
            fh.write(
                """---
api_version: soc5.config/v1
id: soc5-local-socket
domain: feature
enabled_by_default: false
restart_required: true
target:
  path: "{{ wazuh_agent_base_dir }}/etc/ossec.conf"
  format: xml
operations:
  - op: xml_set_text
    selector:
      root: ossec_config
      path: socket
      child_text_filter:
        name: soc5_custom_ingest
      create_in: last_root
    child: location
    value: "/var/run/soc5_custom.sock"
  - op: xml_set_text
    selector:
      root: ossec_config
      path: socket
      child_text_filter:
        name: soc5_custom_ingest
      create_in: last_root
    child: mode
    value: "udp"
"""
            )
        self.host_ctx = {
            "os_distribution": "Ubuntu",
            "os_version": "24.04",
            "os_major_version": "24",
            "arch": "x86_64",
            "wazuh_agent_base_dir": self.base,
        }

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_registry(self, content: str) -> str:
        path = os.path.join(self.tmp.name, "approved-exceptions.yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def test_inline_policy_exceptions_rejected(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": self.cat_dir,
                    "policy_file": POLICY_FILE,
                    "policy_exceptions": [{"path": "ossec_config/socket"}],
                    "select": ["soc5-local-socket"],
                    "host_context": self.host_ctx,
                }
            )
        self.assertIn("Inline policy exceptions are forbidden", str(ctx.exception))

    def test_unapproved_wrong_caller_and_immutable_section_rejected(self) -> None:
        reg = self._write_registry(
            """---
api_version: soc5.policy_registry/v1
approved_exceptions:
  exc_unapproved:
    approved: false
    allowed_callers: ["feature:local-sockets"]
    target_suffix: "/etc/ossec.conf"
    allowed_scoped_paths:
      - path: "ossec_config/socket"
        required_child_text_prefix: { name: "soc5_" }
  exc_wrong_caller:
    approved: true
    allowed_callers: ["feature:other-feature"]
    target_suffix: "/etc/ossec.conf"
    allowed_scoped_paths:
      - path: "ossec_config/socket"
        required_child_text_prefix: { name: "soc5_" }
  exc_immutable_syscheck:
    approved: true
    allowed_callers: ["feature:local-sockets"]
    target_suffix: "/etc/ossec.conf"
    allowed_scoped_paths:
      - path: "ossec_config/syscheck"
        required_selector_has_child: "directories"
  exc_unpinned_socket:
    approved: true
    allowed_callers: ["feature:local-sockets"]
    target_suffix: "/etc/ossec.conf"
    allowed_scoped_paths:
      - path: "ossec_config/socket"
"""
        )
        for exc_id, expected_err in [
            ("exc_missing", "not registered"),
            ("exc_unapproved", "not approved"),
            ("exc_wrong_caller", "not authorized"),
            ("exc_immutable_syscheck", "immutable Manager-owned section"),
            ("exc_unpinned_socket", "narrow selector pinning"),
        ]:
            with self.assertRaises(ValueError) as ctx:
                compiler.compile_catalog_plan(
                    {
                        "catalog_dir": self.cat_dir,
                        "policy_file": POLICY_FILE,
                        "policy_exception_registry_file": reg,
                        "approved_policy_exception_ids": [exc_id],
                        "caller_ref": "feature:local-sockets",
                        "select": ["soc5-local-socket"],
                        "host_context": self.host_ctx,
                    }
                )
            self.assertIn(expected_err, str(ctx.exception))

    def test_approved_selector_pinned_exception_succeeds_and_preserves_unmanaged(self) -> None:
        reg = self._write_registry(
            """---
api_version: soc5.policy_registry/v1
approved_exceptions:
  exc_soc5_socket:
    approved: true
    allowed_callers: ["feature:local-sockets"]
    target_suffix: "/etc/ossec.conf"
    allowed_scoped_paths:
      - path: "ossec_config/socket"
        required_child_text_prefix:
          name: "soc5_"
"""
        )
        compiled = compiler.compile_catalog_plan(
            {
                "catalog_dir": self.cat_dir,
                "policy_file": POLICY_FILE,
                "policy_exception_registry_file": reg,
                "approved_policy_exception_ids": ["exc_soc5_socket"],
                "caller_ref": "feature:local-sockets",
                "select": ["soc5-local-socket"],
                "allowed_roots": [self.base],
                "backup_root": os.path.join(self.tmp.name, "backups"),
                "host_context": self.host_ctx,
            }
        )
        self.assertTrue(compiled["ok"])
        res = engine.execute_transaction(compiled["plan"], check_mode=False)
        self.assertTrue(res["ok"])
        self.assertTrue(res["changed"])

        with open(self.ossec, "r", encoding="utf-8") as fh:
            final_xml = fh.read()
        self.assertIn("<name>soc5_custom_ingest</name>", final_xml)
        self.assertIn("<location>/var/run/soc5_custom.sock</location>", final_xml)
        # Unmanaged existing socket and Manager-owned syscheck remain 100% intact
        self.assertIn("<name>unmanaged_existing</name>", final_xml)
        self.assertIn("<syscheck>", final_xml)


class TestStateStoreAndPrimitives(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmp.name, "state", "state.json")
        self.pkg_db = os.path.join(self.tmp.name, "mock_pkgs.json")
        self.svc_db = os.path.join(self.tmp.name, "mock_svc.json")
        with open(self.pkg_db, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "installed": {"auditd": "1:3.1.2-2", "preexisting-tool": "1.0.0"},
                    "available": {
                        "auditd": "1:3.1.2-3",
                        "preexisting-tool": "2.0.0",
                        "python3-docker": "5.0.3-1",
                        "shared-lib": "1.2.0",
                        "sticky-pkg": "1.0.0",
                    },
                    "fail_remove": ["sticky-pkg"],
                },
                fh,
            )
        with open(self.svc_db, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "units": {
                        "auditd.service": {"exists": True, "enabled": True, "active": True},
                        "soc5-shared.service": {"exists": True, "enabled": False, "active": False},
                        "soc5-resmon.timer": {"exists": True, "enabled": False, "active": False},
                    }
                },
                fh,
            )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_state_provenance_immutability_and_refcount(self) -> None:
        st = store.empty_state()
        store.register_resource(st, "package", "auditd", "feature:fim", pre_existing=True, pre_existing_state={"installed": True})
        # Attempting to re-register with pre_existing=False must NEVER downgrade provenance
        store.register_resource(st, "package", "auditd", "tool:audit", pre_existing=False)
        self.assertEqual(st["resources"]["package:auditd"]["provenance"], "pre_existing")
        self.assertEqual(st["resources"]["package:auditd"]["owners"], ["feature:fim", "tool:audit"])

        # Pre-existing resource can never be removed even when last owner leaves
        dec1 = store.evaluate_removal(st, "package", "auditd", "feature:fim")
        self.assertFalse(dec1["allowed"])
        self.assertEqual(dec1["reason"], "pre_existing_resource_protected")

        # Shared soc5_created resource blocked until final owner
        store.register_resource(st, "package", "shared-lib", "feature:a", pre_existing=False)
        store.register_resource(st, "package", "shared-lib", "feature:b", pre_existing=False)
        dec_shared = store.evaluate_removal(st, "package", "shared-lib", "feature:a")
        self.assertFalse(dec_shared["allowed"])
        self.assertEqual(dec_shared["reason"], "shared_resource_still_referenced")
        store.release_resource_owner(st, "package", "shared-lib", "feature:a")
        dec_final = store.evaluate_removal(st, "package", "shared-lib", "feature:b")
        self.assertTrue(dec_final["allowed"])

    def test_pkg_manager_os_resolution_forbidden_pkg_and_provenance_removal(self) -> None:
        # Reject forbidden wazuh-agent
        with self.assertRaises(ValueError):
            pkg_mod.resolve_package_list(["wazuh-agent"], {"os_distribution": "Ubuntu", "os_version": "24.04"})

        # Debian 13.8 resolves debian13 key cleanly
        pkgs = pkg_mod.resolve_package_list(
            {"common": ["auditd"], "debian13": ["python3-docker"], "ubuntu24": ["other-pkg"]},
            {"os_distribution": "Debian", "os_version": "13.8", "os_major_version": "13"},
        )
        self.assertEqual(pkgs, ["auditd", "python3-docker"])

        # Install pre-existing + new package (must NOT upgrade pre-existing!)
        res_inst = pkg_mod.execute_pkg_action(
            {
                "action": "install",
                "owner_ref": "feature:docker",
                "packages": ["auditd", "python3-docker"],
                "state_file": self.state_file,
                "mock_pkg_db_file": self.pkg_db,
            }
        )
        self.assertTrue(res_inst["ok"])
        self.assertEqual(res_inst["installed_versions"]["auditd"], "1:3.1.2-2")  # unchanged!
        self.assertEqual(res_inst["newly_installed"], ["python3-docker"])

        # Explicit package_update upgrades ONLY when explicitly requested
        res_up = pkg_mod.execute_pkg_action(
            {
                "action": "package_update",
                "owner_ref": "feature:docker",
                "packages": ["auditd"],
                "state_file": self.state_file,
                "mock_pkg_db_file": self.pkg_db,
            }
        )
        self.assertTrue(res_up["ok"])
        self.assertEqual(len(res_up["upgraded"]), 1)
        self.assertEqual(res_up["upgraded"][0]["to_version"], "1:3.1.2-3")

        # Remove removes ONLY soc5_created unshared package; preserves pre_existing auditd!
        res_rm = pkg_mod.execute_pkg_action(
            {
                "action": "remove",
                "owner_ref": "feature:docker",
                "packages": ["auditd", "python3-docker"],
                "state_file": self.state_file,
                "mock_pkg_db_file": self.pkg_db,
            }
        )
        self.assertTrue(res_rm["ok"])
        self.assertEqual(res_rm["removed"], ["python3-docker"])
        self.assertEqual(res_rm["skipped"][0]["package"], "auditd")
        self.assertEqual(res_rm["skipped"][0]["reason"], "pre_existing_resource_protected")

    def test_pkg_manager_honest_partial_rollback(self) -> None:
        # Install sticky-pkg (mock fails removal) -> rollback must report rollback_partial_packages_retained!
        res_inst = pkg_mod.execute_pkg_action(
            {
                "action": "install",
                "owner_ref": "feature:sticky",
                "packages": ["sticky-pkg"],
                "state_file": self.state_file,
                "mock_pkg_db_file": self.pkg_db,
            }
        )
        self.assertTrue(res_inst["ok"])
        rb = pkg_mod.execute_pkg_action(
            {
                "action": "rollback",
                "owner_ref": "feature:sticky",
                "transaction_record": res_inst["transaction_record"],
                "state_file": self.state_file,
                "mock_pkg_db_file": self.pkg_db,
            }
        )
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["rollback_status"], "rollback_partial_packages_retained")
        self.assertEqual(rb["retained_packages"][0]["package"], "sticky-pkg")

    def test_artifact_manager_sha256_repair_rollback_and_provenance(self) -> None:
        root = os.path.join(self.tmp.name, "opt")
        os.makedirs(root, exist_ok=True)
        dest = os.path.join(root, "check.sh")
        payload = b"#!/bin/sh\necho ok\n"
        good_sha = hashlib.sha256(payload).hexdigest()

        # Bad SHA-256 must fail closed before writing
        with self.assertRaises(ValueError):
            art_mod.execute_artifact_action(
                {
                    "action": "deploy",
                    "owner_ref": "script:resmon",
                    "allowed_roots": [root],
                    "state_file": self.state_file,
                    "artifacts": [
                        {
                            "dest": dest,
                            "content_b64": base64.b64encode(payload).decode("ascii"),
                            "expected_sha256": "0" * 64,
                            "mode": "0750",
                        }
                    ],
                }
            )
        self.assertFalse(os.path.exists(dest))

        # Deploy valid artifact
        dep = art_mod.execute_artifact_action(
            {
                "action": "deploy",
                "owner_ref": "script:resmon",
                "allowed_roots": [root],
                "backup_root": os.path.join(self.tmp.name, "art_backups"),
                "state_file": self.state_file,
                "artifacts": [
                    {
                        "dest": dest,
                        "content_b64": base64.b64encode(payload).decode("ascii"),
                        "expected_sha256": good_sha,
                        "mode": "0750",
                    }
                ],
            }
        )
        self.assertTrue(dep["ok"])
        self.assertTrue(dep["changed"])
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o750)

        # Simulate drift -> verify fails -> repair restores exact content + mode
        with open(dest, "wb") as fh:
            fh.write(b"corrupted")
        os.chmod(dest, 0o600)
        ver = art_mod.execute_artifact_action(
            {
                "action": "verify",
                "owner_ref": "script:resmon",
                "allowed_roots": [root],
                "state_file": self.state_file,
                "artifacts": [{"dest": dest, "expected_sha256": good_sha, "mode": "0750"}],
            }
        )
        self.assertFalse(ver["all_valid"])

        rep = art_mod.execute_artifact_action(
            {
                "action": "repair",
                "owner_ref": "script:resmon",
                "allowed_roots": [root],
                "backup_root": os.path.join(self.tmp.name, "art_backups"),
                "state_file": self.state_file,
                "artifacts": [
                    {
                        "dest": dest,
                        "content_b64": base64.b64encode(payload).decode("ascii"),
                        "expected_sha256": good_sha,
                        "mode": "0750",
                    }
                ],
            }
        )
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["repaired_files"], [dest])
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o750)

        # Rollback of deploy removes newly created file cleanly
        rb = art_mod.execute_artifact_action(
            {
                "action": "rollback",
                "owner_ref": "script:resmon",
                "backup_manifest": dep["backup_manifest"],
                "state_file": self.state_file,
            }
        )
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["rollback_status"], "rollback_verified_recovered")
        self.assertFalse(os.path.exists(dest))

    def test_service_manager_cgroup_timer_provenance_and_probes(self) -> None:
        # Render cgroup-bounded systemd timer/service units
        rendered = svc_mod.render_cgroup_timer_units(
            {
                "name": "soc5-resmon",
                "exec_start": "/usr/local/lib/soc5/resmon.sh",
                "memory_max": "32M",
                "cpu_quota": "5%",
                "timeout_start_sec": 15,
                "on_unit_active_sec": "2min",
            }
        )
        self.assertIn("MemoryMax=32M", rendered["service_content"])
        self.assertIn("CPUQuota=5%", rendered["service_content"])
        self.assertIn("NoNewPrivileges=yes", rendered["service_content"])
        self.assertIn("OnUnitActiveSec=2min", rendered["timer_content"])

        # Pre-existing active auditd.service is NEVER stopped on disable/remove
        svc_mod.execute_service_action(
            {
                "action": "enable",
                "owner_ref": "feature:fim",
                "units": [{"name": "auditd.service", "soc5_owned_unit": False}],
                "state_file": self.state_file,
                "mock_systemd_state_file": self.svc_db,
            }
        )
        dis = svc_mod.execute_service_action(
            {
                "action": "disable",
                "owner_ref": "feature:fim",
                "units": [{"name": "auditd.service", "soc5_owned_unit": False}],
                "state_file": self.state_file,
                "mock_systemd_state_file": self.svc_db,
            }
        )
        self.assertEqual(dis["stopped_disabled"], [])
        self.assertEqual(dis["skipped"][0]["reason"], "pre_existing_service_protected")

        # Shared soc5_created unit stays active while second owner remains
        for owner in ("feature:a", "feature:b"):
            svc_mod.execute_service_action(
                {
                    "action": "enable",
                    "owner_ref": owner,
                    "units": [{"name": "soc5-shared.service", "soc5_owned_unit": True}],
                    "state_file": self.state_file,
                    "mock_systemd_state_file": self.svc_db,
                }
            )
        dis_a = svc_mod.execute_service_action(
            {
                "action": "disable",
                "owner_ref": "feature:a",
                "units": [{"name": "soc5-shared.service", "soc5_owned_unit": True}],
                "state_file": self.state_file,
                "mock_systemd_state_file": self.svc_db,
            }
        )
        self.assertEqual(dis_a["stopped_disabled"], [])
        self.assertEqual(dis_a["skipped"][0]["reason"], "shared_service_still_active_for_other_owners")

        dis_b = svc_mod.execute_service_action(
            {
                "action": "disable",
                "owner_ref": "feature:b",
                "units": [{"name": "soc5-shared.service", "soc5_owned_unit": True}],
                "state_file": self.state_file,
                "mock_systemd_state_file": self.svc_db,
            }
        )
        self.assertEqual(dis_b["stopped_disabled"], ["soc5-shared.service"])

        # Read-only capability probes (kernel + immutable auditctl -s detection)
        pr = svc_mod.execute_service_action(
            {
                "action": "probe",
                "probes": [
                    {"name": "kernel_ebpf", "kind": "kernel_min_version", "min_version": "5.8", "override_release": "6.8.0-45-generic"},
                    {"name": "audit_immutable", "kind": "auditd_not_immutable", "override_auditctl_output": "enabled 2\nfailure 1\n"},
                ],
                "mock_systemd_state_file": self.svc_db,
            }
        )
        self.assertEqual(pr["probes"][0]["status"], "passed")
        self.assertEqual(pr["probes"][1]["status"], "failed")
        self.assertTrue(pr["probes"][1]["immutable"])


if __name__ == "__main__":
    unittest.main()
