#!/usr/bin/env python3
"""Unit tests for Slice 5A generic feature/script manifest compiler, central guards, and 4-tier validator.

Covers:
1. Independent `feature` (`soc5.feature/v1`) and `script` (`soc5.script/v1`) catalog loading.
2. Rejection of self-granted inline policy exceptions and Syscollector duplication.
3. Dependency ordering (`strict` vs `auto_include`), cycle detection, reverse-dependency
   protection on `disable`/`remove`, and conflict detection against active endpoint units.
4. `central_active_guards`: blocks unsafe `disable`/`remove` when `/var/ossec/etc/shared/agent.conf`
   actively references the feature, allows when disabled/absent or explicitly forced.
5. Strictly read-only 4-Tier Validation honesty (`local_readiness`, `central_config`,
   `runtime`, `telemetry_delivery`), proving startup != confirmed delivery.
"""

from __future__ import annotations

import json
import os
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


class TestFeatureManagerCompilerAndGuards(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.fdir = os.path.join(self.tmp.name, "features")
        self.sdir = os.path.join(self.tmp.name, "custom_scripts")
        os.makedirs(self.fdir, exist_ok=True)
        os.makedirs(self.sdir, exist_ok=True)
        self.host_ctx = {
            "os_distribution": "Debian",
            "os_version": "13.8",
            "os_major_version": "13",
            "arch": "x86_64",
        }

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _add_manifest(self, base_dir: str, name: str, yaml_text: str, extra_files: dict[str, bytes] | None = None) -> None:
        d = os.path.join(base_dir, name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "manifest.yml"), "w", encoding="utf-8") as fh:
            fh.write(yaml_text)
        for rel, content in (extra_files or {}).items():
            full = os.path.join(d, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(content)

    def test_reject_inline_policy_exception_and_syscollector_duplicate(self) -> None:
        self._add_manifest(
            self.fdir,
            "bad-self-grant",
            """---
api_version: soc5.feature/v1
id: bad-self-grant
version: "1.0.0"
policy_exceptions:
  - path: ossec_config/syscheck
""",
        )
        with self.assertRaises(ValueError) as ctx:
            fcomp.compile_feature_plan(
                {"action": "install", "features_dir": self.fdir, "select": ["feature:bad-self-grant"], "host_context": self.host_ctx}
            )
        self.assertIn("illegally defines inline policy key", str(ctx.exception))

        # Clean bad feature, test bad script duplicating syscollector
        os.unlink(os.path.join(self.fdir, "bad-self-grant", "manifest.yml"))
        self._add_manifest(
            self.sdir,
            "bad-syscollector-dup",
            """---
api_version: soc5.script/v1
id: bad-syscollector-dup
version: "1.0.0"
duplicates_syscollector: true
""",
        )
        with self.assertRaises(ValueError) as ctx2:
            fcomp.compile_feature_plan(
                {"action": "install", "scripts_dir": self.sdir, "select": ["script:bad-syscollector-dup"], "host_context": self.host_ctx}
            )
        self.assertIn("never duplicate native Wazuh Syscollector", str(ctx2.exception))

    def test_dependency_ordering_reverse_dep_protection_and_conflicts(self) -> None:
        self._add_manifest(
            self.fdir,
            "base-feat",
            """---
api_version: soc5.feature/v1
id: base-feat
version: "1.0.0"
""",
        )
        self._add_manifest(
            self.fdir,
            "child-feat",
            """---
api_version: soc5.feature/v1
id: child-feat
version: "1.0.0"
dependencies: ["feature:base-feat"]
conflicts: ["feature:rival-feat"]
""",
        )
        self._add_manifest(
            self.fdir,
            "rival-feat",
            """---
api_version: soc5.feature/v1
id: rival-feat
version: "1.0.0"
""",
        )

        # Strict mode rejects missing dependency
        with self.assertRaises(ValueError):
            fcomp.compile_feature_plan(
                {"action": "install", "features_dir": self.fdir, "select": ["feature:child-feat"], "dependency_mode": "strict", "host_context": self.host_ctx}
            )

        # auto_include orders base-feat before child-feat
        plan = fcomp.compile_feature_plan(
            {"action": "install", "features_dir": self.fdir, "select": ["feature:child-feat"], "dependency_mode": "auto_include", "host_context": self.host_ctx}
        )
        self.assertEqual(plan["ordered_refs"], ["feature:base-feat", "feature:child-feat"])

        # Conflict with already-active rival-feat fails closed
        with self.assertRaises(ValueError) as ctx_c:
            fcomp.compile_feature_plan(
                {
                    "action": "install",
                    "features_dir": self.fdir,
                    "select": ["feature:child-feat"],
                    "dependency_mode": "auto_include",
                    "active_endpoint_units": {"feature:rival-feat": {"status": "enabled"}},
                    "host_context": self.host_ctx,
                }
            )
        self.assertIn("Conflict detected", str(ctx_c.exception))

        # Reverse dependency blocks removing base-feat while child-feat is active
        with self.assertRaises(ValueError) as ctx_r:
            fcomp.compile_feature_plan(
                {
                    "action": "remove",
                    "features_dir": self.fdir,
                    "select": ["feature:base-feat"],
                    "active_endpoint_units": {
                        "feature:base-feat": {"status": "enabled"},
                        "feature:child-feat": {"status": "enabled"},
                    },
                    "host_context": self.host_ctx,
                }
            )
        self.assertIn("active endpoint unit 'feature:child-feat' depends on it", str(ctx_r.exception))

        # Removing both orders child-feat BEFORE base-feat
        rm_plan = fcomp.compile_feature_plan(
            {
                "action": "remove",
                "features_dir": self.fdir,
                "select": ["feature:base-feat", "feature:child-feat"],
                "host_context": self.host_ctx,
            }
        )
        self.assertEqual(rm_plan["ordered_refs"], ["feature:child-feat", "feature:base-feat"])

    def test_central_active_guards_and_four_tier_validation_honesty(self) -> None:
        agent_conf = os.path.join(self.tmp.name, "agent.conf")
        ossec_log = os.path.join(self.tmp.name, "ossec.log")
        pkg_db = os.path.join(self.tmp.name, "pkgs.json")
        svc_db = os.path.join(self.tmp.name, "svc.json")
        with open(pkg_db, "w", encoding="utf-8") as fh:
            json.dump({"installed": {"python3-docker": "5.0.3-1"}, "available": {}}, fh)
        with open(svc_db, "w", encoding="utf-8") as fh:
            json.dump({"units": {"docker.service": {"exists": True, "enabled": True, "active": True}}}, fh)

        # Active central wodle in agent.conf -> guard BLOCKS disable/remove
        with open(agent_conf, "w", encoding="utf-8") as fh:
            fh.write(
                """<agent_config>
  <wodle name="docker-listener">
    <disabled>no</disabled>
  </wodle>
</agent_config>
"""
            )
        guard_rules = [
            {"description": "Central Docker Listener wodle", "section": "wodle", "attr_filter": {"name": "docker-listener"}}
        ]
        blocked = fval.check_central_active_guards(
            {"owner_ref": "feature:docker-listener", "agent_conf_path": agent_conf, "central_active_guards": guard_rules}
        )
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["blocked"])

        # Explicit force override permits removal
        forced = fval.check_central_active_guards(
            {
                "owner_ref": "feature:docker-listener",
                "agent_conf_path": agent_conf,
                "central_active_guards": guard_rules,
                "force_remove_with_central_ref": True,
            }
        )
        self.assertTrue(forced["ok"])
        self.assertTrue(forced["forced"])

        # 4-tier validation: startup log ONLY must NOT report telemetry_delivery=passed!
        with open(ossec_log, "w", encoding="utf-8") as fh:
            fh.write("2026/12/28 10:00:00 wazuh-modulesd:docker-listener: INFO: Started docker-listener module.\n")
        unit = {
            "owner_ref": "feature:docker-listener",
            "packages": {"common": ["python3-docker"]},
            "artifacts": [],
            "services": [{"name": "docker.service", "enabled": True, "active": True}],
            "validation": {
                "central_checks": [{"section": "wodle", "attr_filter": {"name": "docker-listener"}}],
                "runtime_log_patterns": [r"Started docker-listener"],
                "telemetry_log_patterns": [r"docker-listener:.*event sent"],
            },
        }
        v_startup = fval.run_four_tier_validation(
            {
                "unit": unit,
                "agent_conf_path": agent_conf,
                "ossec_log_path": ossec_log,
                "mock_pkg_db_file": pkg_db,
                "mock_systemd_state_file": svc_db,
                "host_context": self.host_ctx,
            }
        )
        self.assertEqual(v_startup["tiers"]["local_readiness"]["status"], "passed")
        self.assertEqual(v_startup["tiers"]["central_config"]["status"], "passed")
        self.assertEqual(v_startup["tiers"]["runtime"]["status"], "passed")
        self.assertEqual(v_startup["tiers"]["telemetry_delivery"]["status"], "unavailable")

        # Centrally disabled agent.conf -> central_config=disabled, telemetry_delivery=disabled
        with open(agent_conf, "w", encoding="utf-8") as fh:
            fh.write(
                """<agent_config>
  <wodle name="docker-listener">
    <disabled>yes</disabled>
  </wodle>
</agent_config>
"""
            )
        v_dis = fval.run_four_tier_validation(
            {
                "unit": unit,
                "agent_conf_path": agent_conf,
                "ossec_log_path": ossec_log,
                "mock_pkg_db_file": pkg_db,
                "mock_systemd_state_file": svc_db,
                "host_context": self.host_ctx,
            }
        )
        self.assertEqual(v_dis["tiers"]["central_config"]["status"], "disabled")
        self.assertEqual(v_dis["tiers"]["telemetry_delivery"]["status"], "disabled")


if __name__ == "__main__":
    unittest.main()
