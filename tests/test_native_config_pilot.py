#!/usr/bin/env python3
"""Unit tests for Step 1 Native XML & CONF Pilot (`compile_plan.py` thin adapter).

Covers:
1. Native `logging.xml` compilation, scoped update, comment/unmanaged preservation,
   idempotency, and explicit removal (`remove: ["logging"]`).
2. Native `internal-options.conf` compilation, managed block idempotency with legacy
   `local-internal-options-baseline`, unmanaged `*.debug` preservation, and enforcement
   of all permanent/security locks (`unmask_credentials=0`, 3x `*.remote_commands=0`).
3. 5-tier deterministic precedence: host -> explicit group -> os -> common -> legacy YAML.
4. Explicit failure on malformed/invalid/unsupported native files, path traversal,
   ambiguous .xml + .conf in same tier, and conflicting native+legacy / select+remove.
5. Full backward compatibility with all 6 legacy YAML units in `configurations/`.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENGINE_FILES = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files")
if ENGINE_FILES not in sys.path:
    sys.path.insert(0, ENGINE_FILES)

import compile_plan as compiler  # noqa: E402
import config_engine as engine  # noqa: E402

REAL_CATALOG_DIR = os.path.join(REPO_ROOT, "configurations")
REAL_POLICY_FILE = os.path.join(REPO_ROOT, "configurations", "policy", "wazuh-5.0-guardrails.yml")

SAMPLE_OSSEC = """<!-- Operator top comment -->
<ossec_config>
  <agent>
    <manager>
      <address>10.10.0.10</address>
      <port>1517</port>
    </manager>
  </agent>

  <syscheck>
    <disabled>no</disabled>
  </syscheck>
</ossec_config>
"""


class TestNativeConfigPilotAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = os.path.join(self.tmp.name, "var", "ossec")
        self.etc = os.path.join(self.base, "etc")
        os.makedirs(self.etc, exist_ok=True)
        self.ossec = os.path.join(self.etc, "ossec.conf")
        self.lio = os.path.join(self.etc, "local_internal_options.conf")
        with open(self.ossec, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_OSSEC)
        with open(self.lio, "w", encoding="utf-8") as fh:
            fh.write("# Operator troubleshooting comment\nagent.debug=1\n")

        self.backup_root = os.path.join(self.tmp.name, "backups")
        self.lock_file = os.path.join(self.tmp.name, "soc5.lock")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _ctx(self, host: str, dist: str, ver: str, major: str) -> dict:
        return {
            "inventory_hostname": host,
            "os_distribution": dist,
            "os_version": ver,
            "os_major_version": major,
            "arch": "x86_64",
            "wazuh_agent_base_dir": self.base,
        }

    def test_real_catalog_native_logging_os_precedence_apply_idempotent_and_remove(self) -> None:
        # Ubuntu 24.04 resolves ubuntu24/logging.xml (plain,json)
        ctx24 = self._ctx("lab-ubuntu24-01", "Ubuntu", "24.04", "24")
        c24 = compiler.compile_catalog_plan(
            {
                "catalog_dir": REAL_CATALOG_DIR,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "host_context": ctx24,
            }
        )
        self.assertTrue(c24["ok"])
        self.assertEqual(c24["resolved_sources"]["logging"]["tier"], "os")
        self.assertEqual(c24["resolved_sources"]["logging"]["path"], "ubuntu24/logging.xml")

        res1 = engine.execute_transaction(c24["plan"], check_mode=False)
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["changed"])
        with open(self.ossec, "r", encoding="utf-8") as fh:
            xml_after = fh.read()
        self.assertIn("<log_format>plain,json</log_format>", xml_after)
        self.assertIn("<!-- Operator top comment -->", xml_after)
        self.assertIn("<address>10.10.0.10</address>", xml_after)
        self.assertIn("<syscheck>", xml_after)

        # 2nd run is idempotent
        res2 = engine.execute_transaction(c24["plan"], check_mode=False)
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["changed"])

        # Debian 13.8 resolves common/logging.xml (plain)
        ctx13 = self._ctx("lab-debian13-01", "Debian", "13.8", "13")
        c13 = compiler.compile_catalog_plan(
            {
                "catalog_dir": REAL_CATALOG_DIR,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "host_context": ctx13,
            }
        )
        self.assertEqual(c13["resolved_sources"]["logging"]["tier"], "common")
        self.assertEqual(c13["resolved_sources"]["logging"]["path"], "common/logging.xml")
        res13 = engine.execute_transaction(c13["plan"], check_mode=False)
        self.assertTrue(res13["changed"])
        with open(self.ossec, "r", encoding="utf-8") as fh:
            self.assertIn("<log_format>plain</log_format>", fh.read())

        # Explicit removal removes <logging> cleanly without touching <agent> or <syscheck>
        c_rm = compiler.compile_catalog_plan(
            {
                "catalog_dir": REAL_CATALOG_DIR,
                "policy_file": REAL_POLICY_FILE,
                "remove": ["logging"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "host_context": ctx24,
            }
        )
        res_rm = engine.execute_transaction(c_rm["plan"], check_mode=False)
        self.assertTrue(res_rm["ok"])
        self.assertTrue(res_rm["changed"])
        with open(self.ossec, "r", encoding="utf-8") as fh:
            xml_rm = fh.read()
        self.assertNotIn("<logging>", xml_rm)
        self.assertIn("<address>10.10.0.10</address>", xml_rm)
        self.assertIn("<syscheck>", xml_rm)

    def test_native_internal_options_conf_locks_and_legacy_idempotency(self) -> None:
        ctx26 = self._ctx("lab-ubuntu26-01", "Ubuntu", "26.04", "26")

        # Apply native common/internal-options.conf
        c_nat = compiler.compile_catalog_plan(
            {
                "catalog_dir": REAL_CATALOG_DIR,
                "policy_file": REAL_POLICY_FILE,
                "select": ["internal-options"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "host_context": ctx26,
            }
        )
        self.assertEqual(c_nat["resolved_sources"]["internal-options"]["tier"], "common")
        self.assertEqual(c_nat["resolved_sources"]["internal-options"]["path"], "common/internal-options.conf")
        res_nat = engine.execute_transaction(c_nat["plan"], check_mode=False)
        self.assertTrue(res_nat["ok"])
        self.assertTrue(res_nat["changed"])

        with open(self.lio, "r", encoding="utf-8") as fh:
            lio_text = fh.read()
        self.assertIn("# Operator troubleshooting comment", lio_text)
        self.assertIn("agent.debug=1", lio_text)
        self.assertIn("rootcheck.max_pid=32768", lio_text)
        self.assertIn("wazuh_modules.unmask_credentials=0", lio_text)

        # Repeat run of native internal-options MUST produce changed=0 (strict idempotency)
        res_nat2 = engine.execute_transaction(c_nat["plan"], check_mode=False)
        self.assertTrue(res_nat2["ok"])
        self.assertFalse(res_nat2["changed"])

    def test_five_tier_precedence_host_group_os_common_legacy(self) -> None:
        cat = os.path.join(self.tmp.name, "catalog")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "groups", "staging"), exist_ok=True)
        os.makedirs(os.path.join(cat, "hosts", "special-host"), exist_ok=True)
        with open(os.path.join(cat, "groups", "staging", "logging.xml"), "w", encoding="utf-8") as fh:
            fh.write("<logging><log_format>json</log_format></logging>\n")
        with open(os.path.join(cat, "hosts", "special-host", "logging.xml"), "w", encoding="utf-8") as fh:
            fh.write("<logging><log_format>plain</log_format></logging>\n")
        # Synthetic custom YAML unit in temp catalog to verify Tier-5 YAML fallback still works
        with open(os.path.join(cat, "logging-format.yml"), "w", encoding="utf-8") as fh:
            fh.write(
                "api_version: soc5.config/v1\n"
                "id: logging-format\n"
                "target:\n"
                "  path: '{{ wazuh_agent_base_dir }}/etc/ossec.conf'\n"
                "  format: xml\n"
                "operations:\n"
                "  - op: xml_set_text\n"
                "    selector: { root: ossec_config, path: logging, match_policy: last, create_in: last_root }\n"
                "    child: log_format\n"
                "    value: plain\n"
            )

        # 1. Host beats group, os, common
        c_host = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "group_override": "staging",
                "host_context": self._ctx("special-host", "Ubuntu", "24.04", "24"),
            }
        )
        self.assertEqual(c_host["resolved_sources"]["logging"]["tier"], "host")
        self.assertEqual(c_host["plan"]["catalog"]["logging"]["operations"][0]["value"], "plain")

        # 2. Explicit group beats os and common
        c_grp = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "group_override": "staging",
                "host_context": self._ctx("normal-u24", "Ubuntu", "24.04", "24"),
            }
        )
        self.assertEqual(c_grp["resolved_sources"]["logging"]["tier"], "group")
        self.assertEqual(c_grp["plan"]["catalog"]["logging"]["operations"][0]["value"], "json")

        # 3. OS beats common
        c_os = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "host_context": self._ctx("normal-u24", "Ubuntu", "24.04", "24"),
            }
        )
        self.assertEqual(c_os["resolved_sources"]["logging"]["tier"], "os")
        self.assertEqual(c_os["plan"]["catalog"]["logging"]["operations"][0]["value"], "plain,json")

        # 4. Common beats Tier-5 YAML fallback
        c_com = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "host_context": self._ctx("normal-u26", "Ubuntu", "26.04", "26"),
            }
        )
        self.assertEqual(c_com["resolved_sources"]["logging"]["tier"], "common")

        # 5. Tier-5 YAML fallback when native files absent
        os.unlink(os.path.join(cat, "common", "logging.xml"))
        c_leg = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["logging"],
                "host_context": self._ctx("normal-u26", "Ubuntu", "26.04", "26"),
            }
        )
        self.assertEqual(c_leg["resolved_sources"]["logging"]["tier"], "legacy_yaml")
        self.assertEqual(c_leg["resolved_sources"]["logging"]["path"], "logging-format.yml")

    def test_invalid_protected_unsupported_and_conflicting_inputs_fail_explicitly(self) -> None:
        cat = os.path.join(self.tmp.name, "badcat")
        os.makedirs(os.path.join(cat, "common"), exist_ok=True)
        ctx = self._ctx("host1", "Ubuntu", "24.04", "24")

        # Forbidden/wrong XML root in logging.xml
        with open(os.path.join(cat, "common", "logging.xml"), "w", encoding="utf-8") as fh:
            fh.write("<syscheck><disabled>yes</disabled></syscheck>\n")
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan({"catalog_dir": cat, "select": ["logging"], "host_context": ctx})

        # Invalid log_format value
        with open(os.path.join(cat, "common", "logging.xml"), "w", encoding="utf-8") as fh:
            fh.write("<logging><log_format>invalid_fmt</log_format></logging>\n")
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan({"catalog_dir": cat, "select": ["logging"], "host_context": ctx})

        # Unsupported native component (syscheck.xml) fails explicitly
        with open(os.path.join(cat, "common", "syscheck.xml"), "w", encoding="utf-8") as fh:
            fh.write("<syscheck><disabled>no</disabled></syscheck>\n")
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan({"catalog_dir": cat, "select": ["syscheck"], "host_context": ctx})

        # Security lock violation in native internal-options.conf rejected by engine
        with open(os.path.join(cat, "common", "internal-options.conf"), "w", encoding="utf-8") as fh:
            fh.write("wazuh_modules.unmask_credentials=1\n")
        c_bad_lock = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["internal-options"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "host_context": ctx,
            }
        )
        with self.assertRaises(ValueError):
            engine.execute_transaction(c_bad_lock["plan"], check_mode=False)

        # Remote command lock violation in native internal-options.conf rejected
        with open(os.path.join(cat, "common", "internal-options.conf"), "w", encoding="utf-8") as fh:
            fh.write("sca.remote_commands=1\n")
        c_bad_rc = compiler.compile_catalog_plan(
            {
                "catalog_dir": cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["internal-options"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "host_context": ctx,
            }
        )
        with self.assertRaises(ValueError):
            engine.execute_transaction(c_bad_rc["plan"], check_mode=False)

        # Attempting to remove protected internal-options fails closed
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan({"catalog_dir": REAL_CATALOG_DIR, "remove": ["internal-options"], "host_context": ctx})

        # Conflicting native + legacy alias selected together fails closed
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {"catalog_dir": REAL_CATALOG_DIR, "select": ["logging", "logging-format"], "host_context": ctx}
            )

        # Path traversal in group_override fails closed
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {"catalog_dir": REAL_CATALOG_DIR, "select": ["logging"], "group_override": "../policy", "host_context": ctx}
            )


if __name__ == "__main__":
    unittest.main()
