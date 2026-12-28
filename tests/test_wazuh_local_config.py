#!/usr/bin/env python3
"""Unit & guardrail tests for Slice 4 Wazuh catalog, isolated mount-namespace validator, and specialized ops."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENGINE_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "config_engine.py")
COMPILER_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "compile_plan.py")
STAGED_VAL_PATH = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "files", "validate_wazuh_staged.py")
WPK_MIG_PATH = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "files", "wpk_ca_migration.py")
APT_PROT_PATH = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "files", "apt_protection.py")
CATALOG_DIR = os.path.join(REPO_ROOT, "configurations")
POLICY_FILE = os.path.join(REPO_ROOT, "configurations", "policy", "wazuh-5.0-guardrails.yml")
TASKS_DIR = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "tasks")
PLAYBOOK_PATH = os.path.join(REPO_ROOT, "playbooks", "configure.yml")


def load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


CE = load_module("config_engine", ENGINE_PATH)
CP = load_module("compile_plan", COMPILER_PATH)
VWS = load_module("validate_wazuh_staged", STAGED_VAL_PATH)
WPK = load_module("wpk_ca_migration", WPK_MIG_PATH)


SAMPLE_OSSEC = textwrap.dedent(
    """\
    <!-- Top comment preserved -->
    <ossec_config>
      <agent>
        <manager>
          <endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>
        </manager>
        <ssl>
          <verify_host>yes</verify_host>
        </ssl>
      </agent>

      <syscheck>
        <disabled>no</disabled>
      </syscheck>

      <!-- Commented-out active-response untouched:
      <active-response>
        <disabled>no</disabled>
      </active-response>
      -->

      <active-response>
        <disabled>no</disabled>
        <ca_store>etc/custom_wpk_ca.pem</ca_store>
        <ca_verification>yes</ca_verification>
        <repeated_offenders>30,60</repeated_offenders>
      </active-response>
    </ossec_config>

    <ossec_config>
      <sca>
        <enabled>yes</enabled>
      </sca>
    </ossec_config>
    """
)


def install_realistic_wazuh5_daemons(base_dir: str, modulesd_ignore_invalid: bool = False) -> None:
    """Install 4 `-c`-capable daemons AND realistic wazuh-modulesd (#ifdef CLIENT: rejects -c, reads live path)."""
    bin_dir = os.path.join(base_dir, "bin")
    os.makedirs(bin_dir, exist_ok=True)

    c_daemon_src = textwrap.dedent(
        """\
        #!/usr/bin/env python3
        import re, sys, xml.etree.ElementTree as ET
        args = sys.argv[1:]
        if "-c" not in args or "-t" not in args:
            sys.stderr.write("expected -c <path> -t\\n")
            sys.exit(2)
        cfg = args[args.index("-c") + 1]
        with open(cfg, "r", encoding="utf-8") as fh:
            raw = fh.read()
        cleaned = re.sub(r"<!--.*?-->", "", raw, flags=re.S).strip()
        try:
            ET.fromstring("<root>" + cleaned + "</root>")
        except Exception as exc:
            sys.stderr.write(f"XML syntax error: {exc}\\n")
            sys.exit(1)
        sys.exit(0)
        """
    )
    for d in VWS.C_FLAG_DAEMONS:
        p = os.path.join(bin_dir, d)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(c_daemon_src)
        os.chmod(p, 0o755)

    # wazuh-modulesd (#ifdef CLIENT) MUST reject -c and read <base_dir>/etc/ossec.conf directly!
    modulesd_src = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import os, re, sys, xml.etree.ElementTree as ET
        args = sys.argv[1:]
        if "-c" in args:
            sys.stderr.write("wazuh-modulesd: invalid option -- 'c'\\n")
            sys.exit(1)
        if "-t" not in args:
            sys.exit(2)
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cfg = os.path.join(base, "etc", "ossec.conf")
        with open(cfg, "r", encoding="utf-8") as fh:
            raw = fh.read()
        cleaned = re.sub(r"<!--.*?-->", "", raw, flags=re.S).strip()
        try:
            root = ET.fromstring("<root>" + cleaned + "</root>")
        except Exception as exc:
            sys.stderr.write(f"XML syntax error: {{exc}}\\n")
            sys.exit(1)
        if not {modulesd_ignore_invalid!r}:
            for au in root.iter("agent-upgrade"):
                en = au.find("enabled")
                if en is not None and (en.text or "").strip() not in ("yes", "no"):
                    sys.stderr.write(f"Invalid content for tag 'enabled' at module 'agent-upgrade'.\\n")
                    sys.exit(1)
        sys.exit(0)
        """
    )
    mp = os.path.join(bin_dir, "wazuh-modulesd")
    with open(mp, "w", encoding="utf-8") as fh:
        fh.write(modulesd_src)
    os.chmod(mp, 0o755)


class TestIsolatedModulesdStagedValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="soc5-mod-ns-")
        self.base = self.tmp.name
        os.makedirs(os.path.join(self.base, "etc"), exist_ok=True)
        self.ossec = os.path.join(self.base, "etc", "ossec.conf")
        with open(self.ossec, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_OSSEC)
        os.chmod(self.ossec, 0o640)
        install_realistic_wazuh5_daemons(self.base)

    def tearDown(self):
        self.tmp.cleanup()

    def test_private_mount_namespace_validates_staged_without_touching_live_file(self):
        before = VWS.file_guard_snapshot(self.ossec)
        res = VWS.verify_staged_capability(self.base)
        after = VWS.file_guard_snapshot(self.ossec)

        self.assertEqual(before, after)
        self.assertTrue(res["ok"], f"Probe failed: {res}")
        self.assertTrue(res["live_untouched"])
        self.assertTrue(res["c_flag_valid_passed"])
        self.assertTrue(res["c_flag_invalid_rejected"])
        self.assertTrue(res["modulesd_isolation_established"])
        self.assertTrue(res["modulesd_valid_passed"])
        self.assertTrue(res["modulesd_invalid_rejected"])

    def test_fail_closed_if_modulesd_does_not_reject_invalid_agent_upgrade(self):
        install_realistic_wazuh5_daemons(self.base, modulesd_ignore_invalid=True)
        res = VWS.verify_staged_capability(self.base)
        self.assertFalse(res["ok"])
        self.assertFalse(res["modulesd_invalid_rejected"])


class TestWazuhCatalogSpecializedOpsAndNonInterference(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="soc5-wcat-")
        self.base = os.path.join(self.tmp.name, "wazuh")
        self.apt_dir = os.path.join(self.tmp.name, "apt_prefs")
        self.backup_root = os.path.join(self.base, "backup", "soc5-local-config")
        self.lock_file = os.path.join(self.tmp.name, "engine.lock")
        os.makedirs(os.path.join(self.base, "etc"), exist_ok=True)
        os.makedirs(self.apt_dir, exist_ok=True)
        self.ossec = os.path.join(self.base, "etc", "ossec.conf")
        self.lio = os.path.join(self.base, "etc", "local_internal_options.conf")
        self.apt_pin = os.path.join(self.apt_dir, "99-soc5-wazuh-agent")
        with open(self.ossec, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_OSSEC)
        os.chmod(self.ossec, 0o640)
        install_realistic_wazuh5_daemons(self.base)

    def tearDown(self):
        self.tmp.cleanup()

    def _compile(self, **kwargs):
        req = {
            "catalog_dir": CATALOG_DIR,
            "policy_file": POLICY_FILE,
            "allowed_roots": [os.path.join(self.base, "etc"), self.apt_dir],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
            "staged_validator": {"argv": [sys.executable, STAGED_VAL_PATH], "params": {"base_dir": self.base}},
            "host_context": {
                "os_distribution": "Ubuntu",
                "os_version": "26.04",
                "os_major_version": "26",
                "arch": "x86_64",
                "wazuh_agent_base_dir": self.base,
            },
        }
        req.update(kwargs)
        out = CP.compile_catalog_plan(req)
        self.assertTrue(out["ok"], out)
        return out["plan"]

    def test_single_unit_selection_non_interference(self):
        """Selecting ONLY active-response must NOT create local_internal_options.conf or <agent-upgrade>."""
        plan = self._compile(select=["active-response"])
        res = CE.execute_transaction(plan, check_mode=False)
        self.assertTrue(res["ok"])
        self.assertEqual(res["selected_units"], ["active-response"])
        self.assertFalse(os.path.exists(self.lio))
        with open(self.ossec, "r", encoding="utf-8") as fh:
            txt = fh.read()
        self.assertIn("<disabled>yes</disabled>", txt)
        self.assertNotIn("<agent-upgrade>", txt)
        self.assertIn("<repeated_offenders>30,60</repeated_offenders>", txt)

    def test_unified_transaction_wpk_migration_preserves_custom_ca_store_and_apt_pin_rollback(self):
        """WPK migration + baseline units + APT pin run in ONE transaction; custom WPK CA preserved; rollback restores ALL."""
        plan = self._compile(
            pre_transforms=[
                {
                    "id": "wpk_ca_migration",
                    "target_path": self.ossec,
                    "format": "xml",
                    "restart_required": True,
                    "argv": [sys.executable, WPK_MIG_PATH],
                },
                {
                    "id": "apt_protection",
                    "target_path": self.apt_pin,
                    "format": "raw",
                    "create_if_missing": True,
                    "default_mode": "0644",
                    "restart_required": False,
                    "params": {"state": "present", "pin_priority": -1},
                    "argv": [sys.executable, APT_PROT_PATH],
                },
            ]
        )
        res = CE.execute_transaction(plan, check_mode=False)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["staged_validation"]["passed"])
        self.assertIn("migrated_legacy_wpk_ca_from_active_response", res["notes"])
        self.assertTrue(os.path.isfile(self.apt_pin))
        self.assertTrue(os.path.isfile(self.lio))

        with open(self.ossec, "r", encoding="utf-8") as fh:
            out_ossec = fh.read()
        # Custom migrated WPK CA preserved (NOT overwritten with etc/wpk_root.pem)
        self.assertIn("<ca_store>etc/custom_wpk_ca.pem</ca_store>", out_ossec)
        self.assertNotIn("etc/wpk_root.pem", out_ossec)
        # Legacy tags stripped from <active-response>
        roots = CE.parse_xml_roots(out_ossec)
        ar = roots[0].find("active-response")
        self.assertEqual(ar.findtext("disabled").strip(), "yes")
        self.assertIsNone(ar.find("ca_store"))
        self.assertIsNone(ar.find("ca_verification"))

        # Baseline local_internal_options.conf verified
        with open(self.lio, "r", encoding="utf-8") as fh:
            out_lio = fh.read()
        self.assertIn("rootcheck.max_pid=32768", out_lio)
        self.assertIn("sca.remote_commands=0", out_lio)
        self.assertIn("wazuh_command.remote_commands=0", out_lio)
        self.assertIn("logcollector.remote_commands=0", out_lio)
        self.assertIn("wazuh_modules.unmask_credentials=0", out_lio)

        # Idempotent 2nd run
        res2 = CE.execute_transaction(plan, check_mode=False)
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["changed"])
        self.assertFalse(res2["restart_required"])

        # Unified rollback restores ossec.conf AND deletes both local_internal_options.conf & APT pin!
        rb = CE.verified_rollback(res["backup_dir"], lock_file=self.lock_file)
        self.assertTrue(rb["ok"])
        self.assertTrue(rb["files_verified"])
        self.assertFalse(os.path.exists(self.lio))
        self.assertFalse(os.path.exists(self.apt_pin))
        with open(self.ossec, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), SAMPLE_OSSEC)

    def test_security_locks_and_policy_guardrails_enforced(self):
        # Attempting unmask_credentials=1 via native internal-options.conf MUST fail
        bad_cat = os.path.join(self.tmp.name, "bad_lio_cat")
        os.makedirs(os.path.join(bad_cat, "common"), exist_ok=True)
        with open(os.path.join(bad_cat, "common", "internal-options.conf"), "w", encoding="utf-8") as fh:
            fh.write("wazuh_modules.unmask_credentials=1\n")
        plan_bad_lock = self._compile(catalog_dir=bad_cat, select=["internal-options"])
        with self.assertRaisesRegex(ValueError, "permanently locked"):
            CE.execute_transaction(plan_bad_lock, check_mode=True)

        # Attempting Manager-owned <syscheck> via custom YAML unit MUST fail
        plan_bad_xml = self._compile(select=[])
        plan_bad_xml["catalog"]["evil"] = {
            "api_version": "soc5.config/v1",
            "id": "evil",
            "target": {"path": self.ossec, "format": "xml"},
            "operations": [
                {
                    "op": "xml_set_text",
                    "selector": {"root": "ossec_config", "path": "syscheck", "match_policy": "last"},
                    "child": "disabled",
                    "value": "yes",
                }
            ],
        }
        plan_bad_xml["selected_ids"] = ["evil"]
        with self.assertRaisesRegex(ValueError, "Ownership policy violation"):
            CE.execute_transaction(plan_bad_xml, check_mode=True)

    def test_role_guardrails_no_inline_if_in_asserts_and_catalog_defaults(self):
        for fname in sorted(os.listdir(TASKS_DIR)):
            if not fname.endswith(".yml"):
                continue
            with open(os.path.join(TASKS_DIR, fname), "r", encoding="utf-8") as fh:
                tasks = yaml.safe_load(fh) or []
            for task in tasks:
                assert_block = task.get("ansible.builtin.assert") or task.get("assert")
                if not assert_block:
                    continue
                for expr in assert_block.get("that", []):
                    self.assertNotIn(" if ", str(expr), f"Inline 'if' in assert.that ({fname}: {expr})")

        with open(os.path.join(CATALOG_DIR, "common", "internal-options.conf"), "r", encoding="utf-8") as fh:
            lio_text = fh.read()
        self.assertIn("rootcheck.max_pid=32768", lio_text)
        self.assertIn("wazuh_modules.unmask_credentials=0", lio_text)


if __name__ == "__main__":
    unittest.main()
