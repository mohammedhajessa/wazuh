#!/usr/bin/env python3
"""Unit and guardrail regression tests for Slice 4 (roles/wazuh_local_config)."""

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
HELPER_PATH = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "files", "manage_local_config.py")
DEFAULTS_PATH = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "defaults", "main.yml")
TASKS_DIR = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "tasks")
PLAYBOOK_PATH = os.path.join(REPO_ROOT, "playbooks", "configure.yml")


def load_helper_module():
    spec = importlib.util.spec_from_file_location("manage_local_config", HELPER_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


MLC = load_helper_module()


SAMPLE_MULTI_BLOCK_OSSEC = textwrap.dedent(
    """\
    <!-- SOC5 top header comment preserved -->
    <ossec_config>
      <!-- Protected agent block -->
      <agent>
        <manager>
          <endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>
        </manager>
        <ssl>
          <verify_host>yes</verify_host>
        </ssl>
        <batch>
          <max_events>500</max_events>
        </batch>
      </agent>

      <!-- Manager-owned syscheck must remain byte-for-byte untouched -->
      <syscheck>
        <disabled>no</disabled>
        <frequency>43200</frequency>
      </syscheck>

      <!-- Commented-out active-response example MUST remain untouched:
      <active-response>
        <disabled>no</disabled>
      </active-response>
      -->

      <active-response>
        <!-- Legacy WPK CA settings from older configs -->
        <disabled>no</disabled>
        <ca_store>etc/custom_wpk_ca.pem</ca_store>
        <ca_verification>yes</ca_verification>
        <repeated_offenders>30,60,120</repeated_offenders>
      </active-response>
    </ossec_config>

    <!-- Second sibling ossec_config block (valid in Wazuh 5.0) -->
    <ossec_config>
      <sca>
        <enabled>yes</enabled>
      </sca>
      <localfile>
        <log_format>syslog</log_format>
        <location>/var/log/auth.log</location>
      </localfile>
    </ossec_config>
    """
)


def install_stub_daemons(base_dir: str, reject_all: bool = False, accept_invalid: bool = False) -> None:
    bin_dir = os.path.join(base_dir, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    for daemon in MLC.DAEMONS:
        path = os.path.join(bin_dir, daemon)
        script = textwrap.dedent(
            f"""\
            #!/usr/bin/env python3
            import re, sys, xml.etree.ElementTree as ET
            args = sys.argv[1:]
            if "-c" not in args or "-t" not in args:
                sys.stderr.write("missing -c or -t\\n")
                sys.exit(2)
            cfg_path = args[args.index("-c") + 1]
            if {reject_all!r}:
                sys.stderr.write("simulated daemon -t rejection\\n")
                sys.exit(1)
            if {accept_invalid!r}:
                sys.exit(0)
            with open(cfg_path, "r", encoding="utf-8") as fh:
                raw = fh.read()
            cleaned = re.sub(r"<!--.*?-->", "", raw, flags=re.S).strip()
            try:
                ET.fromstring("<root>" + cleaned + "</root>")
            except Exception as exc:
                sys.stderr.write(f"XML parse error: {{exc}}\\n")
                sys.exit(1)
            sys.exit(0)
            """
        )
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script)
        os.chmod(path, 0o755)


class TestOssecConfSurgicalEdits(unittest.TestCase):
    def test_multi_sibling_blocks_comments_and_legacy_wpk_ca_migration(self):
        cfg = {
            "active_response": {
                "state": "present",
                "disabled": True,
                "migrate_legacy_wpk_ca": True,
            },
            "agent_upgrade": {
                "state": "present",
                "enabled": True,
                "ca_verification_enabled": True,
                "ca_stores": [],
            },
            "logging": {"state": "unmanaged"},
            "labels": {"state": "unmanaged"},
            "agent_local": {},
        }
        updated, notes = MLC.render_updated_ossec_conf(SAMPLE_MULTI_BLOCK_OSSEC, cfg)

        # Comments & commented-out XML preserved verbatim
        self.assertIn("<!-- SOC5 top header comment preserved -->", updated)
        self.assertIn("<!-- Second sibling ossec_config block (valid in Wazuh 5.0) -->", updated)
        self.assertIn("<!-- Commented-out active-response example MUST remain untouched:", updated)
        self.assertIn("<!-- Legacy WPK CA settings from older configs -->", updated)

        # Multiple sibling <ossec_config> blocks preserved
        blocks = MLC.parse_xml_blocks(updated)
        self.assertEqual(len(blocks), 2)
        self.assertTrue(all(b.tag == "ossec_config" for b in blocks))

        # Active Response disabled, repeated_offenders preserved, legacy WPK CA tags removed
        ar = blocks[0].find("active-response")
        self.assertIsNotNone(ar)
        self.assertEqual(ar.findtext("disabled").strip(), "yes")
        self.assertEqual(ar.findtext("repeated_offenders").strip(), "30,60,120")
        self.assertIsNone(ar.find("ca_store"))
        self.assertIsNone(ar.find("ca_verification"))

        # Legacy custom ca_store migrated into <agent-upgrade><ca_verification>
        au = blocks[1].find("agent-upgrade")
        self.assertIsNotNone(au)
        self.assertEqual(au.findtext("enabled").strip(), "yes")
        cv = au.find("ca_verification")
        self.assertIsNotNone(cv)
        self.assertEqual(cv.findtext("enabled").strip(), "yes")
        self.assertEqual([e.text.strip() for e in cv.findall("ca_store")], ["etc/custom_wpk_ca.pem"])
        self.assertIn("migrated_legacy_wpk_ca_from_active_response", notes)
        self.assertIn("wpk_ca_configured_in_agent_upgrade", notes)

        # Manager-owned & enrollment sections untouched
        self.assertEqual(
            MLC.extract_protected_fingerprint(SAMPLE_MULTI_BLOCK_OSSEC),
            MLC.extract_protected_fingerprint(updated),
        )

        # Strict idempotency on second pass
        updated2, _ = MLC.render_updated_ossec_conf(updated, cfg)
        self.assertEqual(updated, updated2)

    def test_default_wpk_ca_store_and_strip_deprecated_4x_wait_tags(self):
        raw = textwrap.dedent(
            """\
            <ossec_config>
              <agent>
                <manager><endpoint>10.0.0.10:1517/wazuh-manager/</endpoint></manager>
              </agent>
              <agent-upgrade>
                <enabled>no</enabled>
                <notification_wait_start>60</notification_wait_start>
                <notification_wait_max>600</notification_wait_max>
                <notification_wait_factor>2</notification_wait_factor>
              </agent-upgrade>
            </ossec_config>
            """
        )
        cfg = {
            "active_response": {"state": "present", "disabled": True},
            "agent_upgrade": {"state": "present", "enabled": True, "ca_verification_enabled": True, "ca_stores": []},
        }
        updated, _ = MLC.render_updated_ossec_conf(raw, cfg)
        blocks = MLC.parse_xml_blocks(updated)
        au = blocks[0].find("agent-upgrade")
        self.assertEqual(au.findtext("enabled").strip(), "yes")
        self.assertIsNone(au.find("notification_wait_start"))
        self.assertIsNone(au.find("notification_wait_max"))
        self.assertIsNone(au.find("notification_wait_factor"))
        cv = au.find("ca_verification")
        self.assertEqual(cv.findtext("enabled").strip(), "yes")
        self.assertEqual(cv.findtext("ca_store").strip(), "etc/wpk_root.pem")

    def test_opt_in_logging_labels_and_agent_local_add_update_remove(self):
        cfg_add = {
            "active_response": {"state": "present", "disabled": True},
            "agent_upgrade": {"state": "present", "enabled": True, "ca_verification_enabled": True},
            "logging": {"state": "present", "log_format": "plain,json"},
            "labels": {
                "state": "present",
                "items": [
                    {"key": "env", "value": "staging"},
                    {"key": "secret_tag", "value": "ops", "hidden": True},
                ],
            },
            "agent_local": {
                "config-profile": "ubuntu, ubuntu26",
                "notify_time": 10,
                "auto_restart": True,
                "stats_report": {"enabled": True, "interval": "60s"},
                "config_report": {"enabled": False},
            },
        }
        after_add, _ = MLC.render_updated_ossec_conf(SAMPLE_MULTI_BLOCK_OSSEC, cfg_add)
        blocks = MLC.parse_xml_blocks(after_add)
        self.assertEqual(blocks[1].find("logging").findtext("log_format").strip(), "plain,json")
        labels = blocks[1].find("labels").findall("label")
        self.assertEqual(len(labels), 2)
        self.assertEqual(labels[0].attrib.get("key"), "env")
        self.assertEqual(labels[1].attrib.get("hidden"), "yes")

        agent = blocks[0].find("agent")
        self.assertEqual(agent.findtext("config-profile").strip(), "ubuntu, ubuntu26")
        self.assertEqual(agent.findtext("notify_time").strip(), "10")
        self.assertEqual(agent.findtext("auto_restart").strip(), "yes")
        self.assertEqual(agent.find("stats_report").findtext("interval").strip(), "60s")
        self.assertEqual(agent.find("config_report").findtext("enabled").strip(), "no")
        self.assertEqual(
            MLC.extract_protected_fingerprint(SAMPLE_MULTI_BLOCK_OSSEC),
            MLC.extract_protected_fingerprint(after_add),
        )

        # Idempotent re-apply
        after_add2, _ = MLC.render_updated_ossec_conf(after_add, cfg_add)
        self.assertEqual(after_add, after_add2)

        # Remove opt-in settings cleanly
        cfg_remove = {
            "active_response": {"state": "present", "disabled": True},
            "agent_upgrade": {"state": "present", "enabled": True, "ca_verification_enabled": True},
            "logging": {"state": "absent"},
            "labels": {"state": "absent"},
            "agent_local": {
                "config-profile": {"state": "absent"},
                "notify_time": {"state": "absent"},
                "auto_restart": {"state": "absent"},
                "stats_report": {"state": "absent"},
                "config_report": {"state": "absent"},
            },
        }
        after_rm, _ = MLC.render_updated_ossec_conf(after_add, cfg_remove)
        blocks_rm = MLC.parse_xml_blocks(after_rm)
        self.assertIsNone(blocks_rm[1].find("logging"))
        self.assertIsNone(blocks_rm[1].find("labels"))
        agent_rm = blocks_rm[0].find("agent")
        for tag in ("config-profile", "notify_time", "auto_restart", "stats_report", "config_report"):
            self.assertIsNone(agent_rm.find(tag))
        self.assertEqual(
            MLC.extract_protected_fingerprint(SAMPLE_MULTI_BLOCK_OSSEC),
            MLC.extract_protected_fingerprint(after_rm),
        )

    def test_rejects_manager_owned_and_protected_agent_sections(self):
        for forbidden in ("syscheck", "sca", "wodle", "localfile", "rootcheck", "client"):
            with self.assertRaises(ValueError):
                MLC.render_updated_ossec_conf(SAMPLE_MULTI_BLOCK_OSSEC, {forbidden: {"disabled": True}})

        for protected_child in ("manager", "ssl", "enrollment", "batch", "disable-active-response"):
            with self.assertRaises(ValueError):
                MLC.render_updated_ossec_conf(
                    SAMPLE_MULTI_BLOCK_OSSEC,
                    {"agent_local": {protected_child: "bad"}},
                )


class TestLocalInternalOptions(unittest.TestCase):
    def test_baseline_preserves_comments_and_unmanaged_debug_and_strips_unsafe_override(self):
        original = textwrap.dedent(
            """\
            # Operator troubleshooting comment
            wazuh_modules.debug=2
            # Unsafe override outside managed block must be replaced by locked 0
            wazuh_modules.unmask_credentials=1
            sca.remote_commands=1
            """
        )
        managed = {
            "rootcheck.max_pid": "32768",
            "sca.remote_commands": "0",
            "wazuh_command.remote_commands": "0",
            "logcollector.remote_commands": "0",
            "wazuh_modules.unmask_credentials": "0",
        }
        rendered = MLC.render_updated_local_internal_options(original, managed, [])
        self.assertIn("# Operator troubleshooting comment", rendered)
        self.assertIn("wazuh_modules.debug=2", rendered)
        self.assertNotIn("wazuh_modules.unmask_credentials=1", rendered)
        self.assertNotIn("sca.remote_commands=1", rendered)
        self.assertIn("rootcheck.max_pid=32768", rendered)
        self.assertIn("sca.remote_commands=0", rendered)
        self.assertIn("wazuh_command.remote_commands=0", rendered)
        self.assertIn("logcollector.remote_commands=0", rendered)
        self.assertIn("wazuh_modules.unmask_credentials=0", rendered)

        # Idempotent 2nd render
        rendered2 = MLC.render_updated_local_internal_options(rendered, managed, [])
        self.assertEqual(rendered, rendered2)

    def test_security_locks_hard_reject_unmask_credentials_and_locked_removals(self):
        # unmask_credentials=1 ALWAYS rejected (even if enforce_security_locks=False)
        for lock_flag in (True, False):
            with self.assertRaises(ValueError):
                MLC.render_updated_local_internal_options(
                    "",
                    {"wazuh_modules.unmask_credentials": "1"},
                    [],
                    enforce_security_locks=lock_flag,
                )
            with self.assertRaises(ValueError):
                MLC.render_updated_local_internal_options(
                    "",
                    {},
                    ["wazuh_modules.unmask_credentials"],
                    enforce_security_locks=lock_flag,
                )

        # remote_commands=1 or removal rejected while enforce_security_locks=True
        for key in ("sca.remote_commands", "wazuh_command.remote_commands", "logcollector.remote_commands"):
            with self.assertRaises(ValueError):
                MLC.render_updated_local_internal_options("", {key: "1"}, [], enforce_security_locks=True)
            with self.assertRaises(ValueError):
                MLC.render_updated_local_internal_options("", {}, [key], enforce_security_locks=True)

    def test_add_update_remove_unmanaged_option(self):
        rendered1 = MLC.render_updated_local_internal_options(
            "agent.debug=1\n",
            {"rootcheck.max_pid": "32768", "syscheck.sleep": "5"},
            [],
        )
        self.assertIn("syscheck.sleep=5", rendered1)
        rendered2 = MLC.render_updated_local_internal_options(
            rendered1,
            {"rootcheck.max_pid": "32768"},
            ["syscheck.sleep", "agent.debug"],
        )
        self.assertNotIn("syscheck.sleep", rendered2)
        self.assertNotIn("agent.debug", rendered2)
        self.assertIn("rootcheck.max_pid=32768", rendered2)


class TestStagedValidationCheckAtomicBackupRollback(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="soc5-lc-unit-")
        self.base = self.tmp.name
        os.makedirs(os.path.join(self.base, "etc"), exist_ok=True)
        self.ossec_path = os.path.join(self.base, "etc", "ossec.conf")
        self.lio_path = os.path.join(self.base, "etc", "local_internal_options.conf")
        with open(self.ossec_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_MULTI_BLOCK_OSSEC)
        os.chmod(self.ossec_path, 0o640)
        install_stub_daemons(self.base)

    def tearDown(self):
        self.tmp.cleanup()

    def _base_payload(self):
        return {
            "base_dir": self.base,
            "backup_root": os.path.join(self.base, "backup", "soc5-local-config"),
            "enforce_security_locks": True,
            "internal_options": {
                "rootcheck.max_pid": "32768",
                "sca.remote_commands": "0",
                "wazuh_command.remote_commands": "0",
                "logcollector.remote_commands": "0",
                "wazuh_modules.unmask_credentials": "0",
            },
            "remove_internal_options": [],
            "ossec_config": {
                "active_response": {"state": "present", "disabled": True, "migrate_legacy_wpk_ca": True},
                "agent_upgrade": {"state": "present", "enabled": True, "ca_verification_enabled": True, "ca_stores": []},
                "logging": {"state": "unmanaged"},
                "labels": {"state": "unmanaged"},
                "agent_local": {},
            },
        }

    def test_verify_staged_validator_capability_valid_and_invalid(self):
        res_ok = MLC.verify_staged_validator_capability(self.base)
        self.assertTrue(res_ok["ok"])
        self.assertTrue(res_ok["valid_staged_passed"])
        self.assertTrue(res_ok["invalid_staged_rejected"])
        self.assertEqual(len(res_ok["valid_details"]["passed_daemons"]), 5)
        self.assertEqual(len(res_ok["invalid_details"]["failed_daemons"]), 5)

        # If a broken validator blindly accepts invalid XML, prerequisite probe MUST fail
        install_stub_daemons(self.base, accept_invalid=True)
        res_bad = MLC.verify_staged_validator_capability(self.base)
        self.assertFalse(res_bad["ok"])
        self.assertFalse(res_bad["invalid_staged_rejected"])

    def test_check_mode_then_apply_idempotency_and_rollback(self):
        payload = self._base_payload()

        # 1. Check mode: validates staged, computes diffs, touches NOTHING on disk
        chk = MLC.apply_or_check(payload, check_mode=True)
        self.assertTrue(chk["ok"])
        self.assertTrue(chk["changed"])
        self.assertTrue(chk["staged_validation"]["executed"])
        self.assertTrue(chk["staged_validation"]["passed"])
        self.assertEqual(chk["backup_dir"], "")
        self.assertIn("<agent-upgrade>", chk["diffs"]["ossec.conf"])
        self.assertIn("rootcheck.max_pid=32768", chk["diffs"]["local_internal_options.conf"])
        self.assertFalse(os.path.exists(self.lio_path))
        with open(self.ossec_path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), SAMPLE_MULTI_BLOCK_OSSEC)

        # 2. Real apply: writes atomically, preserves 0640 mode, creates 0700 backup
        applied = MLC.apply_or_check(payload, check_mode=False)
        self.assertTrue(applied["ok"])
        self.assertTrue(applied["changed"])
        self.assertTrue(applied["restart_required"])
        self.assertTrue(os.path.isdir(applied["backup_dir"]))
        self.assertEqual(stat.S_IMODE(os.lstat(applied["backup_dir"]).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(self.ossec_path).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.lstat(self.lio_path).st_mode), 0o640)
        self.assertEqual(applied["effective_internal_options"]["rootcheck.max_pid"], "32768")

        # 3. Second run: strictly idempotent (changed=False, restart_required=False, no backup)
        noop = MLC.apply_or_check(payload, check_mode=False)
        self.assertTrue(noop["ok"])
        self.assertFalse(noop["changed"])
        self.assertFalse(noop["restart_required"])
        self.assertEqual(noop["backup_dir"], "")
        self.assertEqual(noop["diffs"]["ossec.conf"], "")
        self.assertEqual(noop["diffs"]["local_internal_options.conf"], "")

        # 4. Rollback: restores original ossec.conf verbatim and removes newly created local_internal_options.conf
        rb = MLC.rollback_from_backup(applied["backup_dir"])
        self.assertTrue(rb["ok"])
        self.assertTrue(rb["rolled_back"])
        self.assertFalse(os.path.exists(self.lio_path))
        with open(self.ossec_path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), SAMPLE_MULTI_BLOCK_OSSEC)

    def test_staged_daemon_rejection_leaves_live_files_untouched(self):
        install_stub_daemons(self.base, reject_all=True)
        res = MLC.apply_or_check(self._base_payload(), check_mode=False)
        self.assertFalse(res["ok"])
        self.assertFalse(res["changed"])
        self.assertFalse(res["restart_required"])
        self.assertFalse(os.path.exists(self.lio_path))
        with open(self.ossec_path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), SAMPLE_MULTI_BLOCK_OSSEC)

    def test_refuses_symlinked_config_files(self):
        target = os.path.join(self.base, "elsewhere.conf")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("x=1\n")
        os.symlink(target, self.lio_path)
        with self.assertRaises(ValueError):
            MLC.apply_or_check(self._base_payload(), check_mode=False)


class TestRoleAndPlaybookGuardrails(unittest.TestCase):
    def test_defaults_match_approved_slice4_baseline(self):
        with open(DEFAULTS_PATH, "r", encoding="utf-8") as fh:
            defaults = yaml.safe_load(fh)
        lio = defaults["wazuh_local_config_internal_options"]
        self.assertEqual(str(lio["rootcheck.max_pid"]), "32768")
        self.assertEqual(str(lio["sca.remote_commands"]), "0")
        self.assertEqual(str(lio["wazuh_command.remote_commands"]), "0")
        self.assertEqual(str(lio["logcollector.remote_commands"]), "0")
        self.assertEqual(str(lio["wazuh_modules.unmask_credentials"]), "0")
        self.assertTrue(defaults["wazuh_local_config_active_response"]["disabled"])
        self.assertTrue(defaults["wazuh_local_config_agent_upgrade"]["enabled"])
        self.assertTrue(defaults["wazuh_local_config_agent_upgrade"]["ca_verification_enabled"])
        self.assertEqual(defaults["wazuh_local_config_logging"]["state"], "unmanaged")
        self.assertEqual(defaults["wazuh_local_config_labels"]["state"], "unmanaged")
        self.assertEqual(defaults["wazuh_local_config_agent_local"], {})
        self.assertEqual(defaults["wazuh_local_config_apt_protection_state"], "unmanaged")
        self.assertTrue(defaults["wazuh_local_config_verify_staged_validator"])
        self.assertTrue(defaults["wazuh_local_config_run_core_validation"])
        self.assertTrue(defaults["wazuh_local_config_rollback_on_failure"])

    def test_no_inline_if_in_assert_that_expressions(self):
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
                    self.assertNotIn(
                        " if ",
                        str(expr),
                        f"Inline 'if' inside assert.that breaks Ansible Jinja wrapping ({fname}: {expr})",
                    )

    def test_playbook_supports_batched_serial_and_independent_tags(self):
        with open(PLAYBOOK_PATH, "r", encoding="utf-8") as fh:
            plays = yaml.safe_load(fh)
        self.assertEqual(len(plays), 1)
        self.assertIn("soc5_configure_serial", str(plays[0].get("serial", "")))
        role_names = [r["role"] for r in plays[0]["roles"]]
        self.assertEqual(role_names, ["precheck", "wazuh_local_config", "wazuh_validation"])


if __name__ == "__main__":
    unittest.main()
