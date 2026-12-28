#!/usr/bin/env python3
"""Unit & migration equivalence tests for Step 2 native XML adapters.

Verifies byte-for-byte equivalence, cross-run idempotency, 5-tier precedence,
security guardrails, WPK CA preservation, and explicit removal for:
  - active-response   (common/active-response.xml <-> active-response-posture.yml)
  - labels            (common/labels.xml          <-> agent-labels.yml)
  - agent-local-flags (common/agent-local-flags.xml <-> agent-local-flags.yml)
  - agent-upgrade     (common/agent-upgrade.xml   <-> agent-upgrade-wpk.yml)
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
import tempfile
import textwrap
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COMPILER_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "compile_plan.py")
ENGINE_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "config_engine.py")
WPK_MIG_PATH = os.path.join(REPO_ROOT, "roles", "wazuh_local_config", "files", "wpk_ca_migration.py")
REAL_CATALOG_DIR = os.path.join(REPO_ROOT, "configurations")
REAL_POLICY_FILE = os.path.join(REAL_CATALOG_DIR, "policy", "wazuh-5.0-guardrails.yml")


def _load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


compiler = _load("soc5_compile_plan_step2", COMPILER_PATH)
engine = _load("soc5_config_engine_step2", ENGINE_PATH)


FIXTURE_OSSEC = textwrap.dedent(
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
        <enrollment>
          <enabled>yes</enabled>
        </enrollment>
        <batch>
          <max_events>500</max_events>
        </batch>
      </agent>

      <syscheck>
        <disabled>no</disabled>
      </syscheck>

      <localfile>
        <log_format>syslog</log_format>
        <location>/var/log/auth.log</location>
      </localfile>

      <active-response>
        <disabled>no</disabled>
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


FIXTURE_LEGACY_WPK_OSSEC = textwrap.dedent(
    """\
    <!-- Legacy WPK CA + banned 4.x notification_wait fixture -->
    <ossec_config>
      <agent>
        <manager>
          <endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>
        </manager>
      </agent>

      <active-response>
        <disabled>no</disabled>
        <ca_store>etc/custom_wpk_ca.pem</ca_store>
        <ca_verification>yes</ca_verification>
      </active-response>

      <agent-upgrade>
        <enabled>no</enabled>
        <notification_wait_start>60</notification_wait_start>
        <notification_wait_max>600</notification_wait_max>
        <notification_wait_factor>2</notification_wait_factor>
      </agent-upgrade>
    </ossec_config>
    """
)


class TestNativeConfigStep2Migration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="soc5-step2-")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_endpoint(self, name: str, ossec_text: str = FIXTURE_OSSEC) -> dict:
        base = os.path.join(self.tmp.name, name)
        etc = os.path.join(base, "etc")
        os.makedirs(etc, exist_ok=True)
        ossec = os.path.join(etc, "ossec.conf")
        with open(ossec, "w", encoding="utf-8") as fh:
            fh.write(ossec_text)
        os.chmod(ossec, 0o640)
        return {
            "base": base,
            "etc": etc,
            "ossec": ossec,
            "lio": os.path.join(etc, "local_internal_options.conf"),
            "backup": os.path.join(base, "backup"),
            "lock": os.path.join(base, "engine.lock"),
        }

    def _run(
        self,
        ep: dict,
        *,
        catalog_dir: str = REAL_CATALOG_DIR,
        select: list[str] | None = None,
        remove: list[str] | None = None,
        overrides: dict | None = None,
        group_override: str = "",
        hostname: str = "lab-ubuntu26-01",
        dist: str = "Ubuntu",
        ver: str = "26.04",
        major: str = "26",
        pre_transforms: list[dict] | None = None,
    ) -> tuple[dict, dict, str]:
        compiled = compiler.compile_catalog_plan(
            {
                "catalog_dir": catalog_dir,
                "policy_file": REAL_POLICY_FILE,
                "select": select or [],
                "remove": remove or [],
                "overrides": overrides or {},
                "group_override": group_override,
                "allowed_roots": [ep["etc"]],
                "backup_root": ep["backup"],
                "lock_file": ep["lock"],
                "pre_transforms": pre_transforms or [],
                "host_context": {
                    "inventory_hostname": hostname,
                    "os_distribution": dist,
                    "os_version": ver,
                    "os_major_version": major,
                    "arch": "x86_64",
                    "wazuh_agent_base_dir": ep["base"],
                },
            }
        )
        self.assertTrue(compiled["ok"], compiled)
        res = engine.execute_transaction(compiled["plan"], check_mode=False)
        self.assertTrue(res["ok"], res)
        with open(ep["ossec"], "r", encoding="utf-8") as fh:
            content = fh.read()
        return compiled, res, content

    def test_active_response_equivalence_cross_idempotency_and_validation(self) -> None:
        ep_leg = self._make_endpoint("ar_leg")
        ep_nat = self._make_endpoint("ar_nat")

        _, res_leg, out_leg = self._run(ep_leg, select=["active-response-posture"])
        comp_nat, res_nat, out_nat = self._run(ep_nat, select=["active-response"])

        self.assertEqual(comp_nat["resolved_sources"]["active-response"]["tier"], "common")
        self.assertEqual(comp_nat["resolved_sources"]["active-response"]["path"], "common/active-response.xml")
        self.assertTrue(res_leg["changed"])
        self.assertTrue(res_nat["changed"])
        self.assertEqual(out_nat, out_leg)
        self.assertIn("<disabled>yes</disabled>", out_nat)
        self.assertIn("<repeated_offenders>30,60</repeated_offenders>", out_nat)

        # Cross-run idempotency: running native after legacy (and legacy after native) produces changed=False
        _, res_cross1, _ = self._run(ep_leg, select=["active-response"])
        _, res_cross2, _ = self._run(ep_nat, select=["active-response-posture"])
        self.assertFalse(res_cross1["changed"])
        self.assertFalse(res_cross2["changed"])

        # Custom override with repeated_offenders matches legacy override byte-for-byte
        cat = os.path.join(self.tmp.name, "ar_cat")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "groups", "edge"), exist_ok=True)
        with open(os.path.join(cat, "groups", "edge", "active-response.xml"), "w", encoding="utf-8") as fh:
            fh.write("<active-response><disabled>no</disabled><repeated_offenders>15,45,90</repeated_offenders></active-response>\n")

        ep_leg2 = self._make_endpoint("ar_leg2")
        ep_nat2 = self._make_endpoint("ar_nat2")
        _, _, out_leg2 = self._run(
            ep_leg2,
            catalog_dir=cat,
            select=["active-response-posture"],
            overrides={"active-response-posture": {"disabled": "no", "repeated_offenders": "15,45,90"}},
        )
        comp_nat2, _, out_nat2 = self._run(ep_nat2, catalog_dir=cat, select=["active-response"], group_override="edge")
        self.assertEqual(comp_nat2["resolved_sources"]["active-response"]["tier"], "group")
        self.assertEqual(out_nat2, out_leg2)

        # Validation guardrails
        bad_cat = os.path.join(self.tmp.name, "ar_bad")
        os.makedirs(os.path.join(bad_cat, "common"), exist_ok=True)
        for bad_xml in (
            "<active-response><ca_store>etc/wpk.pem</ca_store></active-response>",
            "<active-response><ca_verification>yes</ca_verification></active-response>",
            "<active-response><disabled>maybe</disabled></active-response>",
            "<active-response><command>firewall-drop</command></active-response>",
            "<active-response></active-response>",
        ):
            with open(os.path.join(bad_cat, "common", "active-response.xml"), "w", encoding="utf-8") as fh:
                fh.write(bad_xml)
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["active-response"], "host_context": {}})

        # Conflicting alias & non-removable posture
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": REAL_CATALOG_DIR,
                    "select": ["active-response", "active-response-posture"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": REAL_CATALOG_DIR,
                    "remove": ["active-response"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )

    def test_labels_equivalence_noop_default_removal_and_validation(self) -> None:
        # Default common/labels.xml is an opt-in no-op (zero changes, does not inject empty <labels>)
        ep_noop = self._make_endpoint("lbl_noop")
        comp_noop, res_noop, out_noop = self._run(ep_noop, select=["labels"])
        self.assertEqual(comp_noop["resolved_sources"]["labels"]["path"], "common/labels.xml")
        self.assertFalse(res_noop["changed"])
        self.assertEqual(out_noop, FIXTURE_OSSEC)
        self.assertNotIn("<labels>", out_noop)

        # Override with labels matches legacy agent-labels byte-for-byte
        cat = os.path.join(self.tmp.name, "lbl_cat")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "groups", "staging"), exist_ok=True)
        with open(os.path.join(cat, "groups", "staging", "labels.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                '<labels>\n'
                '  <label key="env" hidden="no">staging</label>\n'
                '  <label key="role">app-server</label>\n'
                '</labels>\n'
            )

        ep_leg = self._make_endpoint("lbl_leg")
        ep_nat = self._make_endpoint("lbl_nat")
        _, _, out_leg = self._run(
            ep_leg,
            catalog_dir=cat,
            select=["agent-labels"],
            overrides={
                "agent-labels": {
                    "state": "present",
                    "items": [
                        {"key": "env", "value": "staging", "hidden": "no"},
                        {"key": "role", "value": "app-server"},
                    ],
                }
            },
        )
        comp_nat, _, out_nat = self._run(ep_nat, catalog_dir=cat, select=["labels"], group_override="staging")
        self.assertEqual(comp_nat["resolved_sources"]["labels"]["tier"], "group")
        self.assertEqual(out_nat, out_leg)

        # Cross-run idempotency
        _, res_cross, _ = self._run(ep_leg, catalog_dir=cat, select=["labels"], group_override="staging")
        self.assertFalse(res_cross["changed"])

        # Explicit removal of labels is deferred (cannot guarantee ownership of pre-existing <label> entries)
        with self.assertRaisesRegex(ValueError, "deferred"):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": cat,
                    "remove": ["labels"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )

        # Passing soc5_config_overrides for native-only ID 'labels' fails closed (never silently ignored)
        with self.assertRaisesRegex(ValueError, "Unsupported soc5_config_overrides"):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": cat,
                    "select": ["labels"],
                    "overrides": {"labels": {"state": "absent"}},
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )

        # Validation guardrails
        bad_cat = os.path.join(self.tmp.name, "lbl_bad")
        os.makedirs(os.path.join(bad_cat, "common"), exist_ok=True)
        for bad_xml in (
            "<labels><label>missing-key</label></labels>",
            '<labels><label key="env" badattr="1">prod</label></labels>',
            '<labels><label key="env" hidden="maybe">prod</label></labels>',
            '<labels><other>nope</other></labels>',
            '<labels><label key="env"><nested/></label></labels>',
        ):
            with open(os.path.join(bad_cat, "common", "labels.xml"), "w", encoding="utf-8") as fh:
                fh.write(bad_xml)
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["labels"], "host_context": {}})

        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": REAL_CATALOG_DIR,
                    "select": ["labels", "agent-labels"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": REAL_CATALOG_DIR,
                    "select": ["agent-labels"],
                    "remove": ["labels"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )

    def test_agent_local_flags_equivalence_protection_legacy_override_and_removal(self) -> None:
        # Default common/agent-local-flags.xml is an opt-in no-op
        ep_noop = self._make_endpoint("alf_noop")
        comp_noop, res_noop, out_noop = self._run(ep_noop, select=["agent-local-flags"])
        self.assertEqual(comp_noop["resolved_sources"]["agent-local-flags"]["path"], "common/agent-local-flags.xml")
        self.assertFalse(res_noop["changed"])
        self.assertEqual(out_noop, FIXTURE_OSSEC)

        # Host native XML matches legacy YAML + overrides byte-for-byte
        cat = os.path.join(self.tmp.name, "alf_cat")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "hosts", "web-01"), exist_ok=True)
        with open(os.path.join(cat, "hosts", "web-01", "agent-local-flags.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                "<agent>\n"
                "  <config-profile>ubuntu, web</config-profile>\n"
                "  <notify_time>15</notify_time>\n"
                "  <auto_restart>yes</auto_restart>\n"
                "  <stats_report>\n"
                "    <enabled>yes</enabled>\n"
                "    <interval>10m</interval>\n"
                "  </stats_report>\n"
                "  <config_report>\n"
                "    <enabled>no</enabled>\n"
                "    <interval>30m</interval>\n"
                "  </config_report>\n"
                "</agent>\n"
            )

        legacy_overrides = {
            "agent-local-flags": {
                "config_profile": "ubuntu, web",
                "notify_time": "15",
                "auto_restart": "yes",
                "stats_report_enabled": "yes",
                "stats_report_interval": "10m",
                "config_report_enabled": "no",
                "config_report_interval": "30m",
            }
        }

        ep_leg = self._make_endpoint("alf_leg")
        ep_nat = self._make_endpoint("alf_nat")

        # Legacy caller on host WITHOUT host native file falls back cleanly to agent-local-flags.yml
        comp_leg, res_leg, out_leg = self._run(
            ep_leg,
            catalog_dir=cat,
            hostname="other-host",
            select=["agent-local-flags"],
            overrides=legacy_overrides,
        )
        self.assertEqual(comp_leg["resolved_sources"]["agent-local-flags"]["tier"], "legacy_yaml")
        self.assertTrue(res_leg["changed"])

        # Native host file on web-01
        comp_nat, res_nat, out_nat = self._run(
            ep_nat,
            catalog_dir=cat,
            hostname="web-01",
            select=["agent-local-flags"],
        )
        self.assertEqual(comp_nat["resolved_sources"]["agent-local-flags"]["tier"], "host")
        self.assertTrue(res_nat["changed"])
        self.assertEqual(out_nat, out_leg)
        # Protected <agent> children completely untouched
        self.assertIn("<endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>", out_nat)
        self.assertIn("<verify_host>yes</verify_host>", out_nat)
        self.assertIn("<enrollment>", out_nat)
        self.assertIn("<batch>", out_nat)

        # Dual specification (explicit host native file + legacy soc5_config_overrides) fails closed
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": cat,
                    "select": ["agent-local-flags"],
                    "overrides": legacy_overrides,
                    "host_context": {
                        "inventory_hostname": "web-01",
                        "os_distribution": "Ubuntu",
                        "os_version": "26.04",
                        "wazuh_agent_base_dir": "/var/ossec",
                    },
                }
            )

        # Explicit removal of agent-local-flags is deferred (protects vendor-installed <config-profile>)
        with self.assertRaisesRegex(ValueError, "deferred"):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": cat,
                    "remove": ["agent-local-flags"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )

        # Alias-aware exclude: excluding native 'active-response' excludes legacy 'active-response-posture' in auto mode
        comp_excl = compiler.compile_catalog_plan(
            {
                "catalog_dir": REAL_CATALOG_DIR,
                "exclude": ["active-response"],
                "host_context": {
                    "os_distribution": "Ubuntu",
                    "os_version": "26.04",
                    "os_major_version": "26",
                    "arch": "x86_64",
                    "wazuh_agent_base_dir": "/var/ossec",
                },
            }
        )
        self.assertNotIn("active-response-posture", comp_excl["plan"]["selected_ids"])
        self.assertIn("agent-upgrade-wpk", comp_excl["plan"]["selected_ids"])

        # Ownership & schema guardrails: protected <agent> children MUST fail closed
        bad_cat = os.path.join(self.tmp.name, "alf_bad")
        os.makedirs(os.path.join(bad_cat, "common"), exist_ok=True)
        for bad_xml in (
            "<agent><manager><endpoint>1.2.3.4:1517</endpoint></manager></agent>",
            "<agent><ssl><verify_host>no</verify_host></ssl></agent>",
            "<agent><enrollment><enabled>no</enabled></enrollment></agent>",
            "<agent><batch><max_events>10</max_events></batch></agent>",
            "<agent><server><address>1.2.3.4</address></server></agent>",
            "<agent><notify_time>0</notify_time></agent>",
            "<agent><auto_restart>maybe</auto_restart></agent>",
            "<agent><stats_report></stats_report></agent>",
        ):
            with open(os.path.join(bad_cat, "common", "agent-local-flags.xml"), "w", encoding="utf-8") as fh:
                fh.write(bad_xml)
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["agent-local-flags"], "host_context": {}})

    def test_agent_upgrade_equivalence_wpk_ca_preservation_and_validation(self) -> None:
        # Case A: Fresh ossec.conf without <ca_store> -> falls back to etc/wpk_root.pem identically to legacy
        ep_leg = self._make_endpoint("au_leg")
        ep_nat = self._make_endpoint("au_nat")
        _, _, out_leg = self._run(ep_leg, select=["agent-upgrade-wpk"])
        comp_nat, _, out_nat = self._run(ep_nat, select=["agent-upgrade"])
        self.assertEqual(comp_nat["resolved_sources"]["agent-upgrade"]["path"], "common/agent-upgrade.xml")
        self.assertEqual(out_nat, out_leg)
        self.assertIn("<ca_store>etc/wpk_root.pem</ca_store>", out_nat)

        # Case B: Legacy WPK CA migration + custom <ca_store> preservation + banned 4.x notification_wait_* cleanup
        ep_mig_leg = self._make_endpoint("au_mig_leg", ossec_text=FIXTURE_LEGACY_WPK_OSSEC)
        ep_mig_nat = self._make_endpoint("au_mig_nat", ossec_text=FIXTURE_LEGACY_WPK_OSSEC)
        wpk_pt_leg = [{"id": "wpk_ca_migration", "target_path": ep_mig_leg["ossec"], "format": "xml", "restart_required": True, "argv": [sys.executable, WPK_MIG_PATH]}]
        wpk_pt_nat = [{"id": "wpk_ca_migration", "target_path": ep_mig_nat["ossec"], "format": "xml", "restart_required": True, "argv": [sys.executable, WPK_MIG_PATH]}]

        _, _, mig_out_leg = self._run(ep_mig_leg, select=["agent-upgrade-wpk"], pre_transforms=wpk_pt_leg)
        _, _, mig_out_nat = self._run(ep_mig_nat, select=["agent-upgrade"], pre_transforms=wpk_pt_nat)
        self.assertEqual(mig_out_nat, mig_out_leg)
        self.assertIn("<ca_store>etc/custom_wpk_ca.pem</ca_store>", mig_out_nat)
        self.assertNotIn("etc/wpk_root.pem", mig_out_nat)
        self.assertNotIn("notification_wait_start", mig_out_nat)

        # Case C: Explicit custom <ca_store> override & ca_verification disabled
        cat = os.path.join(self.tmp.name, "au_cat")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "groups", "corp"), exist_ok=True)
        os.makedirs(os.path.join(cat, "groups", "noverify"), exist_ok=True)
        with open(os.path.join(cat, "groups", "corp", "agent-upgrade.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                "<agent-upgrade>\n"
                "  <enabled>yes</enabled>\n"
                "  <ca_verification>\n"
                "    <enabled>yes</enabled>\n"
                "    <ca_store>etc/corp_wpk_ca.pem</ca_store>\n"
                "  </ca_verification>\n"
                "</agent-upgrade>\n"
            )
        with open(os.path.join(cat, "groups", "noverify", "agent-upgrade.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                "<agent-upgrade>\n"
                "  <enabled>yes</enabled>\n"
                "  <ca_verification><enabled>no</enabled></ca_verification>\n"
                "</agent-upgrade>\n"
            )

        ep_ov_leg = self._make_endpoint("au_ov_leg")
        ep_ov_nat = self._make_endpoint("au_ov_nat")
        _, _, ov_leg = self._run(
            ep_ov_leg,
            catalog_dir=cat,
            select=["agent-upgrade-wpk"],
            overrides={"agent-upgrade-wpk": {"ca_stores": ["etc/corp_wpk_ca.pem"]}},
        )
        _, _, ov_nat = self._run(ep_ov_nat, catalog_dir=cat, select=["agent-upgrade"], group_override="corp")
        self.assertEqual(ov_nat, ov_leg)
        self.assertIn("<ca_store>etc/corp_wpk_ca.pem</ca_store>", ov_nat)

        _, _, nv_leg = self._run(
            ep_ov_leg,
            catalog_dir=cat,
            select=["agent-upgrade-wpk"],
            overrides={"agent-upgrade-wpk": {"ca_verification_enabled": "no"}},
        )
        _, _, nv_nat = self._run(ep_ov_nat, catalog_dir=cat, select=["agent-upgrade"], group_override="noverify")
        self.assertEqual(nv_nat, nv_leg)
        self.assertNotIn("<ca_store>", nv_nat)

        # Validation guardrails
        bad_cat = os.path.join(self.tmp.name, "au_bad")
        os.makedirs(os.path.join(bad_cat, "common"), exist_ok=True)
        for bad_xml in (
            "<agent-upgrade><enabled>yes</enabled><notification_wait_start>60</notification_wait_start></agent-upgrade>",
            "<agent-upgrade><ca_verification><enabled>yes</enabled></ca_verification></agent-upgrade>",
            "<agent-upgrade><enabled>yes</enabled><ca_verification><enabled>no</enabled><ca_store>etc/a.pem</ca_store></ca_verification></agent-upgrade>",
            "<agent-upgrade><enabled>yes</enabled><unknown>1</unknown></agent-upgrade>",
        ):
            with open(os.path.join(bad_cat, "common", "agent-upgrade.xml"), "w", encoding="utf-8") as fh:
                fh.write(bad_xml)
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["agent-upgrade"], "host_context": {}})

        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": REAL_CATALOG_DIR,
                    "select": ["agent-upgrade", "agent-upgrade-wpk"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {
                    "catalog_dir": REAL_CATALOG_DIR,
                    "remove": ["agent-upgrade"],
                    "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
                }
            )

    def test_full_native_baseline_byte_identical_to_legacy_baseline(self) -> None:
        """Full 3-component native baseline matches Slice 4 default legacy baseline byte-for-byte on ossec.conf & LIO."""
        ep_leg = self._make_endpoint("full_leg", ossec_text=FIXTURE_LEGACY_WPK_OSSEC)
        ep_nat = self._make_endpoint("full_nat", ossec_text=FIXTURE_LEGACY_WPK_OSSEC)

        wpk_leg = [{"id": "wpk_ca_migration", "target_path": ep_leg["ossec"], "format": "xml", "restart_required": True, "argv": [sys.executable, WPK_MIG_PATH]}]
        wpk_nat = [{"id": "wpk_ca_migration", "target_path": ep_nat["ossec"], "format": "xml", "restart_required": True, "argv": [sys.executable, WPK_MIG_PATH]}]

        # Legacy default baseline (auto mode -> active-response-posture + agent-upgrade-wpk + local-internal-options-baseline)
        _, res_leg, ossec_leg = self._run(ep_leg, select=[], pre_transforms=wpk_leg)
        # Native baseline
        _, res_nat, ossec_nat = self._run(
            ep_nat,
            select=["active-response", "agent-upgrade", "internal-options"],
            pre_transforms=wpk_nat,
        )

        self.assertTrue(res_leg["changed"])
        self.assertTrue(res_nat["changed"])
        self.assertEqual(ossec_nat, ossec_leg)
        with open(ep_leg["lio"], "r", encoding="utf-8") as fh_l, open(ep_nat["lio"], "r", encoding="utf-8") as fh_n:
            self.assertEqual(fh_n.read(), fh_l.read())

        # Zero-diff transition: applying native baseline onto already-configured legacy host -> changed=False!
        _, res_transition, _ = self._run(
            ep_leg,
            select=["active-response", "agent-upgrade", "internal-options"],
            pre_transforms=wpk_leg,
        )
        self.assertFalse(res_transition["changed"])
        self.assertFalse(res_transition["restart_required"])


if __name__ == "__main__":
    unittest.main()
