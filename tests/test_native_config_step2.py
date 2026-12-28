#!/usr/bin/env python3
"""Unit tests for Step 2 native XML configuration components.

Verifies behavior, idempotency, 5-tier precedence, ownership-safe deferred removal,
WPK CA preservation, default baseline auto-selection, and security guardrails for:
  - active-response   (configurations/common/active-response.xml)
  - labels            (configurations/common/labels.xml)
  - agent-local-flags (configurations/common/agent-local-flags.xml)
  - agent-upgrade     (configurations/common/agent-upgrade.xml)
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
        <config-profile>debian, debian13</config-profile>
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

    def test_active_response_native_apply_override_idempotency_and_validation(self) -> None:
        ep = self._make_endpoint("ar_nat")
        comp, res, out = self._run(ep, select=["active-response"])
        self.assertEqual(comp["resolved_sources"]["active-response"]["tier"], "common")
        self.assertEqual(comp["resolved_sources"]["active-response"]["path"], "common/active-response.xml")
        self.assertTrue(res["changed"])
        self.assertIn("<disabled>yes</disabled>", out)
        self.assertIn("<repeated_offenders>30,60</repeated_offenders>", out)

        # Idempotent 2nd run
        _, res2, _ = self._run(ep, select=["active-response"])
        self.assertFalse(res2["changed"])

        # Group override with repeated_offenders
        cat = os.path.join(self.tmp.name, "ar_cat")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "groups", "edge"), exist_ok=True)
        with open(os.path.join(cat, "groups", "edge", "active-response.xml"), "w", encoding="utf-8") as fh:
            fh.write("<active-response><disabled>no</disabled><repeated_offenders>15,45,90</repeated_offenders></active-response>\n")
        comp_grp, res_grp, out_grp = self._run(ep, catalog_dir=cat, select=["active-response"], group_override="edge")
        self.assertEqual(comp_grp["resolved_sources"]["active-response"]["tier"], "group")
        self.assertTrue(res_grp["changed"])
        self.assertIn("<disabled>no</disabled>", out_grp)
        self.assertIn("<repeated_offenders>15,45,90</repeated_offenders>", out_grp)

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

        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {"catalog_dir": REAL_CATALOG_DIR, "remove": ["active-response"], "host_context": {"wazuh_agent_base_dir": "/var/ossec"}}
            )

    def test_labels_noop_default_group_override_deferred_removal_and_validation(self) -> None:
        ep = self._make_endpoint("lbl_nat")
        comp_noop, res_noop, out_noop = self._run(ep, select=["labels"])
        self.assertEqual(comp_noop["resolved_sources"]["labels"]["path"], "common/labels.xml")
        self.assertFalse(res_noop["changed"])
        self.assertEqual(out_noop, FIXTURE_OSSEC)
        self.assertNotIn("<labels>", out_noop)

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

        comp_grp, res_grp, out_grp = self._run(ep, catalog_dir=cat, select=["labels"], group_override="staging")
        self.assertEqual(comp_grp["resolved_sources"]["labels"]["tier"], "group")
        self.assertTrue(res_grp["changed"])
        self.assertIn('<label key="env" hidden="no">staging</label>', out_grp)
        self.assertIn('<label key="role">app-server</label>', out_grp)

        # Idempotent 2nd run
        _, res_idem, _ = self._run(ep, catalog_dir=cat, select=["labels"], group_override="staging")
        self.assertFalse(res_idem["changed"])

        # Deferred removal & fail-closed native override
        with self.assertRaisesRegex(ValueError, "deferred"):
            compiler.compile_catalog_plan(
                {"catalog_dir": cat, "remove": ["labels"], "host_context": {"wazuh_agent_base_dir": "/var/ossec"}}
            )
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

    def test_agent_local_flags_host_override_protection_and_deferred_removal(self) -> None:
        ep = self._make_endpoint("alf_nat")
        comp_noop, res_noop, out_noop = self._run(ep, select=["agent-local-flags"])
        self.assertEqual(comp_noop["resolved_sources"]["agent-local-flags"]["path"], "common/agent-local-flags.xml")
        self.assertFalse(res_noop["changed"])
        self.assertEqual(out_noop, FIXTURE_OSSEC)

        cat = os.path.join(self.tmp.name, "alf_cat")
        shutil.copytree(REAL_CATALOG_DIR, cat)
        os.makedirs(os.path.join(cat, "hosts", "web-01"), exist_ok=True)
        with open(os.path.join(cat, "hosts", "web-01", "agent-local-flags.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                "<agent>\n"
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

        comp_nat, res_nat, out_nat = self._run(ep, catalog_dir=cat, hostname="web-01", select=["agent-local-flags"])
        self.assertEqual(comp_nat["resolved_sources"]["agent-local-flags"]["tier"], "host")
        self.assertTrue(res_nat["changed"])
        self.assertIn("<notify_time>15</notify_time>", out_nat)
        self.assertIn("<auto_restart>yes</auto_restart>", out_nat)
        # Vendor <config-profile> and protected <agent> children preserved
        self.assertIn("<config-profile>debian, debian13</config-profile>", out_nat)
        self.assertIn("<endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>", out_nat)
        self.assertIn("<verify_host>yes</verify_host>", out_nat)
        self.assertIn("<enrollment>", out_nat)
        self.assertIn("<batch>", out_nat)

        # Deferred removal protects vendor-installed <config-profile>
        with self.assertRaisesRegex(ValueError, "deferred"):
            compiler.compile_catalog_plan(
                {"catalog_dir": cat, "remove": ["agent-local-flags"], "host_context": {"wazuh_agent_base_dir": "/var/ossec"}}
            )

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

    def test_agent_upgrade_wpk_ca_preservation_and_validation(self) -> None:
        # Case A: Fresh ossec.conf without <ca_store> -> falls back to etc/wpk_root.pem
        ep = self._make_endpoint("au_nat")
        comp, _, out = self._run(ep, select=["agent-upgrade"])
        self.assertEqual(comp["resolved_sources"]["agent-upgrade"]["path"], "common/agent-upgrade.xml")
        self.assertIn("<ca_store>etc/wpk_root.pem</ca_store>", out)

        # Case B: Legacy WPK CA migration + custom <ca_store> preservation + banned 4.x notification_wait_* cleanup
        ep_mig = self._make_endpoint("au_mig", ossec_text=FIXTURE_LEGACY_WPK_OSSEC)
        wpk_pt = [{"id": "wpk_ca_migration", "target_path": ep_mig["ossec"], "format": "xml", "restart_required": True, "argv": [sys.executable, WPK_MIG_PATH]}]
        _, _, mig_out = self._run(ep_mig, select=["agent-upgrade"], pre_transforms=wpk_pt)
        self.assertIn("<ca_store>etc/custom_wpk_ca.pem</ca_store>", mig_out)
        self.assertNotIn("etc/wpk_root.pem", mig_out)
        self.assertNotIn("notification_wait_start", mig_out)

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

        _, _, ov_out = self._run(ep, catalog_dir=cat, select=["agent-upgrade"], group_override="corp")
        self.assertIn("<ca_store>etc/corp_wpk_ca.pem</ca_store>", ov_out)
        _, _, nv_out = self._run(ep, catalog_dir=cat, select=["agent-upgrade"], group_override="noverify")
        self.assertNotIn("<ca_store>", nv_out)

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
                {"catalog_dir": REAL_CATALOG_DIR, "remove": ["agent-upgrade"], "host_context": {"wazuh_agent_base_dir": "/var/ossec"}}
            )

    def test_default_auto_baseline_uses_native_files_and_supports_exclude(self) -> None:
        """Default auto selection resolves native active-response, agent-upgrade, and internal-options."""
        ep = self._make_endpoint("auto_base", ossec_text=FIXTURE_LEGACY_WPK_OSSEC)
        wpk_pt = [{"id": "wpk_ca_migration", "target_path": ep["ossec"], "format": "xml", "restart_required": True, "argv": [sys.executable, WPK_MIG_PATH]}]

        comp, res, ossec_out = self._run(ep, select=[], pre_transforms=wpk_pt)
        self.assertEqual(comp["plan"]["selected_ids"], ["active-response", "agent-upgrade", "internal-options"])
        self.assertEqual(comp["resolved_sources"]["active-response"]["path"], "common/active-response.xml")
        self.assertEqual(comp["resolved_sources"]["agent-upgrade"]["path"], "common/agent-upgrade.xml")
        self.assertEqual(comp["resolved_sources"]["internal-options"]["path"], "common/internal-options.conf")
        self.assertTrue(res["changed"])
        self.assertIn("<ca_store>etc/custom_wpk_ca.pem</ca_store>", ossec_out)
        with open(ep["lio"], "r", encoding="utf-8") as fh:
            lio_out = fh.read()
        self.assertIn("wazuh_modules.unmask_credentials=0", lio_out)

        # Idempotent 2nd run
        _, res2, _ = self._run(ep, select=[], pre_transforms=wpk_pt)
        self.assertFalse(res2["changed"])
        self.assertFalse(res2["restart_required"])

        # Exclude works cleanly on default native baseline
        comp_excl = compiler.compile_catalog_plan(
            {
                "catalog_dir": REAL_CATALOG_DIR,
                "exclude": ["active-response"],
                "host_context": {"wazuh_agent_base_dir": "/var/ossec"},
            }
        )
        self.assertEqual(comp_excl["plan"]["selected_ids"], ["agent-upgrade", "internal-options"])


if __name__ == "__main__":
    unittest.main()
