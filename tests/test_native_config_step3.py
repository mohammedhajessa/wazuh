#!/usr/bin/env python3
"""Unit tests for Step 3 multi-instance native XML support (localfile, wodle, socket).

Verifies:
1. Multiple independently managed instances of localfile, wodle, and socket coexisting in ossec.conf.
2. Independent selection, in-place updates, strict idempotency, and 4-tier precedence.
3. Preservation of unmanaged/stock <localfile>, <wodle name="syscollector">, <socket>, and Manager-owned sections.
4. Ownership-safe explicit removal via soc5_config_remove (removes ONLY SOC5-owned managed block).
5. Guardrails: banned 4.x wodles, forbidden syscollector, non-managed-block rejection, marker spoofing,
   corrupted markers, path traversal, overlap detection, and verified rollback.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import tempfile
import textwrap
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COMPILER_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "compile_plan.py")
ENGINE_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "config_engine.py")
REAL_CATALOG_DIR = os.path.join(REPO_ROOT, "configurations")
REAL_POLICY_FILE = os.path.join(REAL_CATALOG_DIR, "policy", "wazuh-5.0-guardrails.yml")


def _load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


compiler = _load("soc5_compile_plan_step3", COMPILER_PATH)
engine = _load("soc5_config_engine_step3", ENGINE_PATH)


FIXTURE_OSSEC = textwrap.dedent(
    """\
    <!-- Stock Wazuh 5.0.0 ossec.conf with unmanaged localfile, wodle, and socket -->
    <ossec_config>
      <agent>
        <manager>
          <endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>
        </manager>
        <config-profile>debian, debian13</config-profile>
      </agent>

      <syscheck>
        <disabled>no</disabled>
      </syscheck>

      <wodle name="syscollector">
        <disabled>no</disabled>
        <interval>1h</interval>
      </wodle>

      <localfile>
        <log_format>syslog</log_format>
        <location>/var/log/auth.log</location>
      </localfile>

      <socket>
        <name>unmanaged_sock</name>
        <location>/var/run/unmanaged.sock</location>
        <mode>udp</mode>
      </socket>
    </ossec_config>
    """
)


class TestNativeConfigStep3MultiInstance(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="soc5-step3-")
        self.base = os.path.join(self.tmp.name, "wazuh")
        self.etc = os.path.join(self.base, "etc")
        os.makedirs(self.etc, exist_ok=True)
        self.ossec = os.path.join(self.etc, "ossec.conf")
        with open(self.ossec, "w", encoding="utf-8") as fh:
            fh.write(FIXTURE_OSSEC)
        os.chmod(self.ossec, 0o640)
        self.backup = os.path.join(self.base, "backup")
        self.lock = os.path.join(self.base, "engine.lock")

        self.cat = os.path.join(self.tmp.name, "cat")
        shutil.copytree(REAL_CATALOG_DIR, self.cat)
        for sub in ("common/localfile", "common/wodle", "common/socket", "ubuntu24/localfile", "groups/ops/wodle", "hosts/app-01/socket"):
            os.makedirs(os.path.join(self.cat, sub), exist_ok=True)

        self._write("common/localfile/disk-check.xml", (
            "<localfile>\n"
            "  <log_format>command</log_format>\n"
            "  <command>df -P</command>\n"
            "  <frequency>360</frequency>\n"
            "</localfile>\n"
        ))
        self._write("common/localfile/app-log.xml", (
            "<localfile>\n"
            "  <log_format>json</log_format>\n"
            "  <location>/var/log/myapp.json</location>\n"
            "</localfile>\n"
        ))
        self._write("ubuntu24/localfile/app-log.xml", (
            "<localfile>\n"
            "  <log_format>json</log_format>\n"
            "  <location>/var/log/myapp-u24.json</location>\n"
            "</localfile>\n"
        ))
        self._write("common/wodle/custom-cmd.xml", (
            '<wodle name="command">\n'
            "  <disabled>no</disabled>\n"
            "  <tag>soc5-uptime</tag>\n"
            "  <command>/usr/bin/uptime</command>\n"
            "  <interval>5m</interval>\n"
            "</wodle>\n"
        ))
        self._write("groups/ops/wodle/custom-cmd.xml", (
            '<wodle name="command">\n'
            "  <disabled>no</disabled>\n"
            "  <tag>soc5-uptime-ops</tag>\n"
            "  <command>/usr/bin/uptime</command>\n"
            "  <interval>1m</interval>\n"
            "</wodle>\n"
        ))
        self._write("common/wodle/docker-listener.xml", (
            '<wodle name="docker-listener">\n'
            "  <disabled>no</disabled>\n"
            "  <interval>1m</interval>\n"
            "</wodle>\n"
        ))
        self._write("common/socket/custom-sock.xml", (
            "<socket>\n"
            "  <name>soc5_custom</name>\n"
            "  <location>/var/run/soc5-custom.sock</location>\n"
            "  <mode>udp</mode>\n"
            "</socket>\n"
        ))
        self._write("hosts/app-01/socket/custom-sock.xml", (
            "<socket>\n"
            "  <name>soc5_custom</name>\n"
            "  <location>/var/run/soc5-app01.sock</location>\n"
            "  <mode>tcp</mode>\n"
            "  <prefix>soc5:</prefix>\n"
            "</socket>\n"
        ))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write(self, rel_path: str, content: str) -> None:
        p = os.path.join(self.cat, rel_path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)

    def _run(
        self,
        *,
        catalog_dir: str | None = None,
        select: list[str] | None = None,
        remove: list[str] | None = None,
        group_override: str = "",
        hostname: str = "app-01",
        dist: str = "Ubuntu",
        ver: str = "24.04",
        major: str = "24",
    ) -> tuple[dict, dict, str]:
        compiled = compiler.compile_catalog_plan(
            {
                "catalog_dir": catalog_dir or self.cat,
                "policy_file": REAL_POLICY_FILE,
                "select": select or [],
                "remove": remove or [],
                "group_override": group_override,
                "allowed_roots": [self.etc],
                "backup_root": self.backup,
                "lock_file": self.lock,
                "host_context": {
                    "inventory_hostname": hostname,
                    "os_distribution": dist,
                    "os_version": ver,
                    "os_major_version": major,
                    "arch": "x86_64",
                    "wazuh_agent_base_dir": self.base,
                },
            }
        )
        self.assertTrue(compiled["ok"], compiled)
        res = engine.execute_transaction(compiled["plan"], check_mode=False)
        self.assertTrue(res["ok"], res)
        with open(self.ossec, "r", encoding="utf-8") as fh:
            content = fh.read()
        return compiled, res, content

    def test_multi_instance_coexistence_precedence_independent_update_and_ownership_safe_removal(self) -> None:
        # 1. Apply 5 independent instances across localfile, wodle, and socket in one transaction
        comp, res, out = self._run(
            select=[
                "localfile/disk-check",
                "localfile/app-log",
                "wodle/custom-cmd",
                "wodle/docker-listener",
                "socket/custom-sock",
            ],
            group_override="ops",
            hostname="app-01",
            dist="Ubuntu",
            ver="24.04",
            major="24",
        )
        self.assertTrue(res["changed"])
        self.assertEqual(comp["resolved_sources"]["localfile/disk-check"]["tier"], "common")
        self.assertEqual(comp["resolved_sources"]["localfile/app-log"]["tier"], "os")
        self.assertEqual(comp["resolved_sources"]["wodle/custom-cmd"]["tier"], "group")
        self.assertEqual(comp["resolved_sources"]["socket/custom-sock"]["tier"], "host")

        # All 5 managed blocks present with exact markers
        for bid in ("localfile/disk-check", "localfile/app-log", "wodle/custom-cmd", "wodle/docker-listener", "socket/custom-sock"):
            self.assertIn(f"<!-- BEGIN SOC5 MANAGED: {bid} -->", out)
            self.assertIn(f"<!-- END SOC5 MANAGED: {bid} -->", out)
        self.assertIn("/var/log/myapp-u24.json", out)
        self.assertIn("soc5-uptime-ops", out)
        self.assertIn("/var/run/soc5-app01.sock", out)

        # Unmanaged/stock sections completely preserved
        self.assertIn("<location>/var/log/auth.log</location>", out)
        self.assertIn('<wodle name="syscollector">', out)
        self.assertIn("<name>unmanaged_sock</name>", out)
        self.assertIn("<syscheck>", out)

        # 2. Strict idempotency on repeat run
        _, res2, _ = self._run(
            select=[
                "localfile/disk-check",
                "localfile/app-log",
                "wodle/custom-cmd",
                "wodle/docker-listener",
                "socket/custom-sock",
            ],
            group_override="ops",
            hostname="app-01",
        )
        self.assertFalse(res2["changed"])

        # 3. Independent in-place update of ONLY localfile/disk-check leaves all other instances untouched
        self._write("common/localfile/disk-check.xml", (
            "<localfile>\n"
            "  <log_format>command</log_format>\n"
            "  <command>df -Ph</command>\n"
            "  <frequency>600</frequency>\n"
            "</localfile>\n"
        ))
        _, res_upd, out_upd = self._run(select=["localfile/disk-check"])
        self.assertTrue(res_upd["changed"])
        self.assertIn("<command>df -Ph</command>", out_upd)
        self.assertIn("<frequency>600</frequency>", out_upd)
        self.assertIn("/var/log/myapp-u24.json", out_upd)
        self.assertIn("soc5-uptime-ops", out_upd)
        self.assertIn("/var/run/soc5-app01.sock", out_upd)

        # 4. Ownership-safe explicit removal of 3 instances removes ONLY those SOC5 blocks,
        #    preserving other SOC5 instances AND all unmanaged/stock <localfile>, <wodle>, <socket>!
        _, res_rem, out_rem = self._run(
            remove=["localfile/disk-check", "wodle/custom-cmd", "socket/custom-sock"]
        )
        self.assertTrue(res_rem["changed"])
        self.assertNotIn("localfile/disk-check", out_rem)
        self.assertNotIn("wodle/custom-cmd", out_rem)
        self.assertNotIn("socket/custom-sock", out_rem)
        # Remaining SOC5 instances preserved
        self.assertIn("<!-- BEGIN SOC5 MANAGED: localfile/app-log -->", out_rem)
        self.assertIn("<!-- BEGIN SOC5 MANAGED: wodle/docker-listener -->", out_rem)
        # Unmanaged/stock elements preserved verbatim
        self.assertIn("<location>/var/log/auth.log</location>", out_rem)
        self.assertIn('<wodle name="syscollector">', out_rem)
        self.assertIn("<name>unmanaged_sock</name>", out_rem)

        # 5. Repeat removal is strictly idempotent (changed=False)
        _, res_rem2, _ = self._run(
            remove=["localfile/disk-check", "wodle/custom-cmd", "socket/custom-sock"]
        )
        self.assertFalse(res_rem2["changed"])

        # 6. Verified rollback restores exact original ossec.conf from initial apply backup
        rb = engine.verified_rollback(res["backup_dir"], lock_file=self.lock)
        self.assertTrue(rb["ok"])
        self.assertTrue(rb["files_verified"])
        with open(self.ossec, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), FIXTURE_OSSEC)

    def test_step3_guardrails_validation_policy_and_corruption_fail_closed(self) -> None:
        bad_cat = os.path.join(self.tmp.name, "badcat")
        for sub in ("common/localfile", "common/wodle", "common/socket"):
            os.makedirs(os.path.join(bad_cat, sub), exist_ok=True)
        ctx = {"wazuh_agent_base_dir": self.base}

        # Banned 4.x wodles & Manager-owned syscollector rejected
        for wname in ("cis-cat", "open-scap", "osquery", "syscollector"):
            p = os.path.join(bad_cat, "common", "wodle", "bad.xml")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(f'<wodle name="{wname}"><disabled>no</disabled></wodle>\n')
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["wodle/bad"], "host_context": ctx})

        # Invalid localfile (missing location/command or log_format, marker spoofing)
        for bad_lf in (
            "<localfile><log_format>syslog</log_format></localfile>",
            "<localfile><location>/var/log/test.log</location></localfile>",
            "<localfile><!-- BEGIN SOC5 MANAGED: x --><log_format>syslog</log_format><location>/tmp/a</location></localfile>",
        ):
            with open(os.path.join(bad_cat, "common", "localfile", "bad.xml"), "w", encoding="utf-8") as fh:
                fh.write(bad_lf)
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["localfile/bad"], "host_context": ctx})

        # Invalid socket (missing location, invalid mode, unknown child)
        for bad_sock in (
            "<socket><name>s1</name></socket>",
            "<socket><name>s1</name><location>/tmp/s</location><mode>sctp</mode></socket>",
            "<socket><name>s1</name><location>/tmp/s</location><extra>bad</extra></socket>",
        ):
            with open(os.path.join(bad_cat, "common", "socket", "bad.xml"), "w", encoding="utf-8") as fh:
                fh.write(bad_sock)
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": bad_cat, "select": ["socket/bad"], "host_context": ctx})

        # Path traversal & unsupported multi-instance section rejected
        for bad_id in ("localfile/../syscheck", "syscheck/custom", "localfile/a/b"):
            with self.assertRaises(ValueError):
                compiler.compile_catalog_plan({"catalog_dir": self.cat, "select": [bad_id], "host_context": ctx})

        # Selecting & removing same multi-instance ID fails closed
        with self.assertRaises(ValueError):
            compiler.compile_catalog_plan(
                {"catalog_dir": self.cat, "select": ["localfile/disk-check"], "remove": ["localfile/disk-check"], "host_context": ctx}
            )

        # Direct (non-managed-block) XML operation targeting <localfile> is STILL rejected by ownership policy!
        plan = compiler.compile_catalog_plan(
            {
                "catalog_dir": self.cat,
                "policy_file": REAL_POLICY_FILE,
                "select": [],
                "selection_mode": "none",
                "allowed_roots": [self.etc],
                "backup_root": self.backup,
                "lock_file": self.lock,
                "host_context": ctx,
            }
        )["plan"]
        plan["catalog"]["rogue_lf"] = {
            "api_version": "soc5.config/v1",
            "id": "rogue_lf",
            "target": {"path": self.ossec, "format": "xml"},
            "operations": [
                {
                    "op": "xml_set_text",
                    "selector": {"root": "ossec_config", "path": "localfile", "match_policy": "last"},
                    "child": "location",
                    "value": "/tmp/hijacked",
                }
            ],
        }
        plan["selected_ids"] = ["rogue_lf"]
        with self.assertRaisesRegex(ValueError, "Ownership policy violation"):
            engine.execute_transaction(plan, check_mode=True)

        # Corrupted unmatched BEGIN marker in ossec.conf fails closed
        with open(self.ossec, "a", encoding="utf-8") as fh:
            fh.write("\n<!-- BEGIN SOC5 MANAGED: localfile/disk-check -->\n")
        comp_corr = compiler.compile_catalog_plan(
            {
                "catalog_dir": self.cat,
                "policy_file": REAL_POLICY_FILE,
                "select": ["localfile/disk-check"],
                "allowed_roots": [self.etc],
                "backup_root": self.backup,
                "lock_file": self.lock,
                "host_context": ctx,
            }
        )
        with self.assertRaisesRegex(ValueError, "corrupted or duplicate"):
            engine.execute_transaction(comp_corr["plan"], check_mode=True)


if __name__ == "__main__":
    unittest.main()
