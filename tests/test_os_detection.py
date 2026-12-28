#!/usr/bin/env python3
"""Regression tests for SOC5 OS detection, inventory classification, and validation.

Covers:
- Debian 13.x point releases (e.g. 13, 13.0, 13.8, 13.12) matching via distribution_major_version.
- Unsupported Debian releases (e.g. 12.9, 14.0) being rejected.
- Ubuntu exact version matching (24.04 and 26.04 accepted; 22.04, 24.10, 26.10 rejected).
- Inventory OS group classification across precheck and wazuh_validation roles,
  including cross-OS group mismatch and conflicting dual-group detection.
- Layer 5 stock CIS SCA policy mapping in validate_wazuh_agent.py.

Run locally or on the Ansible Controller:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

try:
    import jinja2
except ImportError:  # pragma: no cover
    jinja2 = None


REPO_ROOT = Path(__file__).resolve().parent.parent
VALIDATOR_PATH = REPO_ROOT / "roles" / "wazuh_validation" / "files" / "validate_wazuh_agent.py"


def load_validator_module():
    spec = importlib.util.spec_from_file_location("validate_wazuh_agent", VALIDATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _ansible_bool(val):
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "yes", "1", "on")
    return bool(val)


def eval_jinja_condition(expr: str, context: dict) -> bool:
    """Evaluate a condition using Ansible's real `{% if <expr> %}` statement block.

    This mirrors Ansible's Conditional evaluator so bare inline `if ... else`
    expressions inside `assert.that` / `when` fail with TemplateSyntaxError
    just as they do on real endpoints.
    """
    assert jinja2 is not None
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["bool"] = _ansible_bool
    template = env.from_string("{% if " + expr + " %}True{% else %}False{% endif %}")
    return template.render(**context) == "True"


def eval_jinja_string(template_str: str, context: dict) -> str:
    assert jinja2 is not None
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["bool"] = _ansible_bool
    return env.from_string(template_str).render(**context)


def simulate_role_os_checks(
    supported_os: dict[str, list[str]],
    ansible_facts: dict[str, str],
    group_vars: dict[str, str] | None = None,
) -> tuple[bool, bool, str]:
    """Mirror the role OS support + inventory classification rules in pure Python."""
    dist = ansible_facts["distribution"]
    ver = str(ansible_facts["distribution_version"])
    major = str(ansible_facts["distribution_major_version"])
    match_ver = major if dist == "Debian" else ver

    os_supported = (dist in supported_os) and (match_ver in supported_os[dist])

    gv = group_vars or {}
    if "soc5_expected_os_distribution" in gv and (
        "soc5_expected_os_major_version" in gv or "soc5_expected_os_version" in gv
    ):
        no_conflict = not (
            "soc5_expected_os_major_version" in gv and "soc5_expected_os_version" in gv
        )
        dist_ok = dist == gv["soc5_expected_os_distribution"]
        if "soc5_expected_os_major_version" in gv:
            ver_ok = major == str(gv["soc5_expected_os_major_version"])
        else:
            ver_ok = match_ver == str(gv["soc5_expected_os_version"])
        inventory_ok = no_conflict and dist_ok and ver_ok
    else:
        inventory_ok = True

    return os_supported, inventory_ok, match_ver


class TestValidatorOSDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_validator_module()

    def test_debian_13_point_releases_resolve_to_major_13(self):
        for version in ("13", "13.0", "13.1", "13.8", "13.12"):
            with self.subTest(version=version):
                self.assertEqual(
                    self.mod.resolve_os_match_version("Debian", version, "13"),
                    "13",
                )
                # Fallback when os_major_version is omitted by a direct CLI caller
                self.assertEqual(
                    self.mod.resolve_os_match_version("Debian", version, None),
                    "13",
                )

    def test_unsupported_debian_major_versions_do_not_match_13(self):
        for version, major in (("12", "12"), ("12.9", "12"), ("14", "14"), ("14.0", "14")):
            with self.subTest(version=version):
                resolved = self.mod.resolve_os_match_version("Debian", version, major)
                self.assertEqual(resolved, major)
                self.assertNotIn(("Debian", resolved), self.mod.STOCK_CIS_SCA_MAP)

    def test_ubuntu_retains_exact_version_matching(self):
        self.assertEqual(self.mod.resolve_os_match_version("Ubuntu", "24.04", "24"), "24.04")
        self.assertEqual(self.mod.resolve_os_match_version("Ubuntu", "26.04", "26"), "26.04")
        self.assertEqual(
            self.mod.STOCK_CIS_SCA_MAP[("Ubuntu", "24.04")],
            "cis_ubuntu24-04.yml",
        )
        self.assertEqual(
            self.mod.STOCK_CIS_SCA_MAP[("Ubuntu", "26.04")],
            "cis_ubuntu26-04.yml",
        )

        # Non-LTS or unsupported Ubuntu releases must NOT collapse to 24.04 / 26.04
        for unsupported_ver, major in (
            ("22.04", "22"),
            ("24.10", "24"),
            ("25.04", "25"),
            ("26.10", "26"),
            ("24.04.1", "24"),
        ):
            with self.subTest(version=unsupported_ver):
                resolved = self.mod.resolve_os_match_version("Ubuntu", unsupported_ver, major)
                self.assertEqual(resolved, unsupported_ver)
                self.assertNotIn(("Ubuntu", resolved), self.mod.STOCK_CIS_SCA_MAP)

    def test_layer5_stock_cis_sca_policy_for_debian_13_8(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sca_dir = os.path.join(tmpdir, "ruleset", "sca")
            os.makedirs(sca_dir, exist_ok=True)
            policy_path = os.path.join(sca_dir, "cis_debian13.yml")
            with open(policy_path, "w", encoding="utf-8") as fh:
                fh.write("policy:\n  id: cis_debian13\n")

            cfg = {
                "host": "lab-debian13-01",
                "os_distribution": "Debian",
                "os_version": "13.8",
                "os_major_version": "13",
                "arch": "x86_64",
                "base_dir": tmpdir,
                "check_telemetry": True,
                "require_enrolled": False,
            }
            checks = self.mod.check_layer5_telemetry(
                cfg=cfg,
                installed=True,
                identity_state="installed_not_enrolled",
                xml_texts=[],
                ossec_log_tail=None,
            )
            self.assertEqual(checks["stock_cis_sca_policy"]["status"], "passed")
            self.assertEqual(
                checks["stock_cis_sca_policy"]["facts"]["policy_file"],
                "cis_debian13.yml",
            )

    def test_layer5_stock_cis_sca_policy_rejects_ubuntu_24_10(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sca_dir = os.path.join(tmpdir, "ruleset", "sca")
            os.makedirs(sca_dir, exist_ok=True)
            with open(os.path.join(sca_dir, "cis_ubuntu24-04.yml"), "w", encoding="utf-8") as fh:
                fh.write("policy:\n  id: cis_ubuntu24-04\n")

            cfg = {
                "host": "unsupported-ubuntu",
                "os_distribution": "Ubuntu",
                "os_version": "24.10",
                "os_major_version": "24",
                "arch": "x86_64",
                "base_dir": tmpdir,
                "check_telemetry": True,
                "require_enrolled": False,
            }
            checks = self.mod.check_layer5_telemetry(
                cfg=cfg,
                installed=True,
                identity_state="installed_not_enrolled",
                xml_texts=[],
                ossec_log_tail=None,
            )
            self.assertEqual(checks["stock_cis_sca_policy"]["status"], "not_applicable")


@unittest.skipIf(yaml is None, "PyYAML is required for YAML role & inventory regression tests")
class TestRolesAndInventoryOSClassification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.global_defaults = yaml.safe_load(
            (REPO_ROOT / "inventory" / "group_vars" / "all" / "defaults.yml").read_text(encoding="utf-8")
        )
        cls.debian13_vars = yaml.safe_load(
            (REPO_ROOT / "inventory" / "group_vars" / "debian13.yml").read_text(encoding="utf-8")
        )
        cls.ubuntu24_vars = yaml.safe_load(
            (REPO_ROOT / "inventory" / "group_vars" / "ubuntu24.yml").read_text(encoding="utf-8")
        )
        cls.ubuntu26_vars = yaml.safe_load(
            (REPO_ROOT / "inventory" / "group_vars" / "ubuntu26.yml").read_text(encoding="utf-8")
        )
        cls.precheck_main_tasks = yaml.safe_load(
            (REPO_ROOT / "roles" / "precheck" / "tasks" / "main.yml").read_text(encoding="utf-8")
        )
        cls.precheck_os_tasks = yaml.safe_load(
            (REPO_ROOT / "roles" / "precheck" / "tasks" / "os_check.yml").read_text(encoding="utf-8")
        )
        cls.validation_main_tasks = yaml.safe_load(
            (REPO_ROOT / "roles" / "wazuh_validation" / "tasks" / "main.yml").read_text(encoding="utf-8")
        )
        cls.validation_os_tasks = yaml.safe_load(
            (REPO_ROOT / "roles" / "wazuh_validation" / "tasks" / "os_check.yml").read_text(encoding="utf-8")
        )

    def test_inventory_group_vars_contract(self):
        self.assertEqual(self.global_defaults["soc5_supported_os"]["Ubuntu"], ["24.04", "26.04"])
        self.assertEqual(self.global_defaults["soc5_supported_os"]["Debian"], ["13"])

        # Debian 13 group uses major version matching
        self.assertEqual(self.debian13_vars["soc5_expected_os_distribution"], "Debian")
        self.assertEqual(self.debian13_vars["soc5_expected_os_major_version"], "13")
        self.assertNotIn("soc5_expected_os_version", self.debian13_vars)

        # Ubuntu 24.04 and 26.04 groups retain exact distribution_version matching
        self.assertEqual(self.ubuntu24_vars["soc5_expected_os_distribution"], "Ubuntu")
        self.assertEqual(self.ubuntu24_vars["soc5_expected_os_version"], "24.04")
        self.assertNotIn("soc5_expected_os_major_version", self.ubuntu24_vars)

        self.assertEqual(self.ubuntu26_vars["soc5_expected_os_distribution"], "Ubuntu")
        self.assertEqual(self.ubuntu26_vars["soc5_expected_os_version"], "26.04")
        self.assertNotIn("soc5_expected_os_major_version", self.ubuntu26_vars)

    def test_roles_import_os_check_and_avoid_inline_conditionals_in_assert(self):
        self.assertEqual(self.precheck_main_tasks[0].get("ansible.builtin.import_tasks"), "os_check.yml")
        self.assertEqual(self.validation_main_tasks[0].get("ansible.builtin.import_tasks"), "os_check.yml")

        for role_name, tasks in (
            ("precheck/main", self.precheck_main_tasks),
            ("precheck/os_check", self.precheck_os_tasks),
            ("wazuh_validation/main", self.validation_main_tasks),
            ("wazuh_validation/os_check", self.validation_os_tasks),
        ):
            with self.subTest(role=role_name):
                for task in tasks:
                    assert_block = task.get("ansible.builtin.assert")
                    if not assert_block:
                        continue
                    for expr in assert_block.get("that", []):
                        self.assertNotIn(
                            "ansible_facts['distribution_version'] in",
                            expr,
                            f"{role_name} must not compare raw distribution_version against supported_os",
                        )
                        self.assertNotIn(
                            "ansible_facts['distribution_version'] == soc5_expected_os_version",
                            expr,
                            f"{role_name} must not compare raw distribution_version directly against soc5_expected_os_version",
                        )
                        self.assertNotIn(
                            " if ",
                            f" {expr} ",
                            f"{role_name} assert.that must not use inline if/else expressions (breaks Ansible statement blocks)",
                        )

    def test_validation_payload_includes_os_major_version(self):
        payload_task = next(
            t for t in self.validation_main_tasks
            if t.get("name", "").startswith("Validate | Build non-secret")
        )
        payload = payload_task["ansible.builtin.set_fact"]["wazuh_validation_payload"]
        self.assertEqual(payload["os_distribution"], "{{ ansible_facts['distribution'] }}")
        self.assertEqual(payload["os_version"], "{{ ansible_facts['distribution_version'] }}")
        self.assertEqual(payload["os_major_version"], "{{ ansible_facts['distribution_major_version'] }}")

    def test_os_support_and_inventory_classification_matrix(self):
        supported = self.global_defaults["soc5_supported_os"]

        matrix = [
            # (label, facts, group_vars, expect_supported, expect_inventory_ok)
            ("Debian 13.8 in debian13", {"distribution": "Debian", "distribution_version": "13.8", "distribution_major_version": "13", "architecture": "x86_64"}, self.debian13_vars, True, True),
            ("Debian 13.0 in debian13", {"distribution": "Debian", "distribution_version": "13.0", "distribution_major_version": "13", "architecture": "x86_64"}, self.debian13_vars, True, True),
            ("Debian 13 (no minor) in debian13", {"distribution": "Debian", "distribution_version": "13", "distribution_major_version": "13", "architecture": "x86_64"}, self.debian13_vars, True, True),
            ("Debian 13.8 with legacy soc5_expected_os_version='13'", {"distribution": "Debian", "distribution_version": "13.8", "distribution_major_version": "13", "architecture": "x86_64"}, {"soc5_expected_os_distribution": "Debian", "soc5_expected_os_version": "13"}, True, True),
            ("Debian 12.9 in debian13 (rejected)", {"distribution": "Debian", "distribution_version": "12.9", "distribution_major_version": "12", "architecture": "x86_64"}, self.debian13_vars, False, False),
            ("Debian 14.0 in debian13 (rejected)", {"distribution": "Debian", "distribution_version": "14.0", "distribution_major_version": "14", "architecture": "x86_64"}, self.debian13_vars, False, False),
            ("Debian 13.8 misclassified in ubuntu24", {"distribution": "Debian", "distribution_version": "13.8", "distribution_major_version": "13", "architecture": "x86_64"}, self.ubuntu24_vars, True, False),
            ("Ubuntu 24.04 in ubuntu24", {"distribution": "Ubuntu", "distribution_version": "24.04", "distribution_major_version": "24", "architecture": "x86_64"}, self.ubuntu24_vars, True, True),
            ("Ubuntu 26.04 in ubuntu26", {"distribution": "Ubuntu", "distribution_version": "26.04", "distribution_major_version": "26", "architecture": "x86_64"}, self.ubuntu26_vars, True, True),
            ("Ubuntu 24.10 in ubuntu24 (rejected)", {"distribution": "Ubuntu", "distribution_version": "24.10", "distribution_major_version": "24", "architecture": "x86_64"}, self.ubuntu24_vars, False, False),
            ("Ubuntu 22.04 in ubuntu24 (rejected)", {"distribution": "Ubuntu", "distribution_version": "22.04", "distribution_major_version": "22", "architecture": "x86_64"}, self.ubuntu24_vars, False, False),
            ("Ubuntu 26.10 in ubuntu26 (rejected)", {"distribution": "Ubuntu", "distribution_version": "26.10", "distribution_major_version": "26", "architecture": "x86_64"}, self.ubuntu26_vars, False, False),
            ("Ubuntu 26.04 misclassified in ubuntu24", {"distribution": "Ubuntu", "distribution_version": "26.04", "distribution_major_version": "26", "architecture": "x86_64"}, self.ubuntu24_vars, True, False),
            ("Ubuntu 24.04 misclassified in debian13", {"distribution": "Ubuntu", "distribution_version": "24.04", "distribution_major_version": "24", "architecture": "x86_64"}, self.debian13_vars, True, False),
            ("Conflicting dual-group vars (Ubuntu + Debian)", {"distribution": "Ubuntu", "distribution_version": "24.04", "distribution_major_version": "24", "architecture": "x86_64"}, {"soc5_expected_os_distribution": "Ubuntu", "soc5_expected_os_version": "24.04", "soc5_expected_os_major_version": "13"}, True, False),
            ("Unsupported distro Rocky 9.4", {"distribution": "Rocky", "distribution_version": "9.4", "distribution_major_version": "9", "architecture": "x86_64"}, None, False, True),
        ]

        role_specs = (
            ("precheck", self.precheck_os_tasks, "precheck_os_match_version", "precheck_supported_os", "precheck_supported_architectures"),
            ("wazuh_validation", self.validation_os_tasks, "wazuh_validation_os_match_version", "wazuh_validation_supported_os", None),
        )

        for label, facts, gv, expect_supported, expect_inv_ok in matrix:
            with self.subTest(case=label):
                os_ok, inv_ok, _ = simulate_role_os_checks(supported, facts, gv)
                self.assertEqual(os_ok, expect_supported)
                self.assertEqual(inv_ok, expect_inv_ok)

                if jinja2 is not None:
                    for role_name, tasks, match_var, sup_var, arch_var in role_specs:
                        resolve_expr = tasks[0]["ansible.builtin.set_fact"][match_var]
                        ctx = {
                            "ansible_facts": facts,
                            sup_var: supported,
                        }
                        if arch_var:
                            ctx[arch_var] = self.global_defaults["soc5_supported_architectures"]
                        if gv:
                            ctx.update(gv)
                        ctx[match_var] = eval_jinja_string(resolve_expr, ctx)

                        # Task 1: Supported OS assertion (evaluated inside real {% if %} block)
                        sup_conditions = tasks[1]["ansible.builtin.assert"]["that"]
                        sup_result = True
                        for cond in sup_conditions:
                            if not eval_jinja_condition(cond, ctx):
                                sup_result = False
                                break
                        self.assertEqual(sup_result, expect_supported, f"{role_name} supported check failed for {label}")

                        # Task 2 + Task 3: Boolean set_fact + simple inventory classification assertion
                        when_conditions = tasks[2].get("when", [])
                        should_run = all(eval_jinja_condition(w, ctx) for w in when_conditions)
                        if should_run:
                            for fact_name, fact_expr in tasks[2]["ansible.builtin.set_fact"].items():
                                ctx[fact_name] = eval_jinja_string(fact_expr, ctx)
                            inv_conditions = tasks[3]["ansible.builtin.assert"]["that"]
                            inv_result = all(eval_jinja_condition(c, ctx) for c in inv_conditions)
                            self.assertEqual(inv_result, expect_inv_ok, f"{role_name} inventory check failed for {label}")


if __name__ == "__main__":
    unittest.main()
