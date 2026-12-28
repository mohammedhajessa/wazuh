#!/usr/bin/env python3
"""Unit tests for the generic, reusable roles/soc5_config_engine."""

from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import stat
import tempfile
import textwrap
import unittest

import yaml

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENGINE_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "config_engine.py")
COMPILER_PATH = os.path.join(REPO_ROOT, "roles", "soc5_config_engine", "files", "compile_plan.py")


def load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


CE = load_module("config_engine", ENGINE_PATH)
CP = load_module("compile_plan", COMPILER_PATH)


class TestGenericDeclarativeEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="soc5-ce-unit-")
        self.root = self.tmp.name
        self.etc = os.path.join(self.root, "etc")
        self.catalog_dir = os.path.join(self.root, "catalog")
        self.backup_root = os.path.join(self.root, "backups")
        self.lock_file = os.path.join(self.root, "engine.lock")
        os.makedirs(self.etc, exist_ok=True)
        os.makedirs(self.catalog_dir, exist_ok=True)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, path: str, text: str, mode: int = 0o640) -> str:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(path, mode)
        return path

    def test_yaml_only_extensibility_without_python_changes(self):
        """Adding a brand-new permitted YAML config unit works with ZERO Python edits."""
        xml_file = self._write(
            os.path.join(self.etc, "app.xml"),
            textwrap.dedent(
                """\
                <!-- App header comment -->
                <app_config>
                  <service name="primary">
                    <!-- Unmanaged sibling kept intact -->
                    <threads>4</threads>
                  </service>
                </app_config>
                """
            ),
        )
        kv_file = self._write(
            os.path.join(self.etc, "tool.conf"),
            "# Unmanaged admin note\ncustom.debug=2\n",
        )
        self._write(
            os.path.join(self.catalog_dir, "custom-xml-unit.yml"),
            textwrap.dedent(
                f"""\
                api_version: soc5.config/v1
                id: custom-xml-unit
                description: Brand-new generic XML unit
                domain: tool
                enabled_by_default: true
                restart_required: false
                target:
                  path: "{xml_file}"
                  format: xml
                  create_if_missing: false
                parameters:
                  timeout: "45"
                  mode_attr: "strict"
                operations:
                  - op: xml_set_text
                    selector:
                      root: app_config
                      path: service
                      attr_filter:
                        name: primary
                      match_policy: first
                    child: timeout
                    value: "{{{{ parameters.timeout }}}}"
                    value_type: positive_int
                  - op: xml_set_attributes
                    selector:
                      root: app_config
                      path: service
                      attr_filter:
                        name: primary
                      match_policy: first
                    attributes:
                      mode: "{{{{ parameters.mode_attr }}}}"
                """
            ),
        )
        self._write(
            os.path.join(self.catalog_dir, "custom-kv-unit.yml"),
            textwrap.dedent(
                f"""\
                api_version: soc5.config/v1
                id: custom-kv-unit
                description: Brand-new generic KV unit
                domain: tool
                enabled_by_default: true
                restart_required: false
                target:
                  path: "{kv_file}"
                  format: kv
                  create_if_missing: true
                parameters:
                  max_workers: "8"
                operations:
                  - op: kv_set
                    key: tool.max_workers
                    value: "{{{{ parameters.max_workers }}}}"
                    value_type: positive_int
                """
            ),
        )

        compiled = CP.compile_catalog_plan(
            {
                "catalog_dir": self.catalog_dir,
                "allowed_roots": [self.etc],
                "backup_root": self.backup_root,
                "lock_file": self.lock_file,
                "overrides": {"custom-kv-unit": {"max_workers": "16"}},
                "host_context": {"os_distribution": "Ubuntu", "os_version": "24.04", "os_major_version": "24", "arch": "x86_64"},
            }
        )
        self.assertTrue(compiled["ok"])
        res = CE.execute_transaction(compiled["plan"], check_mode=False)
        self.assertTrue(res["ok"])
        self.assertTrue(res["changed"])
        self.assertFalse(res["restart_required"])

        with open(xml_file, "r", encoding="utf-8") as fh:
            out_xml = fh.read()
        self.assertIn("<!-- App header comment -->", out_xml)
        self.assertIn("<!-- Unmanaged sibling kept intact -->", out_xml)
        self.assertIn("<threads>4</threads>", out_xml)
        self.assertIn('mode="strict"', out_xml)
        self.assertIn("<timeout>45</timeout>", out_xml)

        with open(kv_file, "r", encoding="utf-8") as fh:
            out_kv = fh.read()
        self.assertIn("# Unmanaged admin note", out_kv)
        self.assertIn("custom.debug=2", out_kv)
        self.assertIn("tool.max_workers=16", out_kv)

        # Idempotent 2nd run
        res2 = CE.execute_transaction(compiled["plan"], check_mode=False)
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["changed"])

    def test_preserves_unmanaged_elements_and_comments_during_replacement_and_removal(self):
        xml_file = self._write(
            os.path.join(self.etc, "ossec.conf"),
            textwrap.dedent(
                """\
                <ossec_config>
                  <labels>
                    <!-- Keep this operator comment -->
                    <custom_unmanaged>keep_me</custom_unmanaged>
                    <label key="old">v1</label>
                  </labels>
                </ossec_config>
                """
            ),
        )
        # Replace <label> children ONLY; unmanaged <custom_unmanaged> and comment MUST survive!
        plan_replace = {
            "catalog": {
                "lbl": {
                    "api_version": "soc5.config/v1",
                    "id": "lbl",
                    "target": {"path": xml_file, "format": "xml"},
                    "operations": [
                        {
                            "op": "xml_replace_children",
                            "selector": {"root": "ossec_config", "path": "labels", "match_policy": "last"},
                            "child_tag": "label",
                            "items_schema": "text_with_attributes",
                            "required_attributes": ["key"],
                            "items": [{"key": "env", "value": "prod", "hidden": True}],
                        }
                    ],
                }
            },
            "selected_ids": ["lbl"],
            "allowed_roots": [self.etc],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
        }
        res = CE.execute_transaction(plan_replace, check_mode=False)
        self.assertTrue(res["ok"])
        with open(xml_file, "r", encoding="utf-8") as fh:
            txt = fh.read()
        self.assertIn("<!-- Keep this operator comment -->", txt)
        self.assertIn("<custom_unmanaged>keep_me</custom_unmanaged>", txt)
        self.assertNotIn('key="old"', txt)
        self.assertIn('<label key="env" hidden="yes">prod</label>', txt)

        # Remove <label> children + attempt container removal with preserve_unmanaged_children=True ->
        # container <labels> MUST survive because <custom_unmanaged> is still inside!
        plan_rm = {
            "catalog": {
                "lbl": {
                    "api_version": "soc5.config/v1",
                    "id": "lbl",
                    "target": {"path": xml_file, "format": "xml"},
                    "operations": [
                        {
                            "op": "xml_ensure_absent",
                            "selector": {"root": "ossec_config", "path": "labels", "match_policy": "all"},
                            "children": ["label"],
                        },
                        {
                            "op": "xml_ensure_absent",
                            "selector": {"root": "ossec_config", "path": "labels", "match_policy": "all"},
                            "preserve_unmanaged_children": True,
                        },
                    ],
                }
            },
            "selected_ids": ["lbl"],
            "allowed_roots": [self.etc],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
        }
        res_rm = CE.execute_transaction(plan_rm, check_mode=False)
        self.assertTrue(res_rm["ok"])
        with open(xml_file, "r", encoding="utf-8") as fh:
            txt_rm = fh.read()
        self.assertNotIn("<label ", txt_rm)
        self.assertIn("<labels>", txt_rm)
        self.assertIn("<custom_unmanaged>keep_me</custom_unmanaged>", txt_rm)

    def test_automatic_overlapping_operation_detection_xml_and_kv(self):
        xml_file = self._write(os.path.join(self.etc, "ossec.conf"), "<ossec_config><labels/></ossec_config>\n")
        kv_file = self._write(os.path.join(self.etc, "opts.conf"), "")

        # Overlapping XML (ancestor labels vs descendant labels/label)
        plan_xml_overlap = {
            "catalog": {
                "u1": {
                    "api_version": "soc5.config/v1",
                    "id": "u1",
                    "target": {"path": xml_file, "format": "xml"},
                    "operations": [
                        {
                            "op": "xml_replace_children",
                            "selector": {"root": "ossec_config", "path": "labels", "match_policy": "last"},
                            "child_tag": "label",
                            "items": ["a"],
                        }
                    ],
                },
                "u2": {
                    "api_version": "soc5.config/v1",
                    "id": "u2",
                    "target": {"path": xml_file, "format": "xml"},
                    "operations": [
                        {
                            "op": "xml_ensure_absent",
                            "selector": {"root": "ossec_config", "path": "labels", "match_policy": "all"},
                        }
                    ],
                },
            },
            "selected_ids": ["u1", "u2"],
            "allowed_roots": [self.etc],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
        }
        with self.assertRaisesRegex(ValueError, "Overlapping XML"):
            CE.execute_transaction(plan_xml_overlap, check_mode=True)

        # Overlapping KV (same key across two units)
        plan_kv_overlap = {
            "catalog": {
                "k1": {
                    "api_version": "soc5.config/v1",
                    "id": "k1",
                    "target": {"path": kv_file, "format": "kv"},
                    "operations": [{"op": "kv_set", "key": "a.b", "value": "1"}],
                },
                "k2": {
                    "api_version": "soc5.config/v1",
                    "id": "k2",
                    "target": {"path": kv_file, "format": "kv"},
                    "operations": [{"op": "kv_set", "key": "a.b", "value": "2"}],
                },
            },
            "selected_ids": ["k1", "k2"],
            "allowed_roots": [self.etc],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
        }
        with self.assertRaisesRegex(ValueError, "Overlapping KV"):
            CE.execute_transaction(plan_kv_overlap, check_mode=True)

    def test_dependencies_cycles_and_conflicts(self):
        cat = {
            "base": {"id": "base", "dependencies": [], "conflicts": []},
            "app": {"id": "app", "dependencies": ["base"], "conflicts": ["legacy"]},
            "legacy": {"id": "legacy", "dependencies": [], "conflicts": []},
            "cyc1": {"id": "cyc1", "dependencies": ["cyc2"], "conflicts": []},
            "cyc2": {"id": "cyc2", "dependencies": ["cyc1"], "conflicts": []},
        }
        # Strict mode rejects missing dependency
        with self.assertRaisesRegex(ValueError, "Missing required dependency"):
            CE.resolve_unit_order_and_conflicts(cat, ["app"], dependency_mode="strict")

        # auto_include resolves base before app
        ordered = CE.resolve_unit_order_and_conflicts(cat, ["app"], dependency_mode="auto_include")
        self.assertEqual([u["id"] for u in ordered], ["base", "app"])

        # Explicit conflict rejected
        with self.assertRaisesRegex(ValueError, "Configuration conflict"):
            CE.resolve_unit_order_and_conflicts(cat, ["base", "app", "legacy"], dependency_mode="strict")

        # Dependency cycle rejected
        with self.assertRaisesRegex(ValueError, "Dependency cycle"):
            CE.resolve_unit_order_and_conflicts(cat, ["cyc1", "cyc2"], dependency_mode="strict")

    def test_canonical_target_paths_symlink_and_traversal_rejected(self):
        real_f = self._write(os.path.join(self.etc, "real.conf"), "a=1\n")
        sym_f = os.path.join(self.etc, "link.conf")
        os.symlink(real_f, sym_f)

        with self.assertRaisesRegex(ValueError, "absolute"):
            CE.canonicalize_target_path("relative/path.conf", [self.etc])
        with self.assertRaisesRegex(ValueError, "parent traversal"):
            CE.canonicalize_target_path(f"{self.etc}/../outside.conf", [self.etc])
        with self.assertRaisesRegex(ValueError, "symlinked"):
            CE.canonicalize_target_path(sym_f, [self.etc])
        with self.assertRaisesRegex(ValueError, "outside allowed canonical roots"):
            CE.canonicalize_target_path("/etc/passwd", [self.etc])

    def test_per_endpoint_lock_contention_and_concurrent_modification_detection(self):
        kv_file = self._write(os.path.join(self.etc, "opts.conf"), "x=1\n")

        # 1. Holding flock externally causes bounded TimeoutError
        fd = os.open(self.lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(TimeoutError):
                with CE.TransactionLock(self.lock_file, timeout_seconds=0.2):
                    pass
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        # 2. Concurrent modification detection catches external edit between read and write
        fp = CE.capture_file_fingerprint(kv_file)
        with open(kv_file, "a", encoding="utf-8") as fh:
            fh.write("concurrent=yes\n")
        with self.assertRaisesRegex(RuntimeError, "Concurrent modification detected"):
            CE.assert_unchanged_fingerprint(kv_file, fp)

    def test_transaction_lease_spans_apply_restart_validation_and_rollback(self):
        """Transaction lease acquired before apply stays held through restart, Core Validation, and rollback."""
        kv_file = self._write(os.path.join(self.etc, "opts.conf"), "orig.key=1\n", mode=0o640)
        plan_a = {
            "catalog": {
                "u1": {
                    "api_version": "soc5.config/v1",
                    "id": "u1",
                    "target": {"path": kv_file, "format": "kv"},
                    "operations": [{"op": "kv_set", "key": "new.key", "value": "2"}],
                }
            },
            "selected_ids": ["u1"],
            "allowed_roots": [self.etc],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
            "lock_timeout_seconds": 0.2,
            "transaction_id": "tx-A",
        }
        plan_b = dict(plan_a, transaction_id="tx-B")

        # Acquire cross-step lease for tx-A
        acq = CE.acquire_transaction_lease(self.lock_file, "tx-A", ttl_seconds=60, timeout_seconds=1.0)
        self.assertTrue(acq["acquired"])
        self.assertTrue(os.path.isfile(acq["lease_file"]))

        # Apply succeeds under tx-A while lease remains held for restart & Core Validation
        applied = CE.execute_transaction(plan_a, check_mode=False)
        self.assertTrue(applied["ok"])
        self.assertTrue(os.path.isfile(acq["lease_file"]))

        # During simulated restart & Core Validation, concurrent tx-B MUST be blocked!
        with self.assertRaisesRegex(TimeoutError, "held by active transaction 'tx-A'"):
            CE.execute_transaction(plan_b, check_mode=False)
        with self.assertRaisesRegex(TimeoutError, "held by active transaction 'tx-A'"):
            CE.acquire_transaction_lease(self.lock_file, "tx-B", ttl_seconds=60, timeout_seconds=0.2)

        # Verified rollback succeeds under tx-A while lease is still held (still blocking tx-B)
        rb = CE.verified_rollback(
            applied["backup_dir"],
            lock_file=self.lock_file,
            lock_timeout=0.5,
            transaction_id="tx-A",
        )
        self.assertTrue(rb["ok"])
        self.assertTrue(rb["files_verified"])
        self.assertTrue(os.path.isfile(acq["lease_file"]))

        # Release by wrong owner does NOT release tx-A's lease; release by tx-A succeeds cleanly
        with self.assertRaises(TimeoutError):
            CE.release_transaction_lease(self.lock_file, "tx-B", timeout_seconds=0.2)
        rel = CE.release_transaction_lease(self.lock_file, "tx-A", timeout_seconds=1.0)
        self.assertTrue(rel["released"])
        self.assertFalse(os.path.exists(acq["lease_file"]))

        # After release, tx-B can now execute cleanly
        res_b = CE.execute_transaction(plan_b, check_mode=False)
        self.assertTrue(res_b["ok"])

    def test_complete_file_and_metadata_verified_rollback(self):
        orig_text = "# Original\nkeep.me=1\n"
        kv_file = self._write(os.path.join(self.etc, "opts.conf"), orig_text, mode=0o640)
        orig_fp = CE.capture_file_fingerprint(kv_file)

        new_file = os.path.join(self.etc, "created_during_tx.conf")
        plan = {
            "catalog": {
                "u1": {
                    "api_version": "soc5.config/v1",
                    "id": "u1",
                    "target": {"path": kv_file, "format": "kv"},
                    "operations": [{"op": "kv_set", "key": "added.key", "value": "99"}],
                },
                "u2": {
                    "api_version": "soc5.config/v1",
                    "id": "u2",
                    "target": {"path": new_file, "format": "kv", "create_if_missing": True, "default_mode": "0640"},
                    "operations": [{"op": "kv_set", "key": "brand.new", "value": "yes"}],
                },
            },
            "selected_ids": ["u1", "u2"],
            "allowed_roots": [self.etc],
            "backup_root": self.backup_root,
            "lock_file": self.lock_file,
        }
        applied = CE.execute_transaction(plan, check_mode=False)
        self.assertTrue(applied["ok"])
        self.assertTrue(os.path.exists(new_file))

        rb = CE.verified_rollback(applied["backup_dir"], lock_file=self.lock_file)
        self.assertTrue(rb["ok"])
        self.assertTrue(rb["files_verified"])
        self.assertFalse(os.path.exists(new_file))
        after_fp = CE.capture_file_fingerprint(kv_file)
        self.assertEqual(after_fp["sha256"], orig_fp["sha256"])
        self.assertEqual(after_fp["mode"], orig_fp["mode"])
        self.assertEqual(after_fp["mtime_ns"], orig_fp["mtime_ns"])


if __name__ == "__main__":
    unittest.main()
