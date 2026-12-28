#!/usr/bin/env python3
"""SOC5 Controller-Side Declarative Catalog Compiler (Runs on Ansible Controller).

Loads `api_version: soc5.config/v1` YAML units from a catalog directory and optional
`api_version: soc5.policy/v1` policy YAML, merges per-unit inventory overrides, evaluates
`applies_to` OS/arch filters and Jinja2 expressions using NativeEnvironment (preserving exact
lists, dicts, booleans, ints, and strings), filters operations by `when`, and emits a
self-contained JSON transaction plan for the stdlib-only endpoint `config_engine.py`.
"""

from __future__ import annotations

import argparse
import base64
import copy
import glob
import json
import os
import sys

import yaml
from jinja2 import StrictUndefined
from jinja2.nativetypes import NativeEnvironment

class Soc5NativeEnvironment(NativeEnvironment):
    """Prefer mapping key lookup over dict methods (matches Ansible Jinja2 semantics)."""

    def getattr(self, obj, attribute):
        if isinstance(obj, dict) and attribute in obj:
            return obj[attribute]
        return super().getattr(obj, attribute)


NATIVE_ENV = Soc5NativeEnvironment(undefined=StrictUndefined)


def deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def render_recursive(obj: object, ctx: dict) -> object:
    if isinstance(obj, str):
        if "{{" in obj or "{%" in obj:
            return NATIVE_ENV.from_string(obj).render(**ctx)
        return obj
    if isinstance(obj, list):
        return [render_recursive(item, ctx) for item in obj]
    if isinstance(obj, dict):
        return {k: render_recursive(v, ctx) for k, v in obj.items()}
    return obj


def matches_applies_to(unit: dict, host_ctx: dict) -> bool:
    applies = unit.get("applies_to") or {}
    if not applies:
        return True
    dist = str(host_ctx.get("os_distribution") or "")
    ver = str(host_ctx.get("os_version") or "")
    major = str(host_ctx.get("os_major_version") or "")
    arch = str(host_ctx.get("arch") or "")

    dists = applies.get("distributions")
    if dists and dist not in [str(d) for d in dists]:
        return False
    vers = applies.get("versions")
    if vers and ver not in [str(v) for v in vers]:
        return False
    majors = applies.get("major_versions")
    if majors and major not in [str(m) for m in majors]:
        return False
    archs = applies.get("architectures")
    if archs and arch not in [str(a) for a in archs]:
        return False
    return True


def eval_when_condition(raw_when: object, ctx: dict) -> bool:
    if raw_when is None:
        return True
    val = render_recursive(raw_when, ctx)
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in ("true", "yes", "1"):
        return True
    if s in ("false", "no", "0", ""):
        return False
    return bool(val)


def compile_catalog_plan(req: dict) -> dict:
    catalog_dir = str(req.get("catalog_dir") or "").strip()
    if not catalog_dir or not os.path.isdir(catalog_dir):
        raise FileNotFoundError(f"Configuration catalog directory not found: '{catalog_dir}'.")

    policy_file = str(req.get("policy_file") or "").strip()
    host_ctx = dict(req.get("host_context") or {})
    overrides = dict(req.get("overrides") or {})

    explicit_select = [str(s).strip() for s in (req.get("select") or []) if str(s).strip()]
    select_extra = [str(s).strip() for s in (req.get("select_extra") or []) if str(s).strip()]
    exclude = {str(s).strip() for s in (req.get("exclude") or []) if str(s).strip()}
    selection_mode = str(req.get("selection_mode") or "auto").strip().lower()
    if selection_mode not in ("auto", "default", "explicit", "none"):
        raise ValueError(f"Invalid selection_mode '{selection_mode}' (expected auto|default|explicit|none).")

    raw_units: dict[str, dict] = {}
    yaml_files = sorted(glob.glob(os.path.join(catalog_dir, "*.yml")) + glob.glob(os.path.join(catalog_dir, "*.yaml")))
    for path in yaml_files:
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        if not isinstance(doc, dict):
            raise ValueError(f"Configuration file '{path}' must contain a YAML mapping.")
        uid = str(doc.get("id") or "").strip()
        if not uid:
            raise ValueError(f"Configuration file '{path}' missing required 'id'.")
        if uid in raw_units:
            raise ValueError(f"Duplicate configuration unit id '{uid}' found in '{path}'.")
        doc["_source_file"] = os.path.basename(path)
        raw_units[uid] = doc

    # Determine selected IDs before rendering (respecting explicit_select, selection_mode=none, or default+extra-exclude)
    if selection_mode == "none" or explicit_select == ["none"]:
        selected_ids: list[str] = []
    elif explicit_select or selection_mode == "explicit":
        selected_ids = [uid for uid in explicit_select if uid not in exclude]
    else:
        selected_ids = [
            uid for uid, u in sorted(raw_units.items())
            if bool(u.get("enabled_by_default", False)) and uid not in exclude and matches_applies_to(u, host_ctx)
        ]
        for uid in select_extra:
            if uid not in exclude and uid not in selected_ids:
                selected_ids.append(uid)

    # Render all catalog units (so dependency auto_include can also resolve cleanly if enabled)
    compiled_catalog: dict[str, dict] = {}
    for uid, raw_unit in raw_units.items():
        if not matches_applies_to(raw_unit, host_ctx):
            if uid in explicit_select or uid in select_extra:
                raise ValueError(
                    f"Explicitly selected configuration unit '{uid}' does not apply to host OS/arch "
                    f"({host_ctx.get('os_distribution')} {host_ctx.get('os_version')} / {host_ctx.get('arch')})."
                )
            continue

        base_params = dict(raw_unit.get("parameters") or {})
        unit_override = overrides.get(uid) or {}
        if not isinstance(unit_override, dict):
            raise ValueError(f"Override for unit '{uid}' must be a mapping.")
        merged_params = deep_merge(base_params, unit_override)

        render_ctx = dict(host_ctx)
        render_ctx["parameters"] = merged_params

        rendered_target = render_recursive(raw_unit.get("target") or {}, render_ctx)
        rendered_ops: list[dict] = []
        for raw_op in (raw_unit.get("operations") or []):
            if not eval_when_condition(raw_op.get("when"), render_ctx):
                continue
            op_copy = {k: v for k, v in raw_op.items() if k != "when"}
            rendered_ops.append(render_recursive(op_copy, render_ctx))

        compiled_catalog[uid] = {
            "api_version": raw_unit.get("api_version"),
            "id": uid,
            "description": raw_unit.get("description", ""),
            "domain": raw_unit.get("domain", "generic"),
            "enabled_by_default": bool(raw_unit.get("enabled_by_default", False)),
            "restart_required": bool(raw_unit.get("restart_required", True)),
            "validation_profile": raw_unit.get("validation_profile", "none"),
            "dependencies": list(raw_unit.get("dependencies") or []),
            "conflicts": list(raw_unit.get("conflicts") or []),
            "target": rendered_target,
            "operations": rendered_ops,
        }

    compiled_policy: dict = {}
    if policy_file:
        if not os.path.isfile(policy_file):
            raise FileNotFoundError(f"Policy file not found: '{policy_file}'.")
        with open(policy_file, "r", encoding="utf-8") as fh:
            raw_pol = yaml.safe_load(fh) or {}
        compiled_policy = render_recursive(raw_pol, host_ctx)

    return {
        "ok": True,
        "plan": {
            "catalog": compiled_catalog,
            "selected_ids": selected_ids,
            "dependency_mode": str(req.get("dependency_mode") or "strict"),
            "policy": compiled_policy,
            "allowed_roots": list(req.get("allowed_roots") or []),
            "enforce_security_locks": bool(req.get("enforce_security_locks", True)),
            "backup_root": str(req.get("backup_root") or "/var/tmp/soc5-config-backups"),
            "lock_file": str(req.get("lock_file") or ""),
            "lock_timeout_seconds": float(req.get("lock_timeout_seconds", 30.0)),
            "transaction_id": req.get("transaction_id"),
            "always_validate_staged": bool(req.get("always_validate_staged", False)),
            "pre_transforms": list(req.get("pre_transforms") or []),
            "staged_validator": dict(req.get("staged_validator") or {}),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Controller-side declarative configuration catalog compiler.")
    parser.add_argument("--request-b64", required=True, help="Base64-encoded JSON compile request.")
    args = parser.parse_args()
    try:
        req = json.loads(base64.b64decode(args.request_b64).decode("utf-8"))
        res = compile_catalog_plan(req)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
