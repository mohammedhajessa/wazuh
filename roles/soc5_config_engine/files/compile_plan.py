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

import re
import xml.etree.ElementTree as ET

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

# Step 1 Pilot: native XML & CONF components supported by the thin Controller-side adapter
SUPPORTED_NATIVE_COMPONENTS = frozenset({"logging", "internal-options"})
REMOVABLE_NATIVE_COMPONENTS = frozenset({"logging"})
NATIVE_TO_LEGACY_ALIAS = {
    "logging": "logging-format",
    "internal-options": "local-internal-options-baseline",
}
LEGACY_TO_NATIVE_ALIAS = {v: k for k, v in NATIVE_TO_LEGACY_ALIAS.items()}
ALLOWED_LOG_FORMATS = ("plain", "json", "plain,json")
KV_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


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


def resolve_os_family(host_ctx: dict) -> str:
    """Map host OS facts to deterministic native config subdirectory (ubuntu24/ubuntu26/debian13)."""
    dist = str(host_ctx.get("os_distribution") or "").strip().lower()
    ver = str(host_ctx.get("os_version") or "").strip()
    major = str(host_ctx.get("os_major_version") or "").strip()
    if dist == "ubuntu":
        if ver == "24.04":
            return "ubuntu24"
        if ver == "26.04":
            return "ubuntu26"
    if dist == "debian" and (major == "13" or ver == "13" or ver.startswith("13.")):
        return "debian13"
    return ""


def _validate_safe_segment(val: str, label: str) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    if "/" in s or "\\" in s or ".." in s or not SAFE_SEGMENT_RE.match(s):
        raise ValueError(f"Unsafe {label} segment '{val}' (path traversal or invalid characters rejected).")
    return s


def resolve_native_source(
    catalog_dir: str,
    comp_id: str,
    host_ctx: dict,
    group_override: str,
) -> tuple[str, str, str] | None:
    """Resolve authoritative native (.xml/.conf) source via 4 native tiers before legacy YAML fallback.

    Deterministic precedence:
      1. hosts/<inventory_hostname>/<comp_id>.{xml,conf}
      2. groups/<group_override>/<comp_id>.{xml,conf}   (explicit single group override only)
      3. <os_family>/<comp_id>.{xml,conf}               (ubuntu24 | ubuntu26 | debian13)
      4. common/<comp_id>.{xml,conf}
    """
    safe_comp = _validate_safe_segment(comp_id, "component id")
    hostname = _validate_safe_segment(str(host_ctx.get("inventory_hostname") or ""), "inventory_hostname")
    grp = _validate_safe_segment(group_override, "group_override")
    os_family = resolve_os_family(host_ctx)

    tiers: list[tuple[str, str]] = []
    if hostname:
        tiers.append(("host", os.path.join(catalog_dir, "hosts", hostname)))
    if grp:
        tiers.append(("group", os.path.join(catalog_dir, "groups", grp)))
    if os_family:
        tiers.append(("os", os.path.join(catalog_dir, os_family)))
    tiers.append(("common", os.path.join(catalog_dir, "common")))

    for tier_name, tier_dir in tiers:
        if not os.path.isdir(tier_dir):
            continue
        xml_path = os.path.join(tier_dir, f"{safe_comp}.xml")
        conf_path = os.path.join(tier_dir, f"{safe_comp}.conf")
        has_xml = os.path.isfile(xml_path)
        has_conf = os.path.isfile(conf_path)
        if has_xml and has_conf:
            raise ValueError(
                f"Ambiguous native configuration for '{safe_comp}' in tier '{tier_name}': "
                f"both '{os.path.relpath(xml_path, catalog_dir)}' and '{os.path.relpath(conf_path, catalog_dir)}' exist."
            )
        if has_xml:
            return tier_name, xml_path, "native_xml"
        if has_conf:
            return tier_name, conf_path, "native_conf"
    return None


def compile_native_logging_xml(xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: translate native `logging.xml` into standard soc5.config/v1 XML operations."""
    with open(xml_path, "r", encoding="utf-8") as fh:
        raw_xml = fh.read()
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in native configuration '{xml_path}': {exc}") from exc

    if root.tag != "logging":
        raise ValueError(
            f"Native logging configuration '{xml_path}' must have root element '<logging>', got '<{root.tag}>'."
        )
    if root.attrib:
        raise ValueError(
            f"Native logging configuration '{xml_path}' does not allow attributes on '<logging>': {root.attrib}."
        )

    children = list(root)
    if not children:
        raise ValueError(f"Native logging configuration '{xml_path}' must contain a '<log_format>' element.")

    log_formats: list[str] = []
    for child in children:
        if child.tag != "log_format":
            raise ValueError(
                f"Unsupported element '<{child.tag}>' inside native logging configuration '{xml_path}' "
                f"(only '<log_format>' is permitted)."
            )
        if child.attrib or list(child):
            raise ValueError(
                f"Element '<log_format>' in '{xml_path}' must be a plain text scalar without attributes or child elements."
            )
        val = (child.text or "").strip()
        if val not in ALLOWED_LOG_FORMATS:
            raise ValueError(
                f"Invalid '<log_format>' value '{val}' in '{xml_path}' "
                f"(allowed: {', '.join(ALLOWED_LOG_FORMATS)})."
            )
        log_formats.append(val)

    if len(log_formats) != 1:
        raise ValueError(
            f"Native logging configuration '{xml_path}' must define exactly one '<log_format>' element."
        )

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": "logging",
        "description": f"Native XML logging configuration compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": ["logging-format"],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": [
            {
                "op": "xml_set_text",
                "selector": {
                    "root": "ossec_config",
                    "path": "logging",
                    "match_policy": "last",
                    "create_in": "last_root",
                },
                "child": "log_format",
                "value": log_formats[0],
                "allowed_values": list(ALLOWED_LOG_FORMATS),
            }
        ],
    }


def compile_native_internal_options_conf(conf_path: str, host_ctx: dict) -> dict:
    """Thin adapter: translate native `internal-options.conf` into standard soc5.config/v1 KV operations."""
    with open(conf_path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()

    seen_keys: dict[str, str] = {}
    operations: list[dict] = []
    for lineno, raw_line in enumerate(lines, start=1):
        code = raw_line.split("#", 1)[0].strip()
        if not code:
            continue
        if "=" not in code:
            raise ValueError(
                f"Malformed line {lineno} in native '{conf_path}': expected 'key=value', got '{code}'."
            )
        k_part, v_part = code.split("=", 1)
        key = k_part.strip()
        val = v_part.strip()
        if not key or not KV_KEY_RE.match(key):
            raise ValueError(f"Invalid key '{key}' at line {lineno} in native '{conf_path}'.")
        if val == "":
            raise ValueError(f"Empty value for key '{key}' at line {lineno} in native '{conf_path}'.")
        if key in seen_keys:
            raise ValueError(
                f"Duplicate key '{key}' at line {lineno} in native '{conf_path}' "
                f"(already set to '{seen_keys[key]}')."
            )
        seen_keys[key] = val
        op: dict = {"op": "kv_set", "key": key, "value": val}
        if key == "rootcheck.max_pid":
            op["value_type"] = "positive_int"
        operations.append(op)

    if not operations:
        raise ValueError(f"Native internal options file '{conf_path}' contains no key=value entries.")

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": "internal-options",
        "description": f"Native internal options compiled from {os.path.basename(conf_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_internal_options",
        "dependencies": [],
        "conflicts": ["local-internal-options-baseline"],
        "target": {
            "path": f"{base_dir}/etc/local_internal_options.conf",
            "format": "kv",
            "create_if_missing": True,
            "owner_reference": f"{base_dir}/etc/ossec.conf",
            "managed_block_id": "SOC5-LOCAL-INTERNAL-OPTIONS-BASELINE",
        },
        "operations": operations,
    }


def compile_native_removal_unit(comp_id: str, host_ctx: dict) -> dict:
    """Compile an explicit removal unit for a permitted opt-in native component."""
    if comp_id not in REMOVABLE_NATIVE_COMPONENTS:
        raise ValueError(
            f"Explicit removal of configuration component '{comp_id}' is not permitted "
            f"(allowed removable components: {sorted(REMOVABLE_NATIVE_COMPONENTS)})."
        )
    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    if comp_id == "logging":
        return {
            "api_version": "soc5.config/v1",
            "id": f"remove-{comp_id}",
            "description": "Explicit removal of local <logging><log_format> setting",
            "domain": "wazuh_local_config",
            "enabled_by_default": False,
            "restart_required": True,
            "validation_profile": "wazuh_agent_xml",
            "dependencies": [],
            "conflicts": ["logging", "logging-format"],
            "target": {
                "path": f"{base_dir}/etc/ossec.conf",
                "format": "xml",
                "create_if_missing": False,
            },
            "operations": [
                {
                    "op": "xml_ensure_absent",
                    "selector": {
                        "root": "ossec_config",
                        "path": "logging",
                        "match_policy": "all",
                    },
                    "children": ["log_format"],
                },
                {
                    "op": "xml_ensure_absent",
                    "selector": {
                        "root": "ossec_config",
                        "path": "logging",
                        "match_policy": "all",
                    },
                    "preserve_unmanaged_children": True,
                },
            ],
        }
    raise ValueError(f"Unsupported removal component '{comp_id}'.")


def compile_native_unit(comp_id: str, file_path: str, fmt: str, host_ctx: dict) -> dict:
    """Dispatch a resolved native .xml/.conf file to the Step 1 thin adapter."""
    if comp_id == "logging" and fmt == "native_xml":
        return compile_native_logging_xml(file_path, host_ctx)
    if comp_id == "internal-options" and fmt == "native_conf":
        return compile_native_internal_options_conf(file_path, host_ctx)
    raise ValueError(
        f"Unsupported native configuration '{comp_id}' ({os.path.basename(file_path)}): "
        f"Step 1 native adapter supports 'logging.xml' and 'internal-options.conf' only."
    )


def compile_catalog_plan(req: dict) -> dict:
    catalog_dir = str(req.get("catalog_dir") or "").strip()
    if not catalog_dir or not os.path.isdir(catalog_dir):
        raise FileNotFoundError(f"Configuration catalog directory not found: '{catalog_dir}'.")

    policy_file = str(req.get("policy_file") or "").strip()
    host_ctx = dict(req.get("host_context") or {})
    overrides = dict(req.get("overrides") or {})
    group_override = str(req.get("group_override") or "").strip()

    explicit_select = [str(s).strip() for s in (req.get("select") or []) if str(s).strip()]
    explicit_remove = [str(s).strip() for s in (req.get("remove") or []) if str(s).strip()]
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
    elif explicit_select or explicit_remove or selection_mode == "explicit":
        selected_ids = [uid for uid in explicit_select if uid not in exclude]
    else:
        selected_ids = [
            uid for uid, u in sorted(raw_units.items())
            if bool(u.get("enabled_by_default", False)) and uid not in exclude and matches_applies_to(u, host_ctx)
        ]
        for uid in select_extra:
            if uid not in exclude and uid not in selected_ids:
                selected_ids.append(uid)

    # Reject selecting and removing the same component (or alias) in one transaction
    sel_set = set(selected_ids)
    for rem_id in explicit_remove:
        if rem_id in sel_set or NATIVE_TO_LEGACY_ALIAS.get(rem_id) in sel_set:
            raise ValueError(
                f"Conflicting selection: component '{rem_id}' cannot be both selected and removed in the same transaction."
            )

    # Reject selecting both a native component and its legacy YAML alias together
    for nat_id, leg_id in NATIVE_TO_LEGACY_ALIAS.items():
        if nat_id in sel_set and leg_id in sel_set:
            raise ValueError(
                f"Conflicting selection: native '{nat_id}' and legacy '{leg_id}' target the same configuration."
            )

    # Render all legacy YAML catalog units (preserves 100% backward compatibility)
    compiled_catalog: dict[str, dict] = {}
    resolved_sources: dict[str, dict] = {}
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
        if uid in sel_set:
            resolved_sources[uid] = {
                "tier": "legacy_yaml",
                "path": raw_unit["_source_file"],
                "format": "legacy_yaml",
            }

    # Resolve selected IDs through 5-tier deterministic precedence (host -> group -> os -> common -> legacy YAML)
    final_selected_ids: list[str] = []
    for uid in selected_ids:
        native_hit = resolve_native_source(catalog_dir, uid, host_ctx, group_override)
        if native_hit is not None:
            tier_name, file_path, fmt = native_hit
            compiled_catalog[uid] = compile_native_unit(uid, file_path, fmt, host_ctx)
            resolved_sources[uid] = {
                "tier": tier_name,
                "path": os.path.relpath(file_path, catalog_dir),
                "format": fmt,
            }
            final_selected_ids.append(uid)
            continue

        # Tier 5 fallback: legacy YAML unit by exact ID or native->legacy alias
        if uid in compiled_catalog:
            final_selected_ids.append(uid)
            continue
        legacy_alias = NATIVE_TO_LEGACY_ALIAS.get(uid)
        if legacy_alias and legacy_alias in compiled_catalog:
            # Allow seamless fallback to legacy YAML if no native file exists yet
            alias_unit = copy.deepcopy(compiled_catalog[legacy_alias])
            alias_unit["id"] = uid
            compiled_catalog[uid] = alias_unit
            resolved_sources[uid] = {
                "tier": "legacy_yaml",
                "path": raw_units[legacy_alias]["_source_file"],
                "format": "legacy_yaml",
            }
            final_selected_ids.append(uid)
            continue

        # Not found in native tiers or legacy YAML: pass through so config_engine reports unknown unit cleanly
        final_selected_ids.append(uid)

    # Compile explicit removal units (if requested via soc5_config_remove)
    for rem_id in explicit_remove:
        rem_unit = compile_native_removal_unit(rem_id, host_ctx)
        rem_uid = rem_unit["id"]
        compiled_catalog[rem_uid] = rem_unit
        resolved_sources[rem_uid] = {
            "tier": "explicit_remove",
            "path": f"remove:{rem_id}",
            "format": "native_remove",
        }
        final_selected_ids.append(rem_uid)

    compiled_policy: dict = {}
    if policy_file:
        if not os.path.isfile(policy_file):
            raise FileNotFoundError(f"Policy file not found: '{policy_file}'.")
        with open(policy_file, "r", encoding="utf-8") as fh:
            raw_pol = yaml.safe_load(fh) or {}
        compiled_policy = render_recursive(raw_pol, host_ctx)

    return {
        "ok": True,
        "resolved_sources": resolved_sources,
        "plan": {
            "catalog": compiled_catalog,
            "selected_ids": final_selected_ids,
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
