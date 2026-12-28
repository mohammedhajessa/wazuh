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


SUPPORTED_POLICY_REGISTRY_API = "soc5.policy_registry/v1"
CALLER_REF_RE = __import__("re").compile(r"^(feature|script|tool):[a-z0-9][a-z0-9_-]*$")
IMMUTABLE_FORBIDDEN_SECTIONS = frozenset(
    {
        "syscheck",
        "sca",
        "rootcheck",
        "anti_tampering",
        "agent-info",
        "client",
        "client_buffer",
    }
)
FORBIDDEN_EXCEPTION_KEYS = frozenset(
    {
        "forbidden_sections",
        "protected_agent_children",
        "banned_patterns",
        "permanent_locks",
        "enforced_security_defaults",
        "kv_policies",
        "weaken_locks",
    }
)


def apply_central_policy_exceptions(
    compiled_policy: dict,
    registry_file: str,
    exception_ids: list[str],
    caller_ref: str,
    host_ctx: dict,
) -> tuple[dict, list[dict]]:
    """Resolve centrally approved, narrowly scoped policy exceptions from the authoritative registry.

    Fail closed if:
    - Any exception ID is unknown, not approved=true, or does not list caller_ref in allowed_callers.
    - caller_ref is missing or malformed.
    - Any exception attempts to modify immutable_forbidden_sections, protected_agent_children,
      banned_patterns, permanent_locks, or enforced_security_defaults.
    - Any exception targeting a base forbidden_section lacks narrow selector pinning.
    """
    if not exception_ids:
        return compiled_policy, []

    if not compiled_policy:
        raise ValueError("Cannot apply policy exceptions without a base policy file.")
    if not registry_file or not os.path.isfile(registry_file):
        raise FileNotFoundError(
            f"Central policy exception registry file not found: '{registry_file}'."
        )
    if not caller_ref or not CALLER_REF_RE.match(caller_ref):
        raise ValueError(
            f"Policy exception request requires valid caller_ref ('feature:<id>', 'script:<id>', or 'tool:<id>'); "
            f"got '{caller_ref}'."
        )

    with open(registry_file, "r", encoding="utf-8") as fh:
        raw_reg = yaml.safe_load(fh) or {}
    if not isinstance(raw_reg, dict) or raw_reg.get("api_version") != SUPPORTED_POLICY_REGISTRY_API:
        raise ValueError(
            f"Unsupported policy exception registry api_version '{raw_reg.get('api_version') if isinstance(raw_reg, dict) else None}' "
            f"(expected '{SUPPORTED_POLICY_REGISTRY_API}')."
        )

    reg_immutable = {
        str(s).strip() for s in (raw_reg.get("immutable_forbidden_sections") or []) if str(s).strip()
    }
    immutable_sections = IMMUTABLE_FORBIDDEN_SECTIONS | reg_immutable
    approved_map = raw_reg.get("approved_exceptions") or {}
    if not isinstance(approved_map, dict):
        raise ValueError("Policy exception registry 'approved_exceptions' must be a mapping.")

    out_policy = copy.deepcopy(compiled_policy)
    xml_rules = out_policy.get("xml_policies") or []
    applied_records: list[dict] = []

    for exc_id in exception_ids:
        if exc_id not in approved_map:
            raise ValueError(
                f"Policy exception '{exc_id}' is not registered in central registry '{registry_file}'."
            )
        raw_exc = approved_map[exc_id]
        if not isinstance(raw_exc, dict):
            raise ValueError(f"Policy exception '{exc_id}' must be a mapping.")

        for bad_key in FORBIDDEN_EXCEPTION_KEYS:
            if bad_key in raw_exc:
                raise ValueError(
                    f"Policy exception '{exc_id}' illegally attempts to override immutable policy field '{bad_key}'."
                )

        if raw_exc.get("approved") is not True:
            raise ValueError(
                f"Policy exception '{exc_id}' is not approved (approved={raw_exc.get('approved')!r})."
            )

        allowed_callers = [str(c).strip() for c in (raw_exc.get("allowed_callers") or []) if str(c).strip()]
        if caller_ref not in allowed_callers:
            raise ValueError(
                f"Caller '{caller_ref}' is not authorized to use policy exception '{exc_id}'."
            )

        exc = render_recursive(raw_exc, host_ctx)
        target_suffix = str(exc.get("target_suffix") or "").strip()
        canonical_path = str(exc.get("canonical_path") or "").strip()
        scoped_paths = exc.get("allowed_scoped_paths") or []
        if not isinstance(scoped_paths, list) or not scoped_paths:
            raise ValueError(
                f"Policy exception '{exc_id}' must define a non-empty 'allowed_scoped_paths' list."
            )

        matched_rule = None
        for rule in xml_rules:
            if canonical_path and str(rule.get("canonical_path") or "").strip() == canonical_path:
                matched_rule = rule
                break
            if target_suffix and str(rule.get("target_suffix") or "").strip() == target_suffix:
                matched_rule = rule
                break
        if matched_rule is None:
            raise ValueError(
                f"Policy exception '{exc_id}' target ({canonical_path or target_suffix}) does not match any base xml_policy."
            )

        base_forbidden = {str(s).strip() for s in (matched_rule.get("forbidden_sections") or []) if str(s).strip()}
        protected_agent = {
            str(s).strip() for s in (matched_rule.get("protected_agent_children") or []) if str(s).strip()
        }

        validated_scoped: list[dict] = []
        for entry in scoped_paths:
            if not isinstance(entry, dict):
                raise ValueError(f"Policy exception '{exc_id}': each allowed_scoped_paths entry must be a mapping.")
            p = str(entry.get("path") or "").strip().strip("/")
            segs = [s for s in p.split("/") if s]
            if len(segs) < 2:
                raise ValueError(
                    f"Policy exception '{exc_id}': scoped path '{p}' must be at least '<root>/<section>'."
                )
            section = segs[1]
            if section in immutable_sections:
                raise ValueError(
                    f"Policy exception '{exc_id}' cannot unlock immutable Manager-owned section '<{section}>'."
                )
            if section == "agent" and len(segs) >= 3 and segs[2] in protected_agent:
                raise ValueError(
                    f"Policy exception '{exc_id}' cannot unlock protected '<agent><{segs[2]}>'."
                )

            req_attrs = dict(entry.get("required_selector_attrs") or {})
            req_has_child = str(entry.get("required_selector_has_child") or "").strip()
            req_child_prefix = dict(entry.get("required_child_text_prefix") or {})

            if section in base_forbidden and not (req_attrs or req_has_child or req_child_prefix):
                raise ValueError(
                    f"Policy exception '{exc_id}' for dual-use section '<{section}>' must specify narrow selector "
                    f"pinning (required_selector_attrs, required_selector_has_child, or required_child_text_prefix)."
                )

            validated_scoped.append(
                {
                    "exception_id": exc_id,
                    "caller_ref": caller_ref,
                    "path": p,
                    "required_selector_attrs": {str(k): str(v) for k, v in req_attrs.items()},
                    "required_selector_has_child": req_has_child,
                    "required_child_text_prefix": {str(k): str(v) for k, v in req_child_prefix.items()},
                }
            )

        matched_rule.setdefault("approved_scoped_exceptions", []).extend(validated_scoped)
        applied_records.append(
            {
                "exception_id": exc_id,
                "caller_ref": caller_ref,
                "target": canonical_path or target_suffix,
                "scoped_paths_count": len(validated_scoped),
            }
        )

    return out_policy, applied_records


def compile_catalog_plan(req: dict) -> dict:
    if req.get("policy_exceptions") or req.get("inline_policy_exceptions"):
        raise ValueError(
            "Inline policy exceptions are forbidden. Reference centrally approved exception IDs "
            "via 'policy_exception_registry_file', 'approved_policy_exception_ids', and 'caller_ref'."
        )

    catalog_dir = str(req.get("catalog_dir") or "").strip()
    if not catalog_dir or not os.path.isdir(catalog_dir):
        raise FileNotFoundError(f"Configuration catalog directory not found: '{catalog_dir}'.")

    policy_file = str(req.get("policy_file") or "").strip()
    policy_registry_file = str(req.get("policy_exception_registry_file") or "").strip()
    approved_exception_ids = [
        str(e).strip() for e in (req.get("approved_policy_exception_ids") or []) if str(e).strip()
    ]
    caller_ref = str(req.get("caller_ref") or "").strip()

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

    compiled_policy, applied_exceptions = apply_central_policy_exceptions(
        compiled_policy=compiled_policy,
        registry_file=policy_registry_file,
        exception_ids=approved_exception_ids,
        caller_ref=caller_ref,
        host_ctx=host_ctx,
    )

    return {
        "ok": True,
        "applied_policy_exceptions": applied_exceptions,
        "plan": {
            "catalog": compiled_catalog,
            "selected_ids": selected_ids,
            "dependency_mode": str(req.get("dependency_mode") or "strict"),
            "policy": compiled_policy,
            "applied_policy_exceptions": applied_exceptions,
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
