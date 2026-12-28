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
from jinja2 import Environment, StrictUndefined
from jinja2.nativetypes import NativeEnvironment


class Soc5PlainEnvironment(Environment):
    """Prefer mapping key lookup over dict methods (matches Ansible Jinja2 semantics)."""

    def getattr(self, obj, attribute):
        if isinstance(obj, dict) and attribute in obj:
            return obj[attribute]
        return super().getattr(obj, attribute)


class Soc5NativeEnvironment(NativeEnvironment):
    """Prefer mapping key lookup over dict methods (matches Ansible Jinja2 semantics)."""

    def getattr(self, obj, attribute):
        if isinstance(obj, dict) and attribute in obj:
            return obj[attribute]
        return super().getattr(obj, attribute)


PLAIN_ENV = Soc5PlainEnvironment(undefined=StrictUndefined)
NATIVE_ENV = Soc5NativeEnvironment(undefined=StrictUndefined)

# Native XML & CONF components supported by the thin Controller-side adapter (Steps 1 & 2)
DEFAULT_NATIVE_BASELINE = (
    "active-response",
    "agent-upgrade",
    "internal-options",
)
SUPPORTED_NATIVE_COMPONENTS = frozenset({
    "logging",
    "internal-options",
    "active-response",
    "labels",
    "agent-local-flags",
    "agent-upgrade",
})
REMOVABLE_NATIVE_COMPONENTS = frozenset({
    "logging",
})
DEFERRED_REMOVAL_REASONS = {
    "labels": (
        "Explicit removal of 'labels' is deferred because XML <label> elements lack ownership markers "
        "and removing all <label> entries could delete pre-existing unmanaged labels."
    ),
    "agent-local-flags": (
        "Explicit removal of 'agent-local-flags' is deferred because <agent><config-profile> is installed "
        "by the official Wazuh DEB package and removing <agent> flags without ownership markers would destroy "
        "vendor-installed OS configuration profiles."
    ),
}
NATIVE_TO_LEGACY_ALIAS = {
    "logging": "logging-format",
    "internal-options": "local-internal-options-baseline",
    "active-response": "active-response-posture",
    "labels": "agent-labels",
    "agent-upgrade": "agent-upgrade-wpk",
}
LEGACY_TO_NATIVE_ALIAS = {v: k for k, v in NATIVE_TO_LEGACY_ALIAS.items()}
ALLOWED_LOG_FORMATS = ("plain", "json", "plain,json")
PROTECTED_AGENT_CHILDREN = frozenset({
    "manager",
    "ssl",
    "enrollment",
    "batch",
    "server",
    "disable-active-response",
    "local_ip",
    "time-reconnect",
    "ip_update_interval",
    "force_reconnect_interval",
    "crypto_method",
    "protocol",
})
BANNED_AGENT_UPGRADE_CHILDREN = frozenset({
    "notification_wait_start",
    "notification_wait_max",
    "notification_wait_factor",
})
MULTI_INSTANCE_SECTIONS = frozenset({
    "localfile",
    "wodle",
    "socket",
})
BANNED_WODLE_NAMES = frozenset({
    "cis-cat",
    "open-scap",
    "osquery",
})
FORBIDDEN_WODLE_NAMES = frozenset({
    "syscollector",
})
ALLOWED_SOCKET_CHILDREN = frozenset({
    "name",
    "location",
    "mode",
    "prefix",
})
ALLOWED_SOCKET_MODES = frozenset({"udp", "tcp"})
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
            val = NATIVE_ENV.from_string(obj).render(**ctx)
            if isinstance(val, tuple):
                return PLAIN_ENV.from_string(obj).render(**ctx)
            return val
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


def parse_multi_instance_id(comp_id: str) -> tuple[str, str] | None:
    """Parse '<section>/<instance>' for supported multi-instance sections (localfile, wodle, socket)."""
    raw = str(comp_id or "").strip()
    if "/" not in raw:
        return None
    parts = raw.split("/")
    if len(parts) != 2:
        raise ValueError(
            f"Invalid multi-instance component id '{comp_id}': expected '<section>/<instance>' "
            f"where section is one of {sorted(MULTI_INSTANCE_SECTIONS)}."
        )
    section, instance = parts[0].strip(), parts[1].strip()
    if section not in MULTI_INSTANCE_SECTIONS:
        raise ValueError(
            f"Unsupported multi-instance section '{section}' in '{comp_id}' "
            f"(supported: {sorted(MULTI_INSTANCE_SECTIONS)})."
        )
    safe_inst = _validate_safe_segment(instance, "instance name")
    if not safe_inst:
        raise ValueError(f"Empty instance name in multi-instance component id '{comp_id}'.")
    return section, safe_inst


def resolve_native_source(
    catalog_dir: str,
    comp_id: str,
    host_ctx: dict,
    group_override: str,
) -> tuple[str, str, str] | None:
    """Resolve authoritative native (.xml/.conf) source via 4 native tiers before legacy YAML fallback.

    Deterministic precedence (singleton `<comp_id>` OR multi-instance `<section>/<instance>`):
      1. hosts/<inventory_hostname>/<comp_id>.{xml,conf}
      2. groups/<group_override>/<comp_id>.{xml,conf}   (explicit single group override only)
      3. <os_family>/<comp_id>.{xml,conf}               (ubuntu24 | ubuntu26 | debian13)
      4. common/<comp_id>.{xml,conf}
    """
    multi = parse_multi_instance_id(comp_id)
    if multi is None:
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
        if multi is not None:
            section, inst = multi
            xml_path = os.path.join(tier_dir, section, f"{inst}.xml")
            if os.path.isfile(xml_path):
                return tier_name, xml_path, "native_xml"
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


def _parse_native_xml_root(xml_path: str, expected_tag: str, label: str) -> ET.Element:
    with open(xml_path, "r", encoding="utf-8") as fh:
        raw_xml = fh.read()
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in native {label} configuration '{xml_path}': {exc}") from exc
    if root.tag != expected_tag:
        raise ValueError(
            f"Native {label} configuration '{xml_path}' must have root element '<{expected_tag}>', got '<{root.tag}>'."
        )
    if root.attrib:
        raise ValueError(
            f"Native {label} configuration '{xml_path}' does not allow attributes on '<{expected_tag}>': {root.attrib}."
        )
    return root


def _require_scalar_text(el: ET.Element, xml_path: str) -> str:
    if el.attrib or list(el):
        raise ValueError(
            f"Element '<{el.tag}>' in '{xml_path}' must be a plain text scalar without attributes or child elements."
        )
    val = (el.text or "").strip()
    if not val:
        raise ValueError(f"Element '<{el.tag}>' in '{xml_path}' must not be empty.")
    return val


def _normalize_yes_no(val: str, tag_name: str, xml_path: str) -> str:
    low = val.strip().lower()
    if low not in ("yes", "no"):
        raise ValueError(f"Invalid '<{tag_name}>' value '{val}' in '{xml_path}' (allowed: yes, no).")
    return low


def _require_positive_int(val: str, tag_name: str, xml_path: str) -> str:
    try:
        iv = int(val)
    except ValueError as exc:
        raise ValueError(f"Invalid '<{tag_name}>' value '{val}' in '{xml_path}' (expected positive integer).") from exc
    if iv <= 0:
        raise ValueError(f"Invalid '<{tag_name}>' value '{val}' in '{xml_path}' (must be > 0).")
    return str(iv)


def compile_native_active_response_xml(xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: translate native `active-response.xml` into standard soc5.config/v1 XML operations."""
    root = _parse_native_xml_root(xml_path, "active-response", "active-response")
    children = list(root)
    if not children:
        raise ValueError(
            f"Native active-response configuration '{xml_path}' must contain at least '<disabled>' or '<repeated_offenders>'."
        )

    seen_tags: set[str] = set()
    disabled_val: str | None = None
    repeated_offenders_val: str | None = None

    for child in children:
        tag = child.tag
        if tag in ("ca_store", "ca_verification"):
            raise ValueError(
                f"Legacy WPK CA element '<{tag}>' is not permitted in native '{xml_path}'; "
                f"manage WPK CA verification in 'agent-upgrade.xml' instead."
            )
        if tag not in ("disabled", "repeated_offenders"):
            raise ValueError(
                f"Unsupported element '<{tag}>' inside native active-response configuration '{xml_path}' "
                f"(allowed: <disabled>, <repeated_offenders>)."
            )
        if tag in seen_tags:
            raise ValueError(f"Duplicate '<{tag}>' element in native active-response configuration '{xml_path}'.")
        seen_tags.add(tag)

        val = _require_scalar_text(child, xml_path)
        if tag == "disabled":
            disabled_val = _normalize_yes_no(val, "disabled", xml_path)
        elif tag == "repeated_offenders":
            repeated_offenders_val = val

    operations: list[dict] = []
    if disabled_val is not None:
        operations.append({
            "op": "xml_set_text",
            "selector": {
                "root": "ossec_config",
                "path": "active-response",
                "match_policy": "all",
                "create_in": "last_root",
            },
            "child": "disabled",
            "value": disabled_val,
            "value_type": "yes_no",
        })
    if repeated_offenders_val is not None:
        sel: dict = {
            "root": "ossec_config",
            "path": "active-response",
            "match_policy": "all",
        }
        if disabled_val is None:
            sel["create_in"] = "last_root"
        operations.append({
            "op": "xml_set_text",
            "selector": sel,
            "child": "repeated_offenders",
            "value": repeated_offenders_val,
        })

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": "active-response",
        "description": f"Native XML active-response configuration compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": ["active-response-posture"],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": operations,
    }


def compile_native_labels_xml(xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: translate native `labels.xml` into standard soc5.config/v1 XML operations."""
    root = _parse_native_xml_root(xml_path, "labels", "labels")
    items: list[dict] = []

    for child in list(root):
        if child.tag != "label":
            raise ValueError(
                f"Unsupported element '<{child.tag}>' inside native labels configuration '{xml_path}' "
                f"(only '<label key=\"...\">' elements are permitted)."
            )
        if list(child):
            raise ValueError(
                f"Element '<label>' in '{xml_path}' must not contain nested child elements."
            )
        unknown_attrs = sorted(set(child.attrib.keys()) - {"key", "hidden"})
        if unknown_attrs:
            raise ValueError(
                f"Unsupported attribute(s) {unknown_attrs} on '<label>' in '{xml_path}' "
                f"(allowed attributes: key, hidden)."
            )
        key_val = str(child.attrib.get("key") or "").strip()
        if not key_val:
            raise ValueError(f"Element '<label>' in '{xml_path}' requires a non-empty 'key' attribute.")

        item: dict = {
            "key": key_val,
            "value": (child.text or "").strip(),
        }
        if "hidden" in child.attrib:
            item["hidden"] = _normalize_yes_no(str(child.attrib["hidden"]), "label/@hidden", xml_path)
        items.append(item)

    operations: list[dict] = []
    if items:
        operations.append({
            "op": "xml_replace_children",
            "selector": {
                "root": "ossec_config",
                "path": "labels",
                "match_policy": "last",
                "create_in": "last_root",
            },
            "child_tag": "label",
            "items_schema": "text_with_attributes",
            "required_attributes": ["key"],
            "items": items,
        })

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": "labels",
        "description": f"Native XML labels configuration compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": ["agent-labels"],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": operations,
    }


def compile_native_agent_local_flags_xml(xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: translate native `agent-local-flags.xml` (<agent>) into local-only XML operations."""
    root = _parse_native_xml_root(xml_path, "agent", "agent-local-flags")
    allowed_direct = {"config-profile", "notify_time", "auto_restart"}
    allowed_nested = {"stats_report", "config_report"}
    seen_tags: set[str] = set()
    operations: list[dict] = []

    for child in list(root):
        tag = child.tag
        if tag in PROTECTED_AGENT_CHILDREN:
            raise ValueError(
                f"Ownership policy violation in native '{xml_path}': protected '<agent><{tag}>' element "
                f"is forbidden in agent-local-flags.xml."
            )
        if tag not in allowed_direct and tag not in allowed_nested:
            raise ValueError(
                f"Unsupported element '<{tag}>' inside native agent-local-flags configuration '{xml_path}' "
                f"(allowed: config-profile, notify_time, auto_restart, stats_report, config_report)."
            )
        if tag in seen_tags:
            raise ValueError(f"Duplicate '<{tag}>' element in native agent-local-flags configuration '{xml_path}'.")
        seen_tags.add(tag)

        if tag in allowed_direct:
            val = _require_scalar_text(child, xml_path)
            op: dict = {
                "op": "xml_set_text",
                "selector": {
                    "root": "ossec_config",
                    "path": "agent",
                    "has_child": "manager",
                    "match_policy": "first",
                },
                "child": tag,
                "value": val,
            }
            if tag == "notify_time":
                op["value"] = _require_positive_int(val, "notify_time", xml_path)
                op["value_type"] = "positive_int"
            elif tag == "auto_restart":
                op["value"] = _normalize_yes_no(val, "auto_restart", xml_path)
                op["value_type"] = "yes_no"
            operations.append(op)
        else:
            if child.attrib:
                raise ValueError(
                    f"Element '<{tag}>' in '{xml_path}' does not allow attributes: {child.attrib}."
                )
            sub_children = list(child)
            if not sub_children:
                raise ValueError(
                    f"Element '<{tag}>' in '{xml_path}' must contain at least '<enabled>' or '<interval>'."
                )
            seen_sub: set[str] = set()
            for sub in sub_children:
                stag = sub.tag
                if stag not in ("enabled", "interval"):
                    raise ValueError(
                        f"Unsupported element '<{stag}>' inside '<{tag}>' in '{xml_path}' "
                        f"(allowed: <enabled>, <interval>)."
                    )
                if stag in seen_sub:
                    raise ValueError(f"Duplicate '<{stag}>' inside '<{tag}>' in '{xml_path}'.")
                seen_sub.add(stag)
                sval = _require_scalar_text(sub, xml_path)
                sub_op: dict = {
                    "op": "xml_set_text",
                    "selector": {
                        "root": "ossec_config",
                        "path": f"agent/{tag}",
                        "parent_has_child": "manager",
                        "match_policy": "last",
                        "create_in": "parent",
                    },
                    "child": stag,
                    "value": sval,
                }
                if stag == "enabled":
                    sub_op["value"] = _normalize_yes_no(sval, f"{tag}/{stag}", xml_path)
                    sub_op["value_type"] = "yes_no"
                operations.append(sub_op)

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": "agent-local-flags",
        "description": f"Native XML agent-local-flags configuration compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": [],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": operations,
    }


def compile_native_agent_upgrade_xml(xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: translate native `agent-upgrade.xml` into standard soc5.config/v1 XML operations."""
    root = _parse_native_xml_root(xml_path, "agent-upgrade", "agent-upgrade")
    children = list(root)
    if not children:
        raise ValueError(f"Native agent-upgrade configuration '{xml_path}' must contain '<enabled>'.")

    seen_tags: set[str] = set()
    enabled_val: str | None = None
    has_ca_verification = False
    ca_verify_enabled: str | None = None
    ca_stores: list[str] = []

    for child in children:
        tag = child.tag
        if tag in BANNED_AGENT_UPGRADE_CHILDREN:
            raise ValueError(
                f"Banned Wazuh 4.x element '<{tag}>' is forbidden in Wazuh 5.0 native '{xml_path}'."
            )
        if tag not in ("enabled", "ca_verification"):
            raise ValueError(
                f"Unsupported element '<{tag}>' inside native agent-upgrade configuration '{xml_path}' "
                f"(allowed: <enabled>, <ca_verification>)."
            )
        if tag in seen_tags:
            raise ValueError(f"Duplicate '<{tag}>' element in native agent-upgrade configuration '{xml_path}'.")
        seen_tags.add(tag)

        if tag == "enabled":
            enabled_val = _normalize_yes_no(_require_scalar_text(child, xml_path), "enabled", xml_path)
        elif tag == "ca_verification":
            if child.attrib:
                raise ValueError(
                    f"Element '<ca_verification>' in '{xml_path}' does not allow attributes: {child.attrib}."
                )
            has_ca_verification = True
            seen_cv_enabled = False
            for sub in list(child):
                if sub.tag == "enabled":
                    if seen_cv_enabled:
                        raise ValueError(f"Duplicate '<enabled>' inside '<ca_verification>' in '{xml_path}'.")
                    seen_cv_enabled = True
                    ca_verify_enabled = _normalize_yes_no(
                        _require_scalar_text(sub, xml_path), "ca_verification/enabled", xml_path
                    )
                elif sub.tag == "ca_store":
                    store_val = _require_scalar_text(sub, xml_path)
                    if store_val not in ca_stores:
                        ca_stores.append(store_val)
                else:
                    raise ValueError(
                        f"Unsupported element '<{sub.tag}>' inside '<ca_verification>' in '{xml_path}' "
                        f"(allowed: <enabled>, <ca_store>)."
                    )
            if ca_verify_enabled is None:
                raise ValueError(
                    f"Element '<ca_verification>' in '{xml_path}' requires '<enabled>yes|no</enabled>'."
                )
            if ca_verify_enabled == "no" and ca_stores:
                raise ValueError(
                    f"Contradictory '<ca_verification>' in '{xml_path}': '<enabled>no</enabled>' cannot specify '<ca_store>' entries."
                )

    if enabled_val is None:
        raise ValueError(f"Native agent-upgrade configuration '{xml_path}' requires '<enabled>yes|no</enabled>'.")

    operations: list[dict] = [
        {
            "op": "xml_ensure_absent",
            "selector": {
                "root": "ossec_config",
                "path": "agent-upgrade",
                "match_policy": "all",
            },
            "children": [
                "notification_wait_start",
                "notification_wait_max",
                "notification_wait_factor",
            ],
        },
        {
            "op": "xml_set_text",
            "selector": {
                "root": "ossec_config",
                "path": "agent-upgrade",
                "match_policy": "last",
                "create_in": "last_root",
            },
            "child": "enabled",
            "value": enabled_val,
            "value_type": "yes_no",
        },
    ]

    if has_ca_verification and ca_verify_enabled is not None:
        operations.append({
            "op": "xml_set_text",
            "selector": {
                "root": "ossec_config",
                "path": "agent-upgrade/ca_verification",
                "match_policy": "last",
                "create_in": "parent",
            },
            "child": "enabled",
            "value": ca_verify_enabled,
            "value_type": "yes_no",
        })
        if ca_verify_enabled == "yes":
            operations.append({
                "op": "xml_replace_children",
                "selector": {
                    "root": "ossec_config",
                    "path": "agent-upgrade/ca_verification",
                    "match_policy": "last",
                },
                "child_tag": "ca_store",
                "items_schema": "scalar",
                "items": ca_stores,
                "preserve_existing_when_empty": True,
                "fallback_items": ["etc/wpk_root.pem"],
            })
        else:
            operations.append({
                "op": "xml_ensure_absent",
                "selector": {
                    "root": "ossec_config",
                    "path": "agent-upgrade/ca_verification",
                    "match_policy": "last",
                },
                "children": ["ca_store"],
            })

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": "agent-upgrade",
        "description": f"Native XML agent-upgrade configuration compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": ["agent-upgrade-wpk"],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": operations,
    }


def _read_and_check_managed_snippet(xml_path: str, expected_tag: str, label: str, allow_root_attrs: bool = False) -> tuple[ET.Element, str]:
    with open(xml_path, "r", encoding="utf-8") as fh:
        raw_xml = fh.read().strip()
    if "SOC5 MANAGED:" in raw_xml:
        raise ValueError(
            f"Native {label} configuration '{xml_path}' must not contain 'SOC5 MANAGED:' comment markers."
        )
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in native {label} configuration '{xml_path}': {exc}") from exc
    if root.tag != expected_tag:
        raise ValueError(
            f"Native {label} configuration '{xml_path}' must have root element '<{expected_tag}>', got '<{root.tag}>'."
        )
    if not allow_root_attrs and root.attrib:
        raise ValueError(
            f"Native {label} configuration '{xml_path}' does not allow attributes on '<{expected_tag}>': {root.attrib}."
        )
    return root, raw_xml


def compile_native_localfile_xml(comp_id: str, xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: compile a multi-instance native `localfile/<name>.xml` into an xml_managed_block."""
    root, raw_xml = _read_and_check_managed_snippet(xml_path, "localfile", "localfile", allow_root_attrs=False)
    children = list(root)
    if not children:
        raise ValueError(f"Native localfile configuration '{xml_path}' must not be empty.")
    log_fmt_el = root.find("log_format")
    if log_fmt_el is None or not (log_fmt_el.text or "").strip():
        raise ValueError(f"Native localfile configuration '{xml_path}' requires a non-empty '<log_format>' element.")
    loc_el = root.find("location")
    cmd_el = root.find("command")
    has_loc = loc_el is not None and bool((loc_el.text or "").strip())
    has_cmd = cmd_el is not None and bool((cmd_el.text or "").strip())
    if not has_loc and not has_cmd:
        raise ValueError(
            f"Native localfile configuration '{xml_path}' requires a non-empty '<location>' or '<command>' element."
        )

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": comp_id,
        "description": f"Native XML localfile instance '{comp_id}' compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": [],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": [
            {
                "op": "xml_managed_block",
                "root": "ossec_config",
                "section": "localfile",
                "block_id": comp_id,
                "state": "present",
                "xml_snippet": raw_xml,
            }
        ],
    }


def compile_native_wodle_xml(comp_id: str, xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: compile a multi-instance native `wodle/<name>.xml` into an xml_managed_block."""
    root, raw_xml = _read_and_check_managed_snippet(xml_path, "wodle", "wodle", allow_root_attrs=True)
    unknown_attrs = sorted(set(root.attrib.keys()) - {"name"})
    if unknown_attrs:
        raise ValueError(
            f"Unsupported attribute(s) {unknown_attrs} on '<wodle>' in '{xml_path}' (only 'name' is permitted)."
        )
    wname = str(root.attrib.get("name") or "").strip()
    if not wname:
        raise ValueError(f"Native wodle configuration '{xml_path}' requires a non-empty 'name' attribute on '<wodle>'.")
    low_name = wname.lower()
    if low_name in BANNED_WODLE_NAMES:
        raise ValueError(
            f"Banned Wazuh 4.x wodle name='{wname}' is forbidden in Wazuh 5.0 native '{xml_path}'."
        )
    if low_name in FORBIDDEN_WODLE_NAMES:
        raise ValueError(
            f"Ownership policy violation in native '{xml_path}': wodle name='{wname}' is stock/Manager-owned "
            f"and must not be duplicated via local wodle instances."
        )
    if not list(root):
        raise ValueError(f"Native wodle configuration '{xml_path}' must contain configuration child elements.")

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": comp_id,
        "description": f"Native XML wodle instance '{comp_id}' compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": [],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": [
            {
                "op": "xml_managed_block",
                "root": "ossec_config",
                "section": "wodle",
                "block_id": comp_id,
                "state": "present",
                "xml_snippet": raw_xml,
            }
        ],
    }


def compile_native_socket_xml(comp_id: str, xml_path: str, host_ctx: dict) -> dict:
    """Thin adapter: compile a multi-instance native `socket/<name>.xml` into an xml_managed_block."""
    root, raw_xml = _read_and_check_managed_snippet(xml_path, "socket", "socket", allow_root_attrs=False)
    children = list(root)
    if not children:
        raise ValueError(f"Native socket configuration '{xml_path}' must contain '<name>' and '<location>'.")
    seen: set[str] = set()
    for child in children:
        tag = child.tag
        if tag not in ALLOWED_SOCKET_CHILDREN:
            raise ValueError(
                f"Unsupported element '<{tag}>' inside native socket configuration '{xml_path}' "
                f"(allowed: {sorted(ALLOWED_SOCKET_CHILDREN)})."
            )
        if tag in seen:
            raise ValueError(f"Duplicate '<{tag}>' element in native socket configuration '{xml_path}'.")
        seen.add(tag)
        val = _require_scalar_text(child, xml_path)
        if tag == "mode" and val.lower() not in ALLOWED_SOCKET_MODES:
            raise ValueError(
                f"Invalid '<mode>' value '{val}' in native socket configuration '{xml_path}' "
                f"(allowed: {sorted(ALLOWED_SOCKET_MODES)})."
            )
    if "name" not in seen or "location" not in seen:
        raise ValueError(
            f"Native socket configuration '{xml_path}' requires both '<name>' and '<location>' elements."
        )

    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    return {
        "api_version": "soc5.config/v1",
        "id": comp_id,
        "description": f"Native XML socket instance '{comp_id}' compiled from {os.path.basename(xml_path)}",
        "domain": "wazuh_local_config",
        "enabled_by_default": False,
        "restart_required": True,
        "validation_profile": "wazuh_agent_xml",
        "dependencies": [],
        "conflicts": [],
        "target": {
            "path": f"{base_dir}/etc/ossec.conf",
            "format": "xml",
            "create_if_missing": False,
        },
        "operations": [
            {
                "op": "xml_managed_block",
                "root": "ossec_config",
                "section": "socket",
                "block_id": comp_id,
                "state": "present",
                "xml_snippet": raw_xml,
            }
        ],
    }


def compile_native_removal_unit(comp_id: str, host_ctx: dict) -> dict:
    """Compile an explicit, ownership-safe removal unit for a permitted opt-in native component."""
    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")
    multi = parse_multi_instance_id(comp_id)
    if multi is not None:
        section, _ = multi
        return {
            "api_version": "soc5.config/v1",
            "id": f"remove-{comp_id}",
            "description": f"Explicit ownership-safe removal of SOC5-managed <{section}> block '{comp_id}'",
            "domain": "wazuh_local_config",
            "enabled_by_default": False,
            "restart_required": True,
            "validation_profile": "wazuh_agent_xml",
            "dependencies": [],
            "conflicts": [comp_id],
            "target": {
                "path": f"{base_dir}/etc/ossec.conf",
                "format": "xml",
                "create_if_missing": False,
            },
            "operations": [
                {
                    "op": "xml_managed_block",
                    "root": "ossec_config",
                    "section": section,
                    "block_id": comp_id,
                    "state": "absent",
                }
            ],
        }
    if comp_id in DEFERRED_REMOVAL_REASONS:
        raise ValueError(DEFERRED_REMOVAL_REASONS[comp_id])
    if comp_id not in REMOVABLE_NATIVE_COMPONENTS:
        raise ValueError(
            f"Explicit removal of configuration component '{comp_id}' is not permitted "
            f"(allowed removable components: {sorted(REMOVABLE_NATIVE_COMPONENTS)} plus multi-instance <localfile|wodle|socket>/<name>)."
        )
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
    """Dispatch a resolved native .xml/.conf file to the thin Controller-side adapter."""
    multi = parse_multi_instance_id(comp_id)
    if multi is not None and fmt == "native_xml":
        section, _ = multi
        if section == "localfile":
            return compile_native_localfile_xml(comp_id, file_path, host_ctx)
        if section == "wodle":
            return compile_native_wodle_xml(comp_id, file_path, host_ctx)
        if section == "socket":
            return compile_native_socket_xml(comp_id, file_path, host_ctx)
    if comp_id == "logging" and fmt == "native_xml":
        return compile_native_logging_xml(file_path, host_ctx)
    if comp_id == "internal-options" and fmt == "native_conf":
        return compile_native_internal_options_conf(file_path, host_ctx)
    if comp_id == "active-response" and fmt == "native_xml":
        return compile_native_active_response_xml(file_path, host_ctx)
    if comp_id == "labels" and fmt == "native_xml":
        return compile_native_labels_xml(file_path, host_ctx)
    if comp_id == "agent-local-flags" and fmt == "native_xml":
        return compile_native_agent_local_flags_xml(file_path, host_ctx)
    if comp_id == "agent-upgrade" and fmt == "native_xml":
        return compile_native_agent_upgrade_xml(file_path, host_ctx)
    raise ValueError(
        f"Unsupported native configuration '{comp_id}' ({os.path.basename(file_path)}): "
        f"supported native components are {sorted(SUPPORTED_NATIVE_COMPONENTS)} "
        f"and multi-instance <{'|'.join(sorted(MULTI_INSTANCE_SECTIONS))}>/<name>."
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
    raw_exclude = {str(s).strip() for s in (req.get("exclude") or []) if str(s).strip()}
    exclude = set(raw_exclude)
    for ex_id in raw_exclude:
        if ex_id in NATIVE_TO_LEGACY_ALIAS:
            exclude.add(NATIVE_TO_LEGACY_ALIAS[ex_id])
        if ex_id in LEGACY_TO_NATIVE_ALIAS:
            exclude.add(LEGACY_TO_NATIVE_ALIAS[ex_id])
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
        for nat_uid in DEFAULT_NATIVE_BASELINE:
            leg_alias = NATIVE_TO_LEGACY_ALIAS.get(nat_uid)
            if nat_uid in exclude or nat_uid in selected_ids or (leg_alias and leg_alias in selected_ids):
                continue
            if resolve_native_source(catalog_dir, nat_uid, host_ctx, group_override) is not None:
                selected_ids.append(nat_uid)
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
        if uid in overrides and overrides.get(uid) and uid not in raw_units:
            raise ValueError(
                f"Unsupported soc5_config_overrides for native component '{uid}': "
                f"override native components via files under configurations/{{hosts,groups,<os>}}/{uid}.{{xml,conf}} "
                f"(or select the legacy YAML unit ID during migration)."
            )
        native_hit = resolve_native_source(catalog_dir, uid, host_ctx, group_override)
        has_legacy_override = uid in compiled_catalog and bool(overrides.get(uid))
        if native_hit is not None:
            tier_name, file_path, fmt = native_hit
            if has_legacy_override:
                if tier_name == "common":
                    # Preserve full backward compatibility for shared-ID legacy callers (e.g. agent-local-flags)
                    # passing soc5_config_overrides when no explicit host/group/os native override exists.
                    final_selected_ids.append(uid)
                    continue
                raise ValueError(
                    f"Conflicting configuration for '{uid}': both native override "
                    f"'{os.path.relpath(file_path, catalog_dir)}' and legacy soc5_config_overrides['{uid}'] are set."
                )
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
