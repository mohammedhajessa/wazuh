#!/usr/bin/env python3
"""SOC5-ANSIBLE — Scoped, Comment-Preserving Wazuh 5.0.0 Local Configuration Manager.

Strictly honors docs/CONFIGURATION-OWNERSHIP.md:
- Never overwrites /var/ossec/etc/ossec.conf wholesale.
- Preserves XML comments, formatting, unmanaged settings, and multiple sibling
  <ossec_config> blocks.
- Never touches Manager-owned sections (<syscheck>, <wodle name="syscollector">,
  <sca>, <rootcheck>, <localfile>, <agent><batch>, <agent-info>, <anti_tampering>),
  enrollment settings (<agent><manager>, <agent><ssl>, <agent><enrollment>), or
  the 4 enrollment identity files.
- Migrates legacy WPK CA settings (<ca_verification>, <ca_store>) from
  <active-response> into <agent-upgrade><ca_verification> when present.
- Enforces local_internal_options.conf security locks (remote_commands=0,
  unmask_credentials=0) inside a delimited SOC5 block while preserving comments
  and unmanaged troubleshooting keys.
- Validates candidate ossec.conf across all 5 Wazuh 5.0.0 daemons using
  `-c <staged> -t` BEFORE any live file is modified.
- Supports --check, unified diffs, atomic os.replace() preserving uid/gid/mode,
  timestamped backups, and --rollback.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import difflib
import grp
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

DAEMONS = (
    "wazuh-agentd",
    "wazuh-execd",
    "wazuh-logcollector",
    "wazuh-modulesd",
    "wazuh-syscheckd",
)

DEF_WPK_CA_STORE = "etc/wpk_root.pem"

# Manager-owned or banned 4.x top-level sections Ansible MUST NEVER modify
FORBIDDEN_SECTIONS = frozenset({
    "syscheck",
    "wodle",
    "sca",
    "rootcheck",
    "localfile",
    "socket",
    "anti_tampering",
    "agent-info",
    "client",
    "client_buffer",
})

# Allowed local-only child elements inside <agent> (strictly excludes manager, ssl, enrollment, batch)
ALLOWED_AGENT_SCALAR_CHILDREN = frozenset({
    "config-profile",
    "notify_time",
    "auto_restart",
})

ALLOWED_AGENT_BLOCK_CHILDREN = frozenset({
    "stats_report",
    "config_report",
})

FORBIDDEN_AGENT_CHILDREN = frozenset({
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

BANNED_4X_PATTERNS = (
    (r"<\s*client\b", "<client> (replaced by <agent> in 5.0)"),
    (r"<\s*client_buffer\b", "<client_buffer> (replaced by <agent><batch> in 5.0)"),
    (r"<\s*disable-active-response\b", "<disable-active-response> (ignored on Linux in 5.0)"),
    (r"<\s*notification_wait_start\b", "<notification_wait_start> (deprecated in 5.0)"),
    (r"<\s*notification_wait_max\b", "<notification_wait_max> (deprecated in 5.0)"),
    (r"<\s*notification_wait_factor\b", "<notification_wait_factor> (deprecated in 5.0)"),
    (r'name\s*=\s*["\']cis-cat["\']', "wodle cis-cat (removed in 5.0)"),
    (r'name\s*=\s*["\']open-scap["\']', "wodle open-scap (removed in 5.0)"),
    (r'name\s*=\s*["\']osquery["\']', "wodle osquery (removed in 5.0)"),
)

VALID_LOG_FORMATS = frozenset({"plain", "json", "plain,json"})
VALID_YES_NO = frozenset({"yes", "no"})

LOCKED_INTERNAL_OPTION_VALUES = {
    "wazuh_modules.unmask_credentials": "0",
}

SECURITY_LOCKED_REMOTE_COMMAND_KEYS = frozenset({
    "sca.remote_commands",
    "wazuh_command.remote_commands",
    "logcollector.remote_commands",
})

INTERNAL_OPTION_KEY_RE = re.compile(r"^[a-zA-Z0-9_]+\.[a-zA-Z0-9_]+$")

SOC5_BLOCK_BEGIN = "# BEGIN SOC5 MANAGED LOCAL INTERNAL OPTIONS"
SOC5_BLOCK_END = "# END SOC5 MANAGED LOCAL INTERNAL OPTIONS"

XML_TOKEN_RE = re.compile(
    r"(?P<comment><!--.*?-->)"
    r"|(?P<cdata><!\[CDATA\[.*?\]\]>)"
    r"|(?P<pi><\?.*?\?>)"
    r"|(?P<doctype><!DOCTYPE\b[^>]*>)"
    r"|(?P<close></(?P<close_name>[A-Za-z_][\w.:-]*)\s*>)"
    r"|(?P<open><(?P<open_name>[A-Za-z_][\w.:-]*)(?P<attrs>(?:\s+[^<>\"']*(?:\"[^\"]*\"|'[^']*')?)*?)\s*(?P<self>/)?>)",
    re.S,
)


def fail_json(message: str, details: dict | None = None) -> int:
    payload = {"ok": False, "error": message}
    if details:
        payload["details"] = details
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    return 1


def run_cmd(argv: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"Binary not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(argv)}"


def strip_xml_comments(xml_text: str) -> str:
    return re.sub(r"<!--.*?-->", "", xml_text, flags=re.S)


def parse_xml_blocks(xml_text: str) -> list[ET.Element]:
    cleaned = strip_xml_comments(xml_text).strip()
    if not cleaned:
        raise ValueError("ossec.conf is empty.")
    wrapped = f"<soc5_root>{cleaned}</soc5_root>"
    root = ET.fromstring(wrapped)
    return list(root)


class XmlSpanNode:
    """Exact byte/character span of a real (non-commented) XML element in raw text."""

    __slots__ = ("tag", "start", "end", "inner_start", "inner_end", "self_closing", "children", "parent")

    def __init__(
        self,
        tag: str,
        start: int,
        end: int,
        inner_start: int,
        inner_end: int,
        self_closing: bool = False,
        parent: "XmlSpanNode | None" = None,
    ):
        self.tag = tag
        self.start = start
        self.end = end
        self.inner_start = inner_start
        self.inner_end = inner_end
        self.self_closing = self_closing
        self.children: list[XmlSpanNode] = []
        self.parent = parent

    def find_children(self, tag: str) -> list["XmlSpanNode"]:
        return [c for c in self.children if c.tag == tag]

    def text_slice(self, src: str) -> str:
        return src[self.inner_start:self.inner_end]


def scan_xml_spans(xml_text: str) -> list[XmlSpanNode]:
    """Scan raw XML text into a span tree while strictly ignoring XML comments."""
    roots: list[XmlSpanNode] = []
    stack: list[XmlSpanNode] = []

    for m in XML_TOKEN_RE.finditer(xml_text):
        if m.group("comment") or m.group("cdata") or m.group("pi") or m.group("doctype"):
            continue
        if m.group("open"):
            tag = m.group("open_name")
            self_closing = bool(m.group("self"))
            parent = stack[-1] if stack else None
            node = XmlSpanNode(
                tag=tag,
                start=m.start(),
                end=m.end(),
                inner_start=m.end(),
                inner_end=m.end(),
                self_closing=self_closing,
                parent=parent,
            )
            if parent is not None:
                parent.children.append(node)
            else:
                roots.append(node)
            if not self_closing:
                stack.append(node)
        elif m.group("close"):
            close_tag = m.group("close_name")
            if not stack or stack[-1].tag != close_tag:
                raise ValueError(f"Mismatched closing tag </{close_tag}> at offset {m.start()}.")
            node = stack.pop()
            node.inner_end = m.start()
            node.end = m.end()

    if stack:
        unclosed = ", ".join(f"<{n.tag}>" for n in stack)
        raise ValueError(f"Unclosed XML element(s): {unclosed}.")

    return roots


def line_indent_at(text: str, offset: int) -> str:
    line_start = text.rfind("\n", 0, offset) + 1
    prefix = text[line_start:offset]
    m = re.match(r"^[ \t]*", prefix)
    return m.group(0) if m else ""


def full_line_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Expand a span to include its own indentation and trailing newline if it occupies whole lines."""
    line_start = text.rfind("\n", 0, start) + 1
    before = text[line_start:start]
    if before.strip() == "":
        new_start = line_start
    else:
        new_start = start

    line_end = text.find("\n", end)
    if line_end == -1:
        after = text[end:]
        new_end = len(text) if after.strip() == "" else end
    else:
        after = text[end:line_end]
        new_end = (line_end + 1) if after.strip() == "" else end
    return new_start, new_end


def apply_span_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    """Apply non-overlapping (start, end, replacement) edits from right to left."""
    if not edits:
        return text
    ordered = sorted(edits, key=lambda e: (e[0], e[1]), reverse=True)
    # Guard against overlapping edits
    for i in range(len(ordered) - 1):
        later_start = ordered[i][0]
        earlier_end = ordered[i + 1][1]
        if earlier_end > later_start:
            raise ValueError(f"Internal error: overlapping XML edits ({earlier_end} > {later_start}).")
    out = text
    for start, end, repl in ordered:
        out = out[:start] + repl + out[end:]
    return out


def extract_protected_fingerprint(xml_text: str) -> list[str]:
    """Capture normalized Manager-owned sections + <agent> manager/ssl/enrollment/batch to prove untouched."""
    blocks = parse_xml_blocks(xml_text)
    sig: list[str] = []
    for blk in blocks:
        for child in blk:
            if child.tag in FORBIDDEN_SECTIONS:
                sig.append(f"section:{child.tag}:{ET.tostring(child, encoding='unicode').strip()}")
        for agent in blk.iter("agent"):
            for protected in ("manager", "ssl", "enrollment", "batch"):
                for el in agent.findall(protected):
                    sig.append(f"agent:{protected}:{ET.tostring(el, encoding='unicode').strip()}")
    return sig


def normalize_yes_no(val: object, field_name: str) -> str:
    if isinstance(val, bool):
        return "yes" if val else "no"
    s = str(val).strip().lower()
    if s in ("yes", "true", "1"):
        return "yes"
    if s in ("no", "false", "0"):
        return "no"
    raise ValueError(f"Invalid boolean/yes-no value for '{field_name}': '{val}'.")


def render_tag_block(tag: str, lines: list[str], indent: str) -> str:
    child_indent = indent + "  "
    body = "\n".join(f"{child_indent}{line}" for line in lines)
    return f"{indent}<{tag}>\n{body}\n{indent}</{tag}>\n"


def upsert_scalar_child_in_block(
    xml_text: str,
    parent_node: XmlSpanNode,
    tag: str,
    value: str,
) -> tuple[str, bool]:
    """Surgically update or insert <tag>value</tag> inside parent_node while preserving comments."""
    escaped = xml_escape(value)
    matches = parent_node.find_children(tag)
    if matches:
        edits: list[tuple[int, int, str]] = []
        changed = False
        # Update last occurrence, remove any duplicate earlier occurrences
        for dup in matches[:-1]:
            s, e = full_line_span(xml_text, dup.start, dup.end)
            edits.append((s, e, ""))
            changed = True
        target = matches[-1]
        current_val = strip_xml_comments(target.text_slice(xml_text)).strip()
        if target.self_closing or current_val != value:
            edits.append((target.start, target.end, f"<{tag}>{escaped}</{tag}>"))
            changed = True
        return apply_span_edits(xml_text, edits), changed

    parent_indent = line_indent_at(xml_text, parent_node.start)
    child_indent = parent_indent + "  "
    if parent_node.self_closing:
        replacement = f"<{parent_node.tag}>\n{child_indent}<{tag}>{escaped}</{tag}>\n{parent_indent}</{parent_node.tag}>"
        return apply_span_edits(xml_text, [(parent_node.start, parent_node.end, replacement)]), True

    insert_at = parent_node.inner_end
    line_start = xml_text.rfind("\n", 0, insert_at) + 1
    if xml_text[line_start:insert_at].strip() == "":
        insert_at = line_start
        prefix = ""
    else:
        prefix = "\n"
    snippet = f"{prefix}{child_indent}<{tag}>{escaped}</{tag}>\n"
    return apply_span_edits(xml_text, [(insert_at, insert_at, snippet)]), True


def remove_children_in_block(
    xml_text: str,
    parent_node: XmlSpanNode,
    tags: set[str],
) -> tuple[str, bool]:
    edits: list[tuple[int, int, str]] = []
    for child in parent_node.children:
        if child.tag in tags:
            s, e = full_line_span(xml_text, child.start, child.end)
            edits.append((s, e, ""))
    if not edits:
        return xml_text, False
    return apply_span_edits(xml_text, edits), True


def insert_section_into_last_ossec_config(xml_text: str, section_xml: str) -> str:
    roots = [n for n in scan_xml_spans(xml_text) if n.tag == "ossec_config"]
    if not roots:
        raise ValueError("No <ossec_config> root element found in ossec.conf.")
    target = roots[-1]
    if target.self_closing:
        replacement = f"<ossec_config>\n\n{section_xml}</ossec_config>"
        return apply_span_edits(xml_text, [(target.start, target.end, replacement)])
    insert_at = target.inner_end
    line_start = xml_text.rfind("\n", 0, insert_at) + 1
    if xml_text[line_start:insert_at].strip() == "":
        insert_at = line_start
        prefix = "\n" if insert_at > 0 and not xml_text[:insert_at].endswith("\n\n") else ""
    else:
        prefix = "\n\n"
    return apply_span_edits(xml_text, [(insert_at, insert_at, f"{prefix}{section_xml}")])


def validate_ossec_config_request(ossec_cfg: dict) -> None:
    """Fail fast if caller attempts to manage any Manager-owned or forbidden section."""
    allowed_top_keys = {"active_response", "agent_upgrade", "logging", "labels", "agent_local"}
    unknown = set(ossec_cfg.keys()) - allowed_top_keys
    if unknown:
        raise ValueError(
            f"Forbidden or unsupported ossec.conf local config key(s): {sorted(unknown)}. "
            f"Allowed keys: {sorted(allowed_top_keys)}."
        )

    agent_local = ossec_cfg.get("agent_local") or {}
    if not isinstance(agent_local, dict):
        raise ValueError("agent_local must be a mapping.")
    for k in agent_local.keys():
        if k in FORBIDDEN_AGENT_CHILDREN:
            raise ValueError(f"Refusing to modify protected/forbidden <agent><{k}> element.")
        if k not in ALLOWED_AGENT_SCALAR_CHILDREN and k not in ALLOWED_AGENT_BLOCK_CHILDREN:
            raise ValueError(
                f"Unsupported <agent> local key '{k}'. Allowed: "
                f"{sorted(ALLOWED_AGENT_SCALAR_CHILDREN | ALLOWED_AGENT_BLOCK_CHILDREN)}."
            )


def render_updated_ossec_conf(original_text: str, ossec_cfg: dict) -> tuple[str, list[str]]:
    """Apply scoped, comment-preserving edits across sibling <ossec_config> blocks."""
    validate_ossec_config_request(ossec_cfg)
    # Verify input XML is structurally valid before editing
    parse_xml_blocks(original_text)
    initial_roots = [n for n in scan_xml_spans(original_text) if n.tag == "ossec_config"]
    if not initial_roots:
        raise ValueError("ossec.conf contains no <ossec_config> blocks.")

    text = original_text
    notes: list[str] = []

    # 1. Inspect legacy WPK CA settings inside <active-response> across ALL sibling <ossec_config> blocks
    legacy_ca_stores: list[str] = []
    legacy_ca_verification_found = False
    for root in initial_roots:
        for ar in root.find_children("active-response"):
            for cs in ar.find_children("ca_store"):
                val = strip_xml_comments(cs.text_slice(text)).strip()
                if val and val not in legacy_ca_stores:
                    legacy_ca_stores.append(val)
            if ar.find_children("ca_verification"):
                legacy_ca_verification_found = True

    # 2. Manage <active-response> (default: disabled=yes, migrate/strip legacy ca_store & ca_verification)
    ar_cfg = ossec_cfg.get("active_response") or {}
    ar_state = str(ar_cfg.get("state", "present")).strip().lower()
    if ar_state not in ("present", "unmanaged"):
        raise ValueError(f"Invalid active_response.state '{ar_state}' (expected 'present' or 'unmanaged').")

    migrate_legacy_ca = bool(ar_cfg.get("migrate_legacy_wpk_ca", True))
    if ar_state == "present":
        ar_disabled = normalize_yes_no(ar_cfg.get("disabled", True), "active_response.disabled")
        ar_repeated = ar_cfg.get("repeated_offenders", None)
        ar_remove_repeated = bool(ar_cfg.get("remove_repeated_offenders", False))

        # Re-scan fresh spans
        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        ar_nodes = [ar for r in roots for ar in r.find_children("active-response")]

        if ar_nodes:
            # Edit from right to left so offsets stay valid across multiple sibling <ossec_config> blocks
            for idx in range(len(ar_nodes) - 1, -1, -1):
                roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
                ar_node = [ar for r in roots for ar in r.find_children("active-response")][idx]

                if migrate_legacy_ca:
                    text, removed_legacy = remove_children_in_block(text, ar_node, {"ca_store", "ca_verification"})
                    if removed_legacy and "migrated_legacy_wpk_ca_from_active_response" not in notes:
                        notes.append("migrated_legacy_wpk_ca_from_active_response")
                    roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
                    ar_node = [ar for r in roots for ar in r.find_children("active-response")][idx]

                text, _ = upsert_scalar_child_in_block(text, ar_node, "disabled", ar_disabled)

                if ar_remove_repeated:
                    roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
                    ar_node = [ar for r in roots for ar in r.find_children("active-response")][idx]
                    text, _ = remove_children_in_block(text, ar_node, {"repeated_offenders"})
                elif ar_repeated is not None and str(ar_repeated).strip() != "":
                    roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
                    ar_node = [ar for r in roots for ar in r.find_children("active-response")][idx]
                    text, _ = upsert_scalar_child_in_block(text, ar_node, "repeated_offenders", str(ar_repeated).strip())
        else:
            lines = [f"<disabled>{ar_disabled}</disabled>"]
            if ar_repeated is not None and str(ar_repeated).strip() != "" and not ar_remove_repeated:
                lines.append(f"<repeated_offenders>{xml_escape(str(ar_repeated).strip())}</repeated_offenders>")
            section_xml = render_tag_block("active-response", lines, indent="  ")
            text = insert_section_into_last_ossec_config(text, section_xml)

    # 3. Manage <agent-upgrade> (default: enabled=yes, ca_verification.enabled=yes, preserve/migrate ca_store)
    au_cfg = ossec_cfg.get("agent_upgrade") or {}
    au_state = str(au_cfg.get("state", "present")).strip().lower()
    if au_state not in ("present", "unmanaged"):
        raise ValueError(f"Invalid agent_upgrade.state '{au_state}' (expected 'present' or 'unmanaged').")

    if au_state == "present":
        au_enabled = normalize_yes_no(au_cfg.get("enabled", True), "agent_upgrade.enabled")
        ca_verify_enabled = normalize_yes_no(
            au_cfg.get("ca_verification_enabled", True),
            "agent_upgrade.ca_verification_enabled",
        )
        explicit_stores = [str(s).strip() for s in (au_cfg.get("ca_stores") or []) if str(s).strip()]

        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        au_nodes = [au for r in roots for au in r.find_children("agent-upgrade")]

        existing_au_stores: list[str] = []
        if au_nodes:
            for au_node in au_nodes:
                for cv in au_node.find_children("ca_verification"):
                    for cs in cv.find_children("ca_store"):
                        val = strip_xml_comments(cs.text_slice(text)).strip()
                        if val and val not in existing_au_stores:
                            existing_au_stores.append(val)

        if explicit_stores:
            effective_stores = explicit_stores
        else:
            merged_stores: list[str] = list(existing_au_stores)
            for ls in legacy_ca_stores:
                if ls not in merged_stores:
                    merged_stores.append(ls)
            effective_stores = merged_stores if merged_stores else [DEF_WPK_CA_STORE]

        if legacy_ca_stores or legacy_ca_verification_found:
            if "wpk_ca_configured_in_agent_upgrade" not in notes:
                notes.append("wpk_ca_configured_in_agent_upgrade")

        def render_ca_verification_block(indent: str) -> str:
            inner = [f"<enabled>{ca_verify_enabled}</enabled>"]
            if ca_verify_enabled == "yes":
                for store in effective_stores:
                    inner.append(f"<ca_store>{xml_escape(store)}</ca_store>")
            return render_tag_block("ca_verification", inner, indent=indent)

        if au_nodes:
            # Edit last <agent-upgrade> block in place (preserving comments inside it); strip deprecated 4.x wait tags
            roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
            au_node = [au for r in roots for au in r.find_children("agent-upgrade")][-1]
            text, _ = remove_children_in_block(
                text,
                au_node,
                {"notification_wait_start", "notification_wait_max", "notification_wait_factor"},
            )
            roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
            au_node = [au for r in roots for au in r.find_children("agent-upgrade")][-1]
            text, _ = upsert_scalar_child_in_block(text, au_node, "enabled", au_enabled)

            roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
            au_node = [au for r in roots for au in r.find_children("agent-upgrade")][-1]
            au_indent = line_indent_at(text, au_node.start)
            cv_indent = au_indent + "  "
            cv_nodes = au_node.find_children("ca_verification")
            rendered_cv = render_ca_verification_block(cv_indent)

            if cv_nodes:
                # Compare semantic content to preserve exact formatting when already compliant
                existing_cv = cv_nodes[-1]
                existing_cv_enabled_nodes = existing_cv.find_children("enabled")
                existing_cv_enabled = (
                    strip_xml_comments(existing_cv_enabled_nodes[-1].text_slice(text)).strip().lower()
                    if existing_cv_enabled_nodes
                    else ""
                )
                existing_cv_stores = [
                    strip_xml_comments(cs.text_slice(text)).strip()
                    for cs in existing_cv.find_children("ca_store")
                ]
                expected_stores_cmp = effective_stores if ca_verify_enabled == "yes" else []
                needs_cv_update = (
                    len(cv_nodes) > 1
                    or existing_cv_enabled != ca_verify_enabled
                    or existing_cv_stores != expected_stores_cmp
                )
                if needs_cv_update:
                    edits: list[tuple[int, int, str]] = []
                    for dup in cv_nodes[:-1]:
                        s, e = full_line_span(text, dup.start, dup.end)
                        edits.append((s, e, ""))
                    s, e = full_line_span(text, existing_cv.start, existing_cv.end)
                    edits.append((s, e, rendered_cv))
                    text = apply_span_edits(text, edits)
            else:
                insert_at = au_node.inner_end
                line_start = text.rfind("\n", 0, insert_at) + 1
                if text[line_start:insert_at].strip() == "":
                    insert_at = line_start
                    prefix = ""
                else:
                    prefix = "\n"
                text = apply_span_edits(text, [(insert_at, insert_at, f"{prefix}{rendered_cv}")])
        else:
            cv_lines = [f"<enabled>{ca_verify_enabled}</enabled>"]
            if ca_verify_enabled == "yes":
                for store in effective_stores:
                    cv_lines.append(f"<ca_store>{xml_escape(store)}</ca_store>")
            inner_cv = "\n".join(f"      {line}" for line in cv_lines)
            au_xml = (
                "  <agent-upgrade>\n"
                f"    <enabled>{au_enabled}</enabled>\n"
                "    <ca_verification>\n"
                f"{inner_cv}\n"
                "    </ca_verification>\n"
                "  </agent-upgrade>\n"
            )
            text = insert_section_into_last_ossec_config(text, au_xml)

    # 4. Opt-in <logging> (unmanaged by default)
    log_cfg = ossec_cfg.get("logging") or {}
    log_state = str(log_cfg.get("state", "unmanaged")).strip().lower()
    if log_state not in ("unmanaged", "present", "absent"):
        raise ValueError(f"Invalid logging.state '{log_state}'.")
    if log_state == "present":
        log_fmt = str(log_cfg.get("log_format", "plain")).strip()
        if log_fmt not in VALID_LOG_FORMATS:
            raise ValueError(f"Invalid logging.log_format '{log_fmt}' (allowed: {sorted(VALID_LOG_FORMATS)}).")
        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        log_nodes = [ln for r in roots for ln in r.find_children("logging")]
        if log_nodes:
            text, _ = upsert_scalar_child_in_block(text, log_nodes[-1], "log_format", log_fmt)
        else:
            section_xml = render_tag_block("logging", [f"<log_format>{log_fmt}</log_format>"], indent="  ")
            text = insert_section_into_last_ossec_config(text, section_xml)
    elif log_state == "absent":
        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        edits = []
        for r in roots:
            for ln in r.find_children("logging"):
                s, e = full_line_span(text, ln.start, ln.end)
                edits.append((s, e, ""))
        if edits:
            text = apply_span_edits(text, edits)

    # 5. Opt-in <labels> (unmanaged by default)
    labels_cfg = ossec_cfg.get("labels") or {}
    labels_state = str(labels_cfg.get("state", "unmanaged")).strip().lower()
    if labels_state not in ("unmanaged", "present", "absent"):
        raise ValueError(f"Invalid labels.state '{labels_state}'.")
    if labels_state == "present":
        items = labels_cfg.get("items") or []
        if not isinstance(items, list) or not items:
            raise ValueError("labels.items must be a non-empty list when labels.state is 'present'.")
        label_lines: list[str] = []
        for entry in items:
            if not isinstance(entry, dict) or not str(entry.get("key", "")).strip():
                raise ValueError("Each labels.items entry must define a non-empty 'key'.")
            key = xml_escape(str(entry["key"]).strip(), {'"': "&quot;"})
            val = xml_escape(str(entry.get("value", "")).strip())
            hidden_attr = ""
            if "hidden" in entry and entry["hidden"] is not None:
                h_val = normalize_yes_no(entry["hidden"], f"labels[{key}].hidden")
                hidden_attr = f' hidden="{h_val}"'
            label_lines.append(f'<label key="{key}"{hidden_attr}>{val}</label>')
        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        label_nodes = [lb for r in roots for lb in r.find_children("labels")]
        if label_nodes:
            target = label_nodes[-1]
            indent = line_indent_at(text, target.start)
            new_block = render_tag_block("labels", label_lines, indent=indent)
            edits = []
            for dup in label_nodes[:-1]:
                s, e = full_line_span(text, dup.start, dup.end)
                edits.append((s, e, ""))
            s, e = full_line_span(text, target.start, target.end)
            edits.append((s, e, new_block))
            text = apply_span_edits(text, edits)
        else:
            section_xml = render_tag_block("labels", label_lines, indent="  ")
            text = insert_section_into_last_ossec_config(text, section_xml)
    elif labels_state == "absent":
        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        edits = []
        for r in roots:
            for lb in r.find_children("labels"):
                s, e = full_line_span(text, lb.start, lb.end)
                edits.append((s, e, ""))
        if edits:
            text = apply_span_edits(text, edits)

    # 6. Opt-in <agent> local-only settings (unmanaged by default; strictly forbids manager/ssl/enrollment/batch)
    agent_local = ossec_cfg.get("agent_local") or {}
    if agent_local:
        roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
        agent_nodes = [ag for r in roots for ag in r.find_children("agent")]
        if not agent_nodes:
            raise ValueError("Cannot apply agent_local settings: no <agent> section found in ossec.conf.")
        # Pick the primary <agent> section (preferring the one that contains <manager>)
        primary_idx = len(agent_nodes) - 1
        for i, ag in enumerate(agent_nodes):
            if ag.find_children("manager"):
                primary_idx = i
                break

        for key, spec in sorted(agent_local.items()):
            roots = [n for n in scan_xml_spans(text) if n.tag == "ossec_config"]
            ag_node = [ag for r in roots for ag in r.find_children("agent")][primary_idx]

            if spec is None or (isinstance(spec, dict) and str(spec.get("state", "present")).strip().lower() == "absent"):
                text, _ = remove_children_in_block(text, ag_node, {key})
                continue

            if key in ALLOWED_AGENT_SCALAR_CHILDREN:
                raw_val = spec.get("value") if isinstance(spec, dict) else spec
                if key == "auto_restart":
                    val_str = normalize_yes_no(raw_val, "agent_local.auto_restart")
                elif key == "notify_time":
                    if not str(raw_val).strip().isdigit() or int(str(raw_val).strip()) <= 0:
                        raise ValueError(f"agent_local.notify_time must be a positive integer, got '{raw_val}'.")
                    val_str = str(raw_val).strip()
                else:
                    val_str = str(raw_val).strip()
                    if not val_str:
                        raise ValueError(f"agent_local.{key} cannot be empty.")
                text, _ = upsert_scalar_child_in_block(text, ag_node, key, val_str)
            elif key in ALLOWED_AGENT_BLOCK_CHILDREN:
                if not isinstance(spec, dict):
                    raise ValueError(f"agent_local.{key} must be a mapping (e.g., enabled/interval).")
                sub_lines: list[str] = []
                if "enabled" in spec and spec["enabled"] is not None:
                    sub_lines.append(f"<enabled>{normalize_yes_no(spec['enabled'], f'agent_local.{key}.enabled')}</enabled>")
                if "interval" in spec and spec["interval"] is not None and str(spec["interval"]).strip():
                    sub_lines.append(f"<interval>{xml_escape(str(spec['interval']).strip())}</interval>")
                if not sub_lines:
                    raise ValueError(f"agent_local.{key} requires 'enabled' and/or 'interval'.")

                ag_indent = line_indent_at(text, ag_node.start)
                blk_indent = ag_indent + "  "
                rendered = render_tag_block(key, sub_lines, indent=blk_indent)
                existing_sub = ag_node.find_children(key)
                if existing_sub:
                    edits = []
                    for dup in existing_sub[:-1]:
                        s, e = full_line_span(text, dup.start, dup.end)
                        edits.append((s, e, ""))
                    s, e = full_line_span(text, existing_sub[-1].start, existing_sub[-1].end)
                    edits.append((s, e, rendered))
                    text = apply_span_edits(text, edits)
                else:
                    insert_at = ag_node.inner_end
                    line_start = text.rfind("\n", 0, insert_at) + 1
                    if text[line_start:insert_at].strip() == "":
                        insert_at = line_start
                        prefix = ""
                    else:
                        prefix = "\n"
                    text = apply_span_edits(text, [(insert_at, insert_at, f"{prefix}{rendered}")])

    # Final structural & safety verification of candidate ossec.conf
    parse_xml_blocks(text)
    cleaned = strip_xml_comments(text)
    for pat, label in BANNED_4X_PATTERNS:
        if re.search(pat, cleaned):
            raise ValueError(f"Candidate ossec.conf contains banned Wazuh 4.x option: {label}.")
    if extract_protected_fingerprint(original_text) != extract_protected_fingerprint(text):
        raise ValueError("Safety violation: protected Manager-owned or <agent> enrollment/manager/ssl/batch elements changed.")

    return text, notes


def render_updated_local_internal_options(
    original_text: str | None,
    managed_options: dict[str, object],
    remove_options: list[str],
    enforce_security_locks: bool = True,
) -> str:
    """Manage SOC5 local_internal_options.conf block while preserving comments & unmanaged keys."""
    if not isinstance(managed_options, dict):
        raise ValueError("internal_options must be a mapping of key -> value.")

    effective: dict[str, str] = {}
    for raw_k, raw_v in managed_options.items():
        key = str(raw_k).strip()
        val = str(raw_v).strip()
        if not INTERNAL_OPTION_KEY_RE.match(key):
            raise ValueError(f"Invalid local_internal_options.conf key syntax: '{key}'.")
        if not val or "\n" in val or "\r" in val:
            raise ValueError(f"Invalid value for local_internal_options.conf key '{key}': '{val}'.")
        if key in LOCKED_INTERNAL_OPTION_VALUES and val != LOCKED_INTERNAL_OPTION_VALUES[key]:
            raise ValueError(
                f"Security policy violation: '{key}' is locked to '{LOCKED_INTERNAL_OPTION_VALUES[key]}', "
                f"refusing '{val}'."
            )
        if enforce_security_locks and key in SECURITY_LOCKED_REMOTE_COMMAND_KEYS and val != "0":
            raise ValueError(
                f"Security policy violation: '{key}' must be '0' while security locks are enforced, "
                f"refusing '{val}'."
            )
        effective[key] = val

    # Always enforce permanently locked credentials mask; enforce remote_commands=0 under security locks
    for locked_k, locked_v in LOCKED_INTERNAL_OPTION_VALUES.items():
        effective.setdefault(locked_k, locked_v)
    if enforce_security_locks:
        for rc_key in sorted(SECURITY_LOCKED_REMOTE_COMMAND_KEYS):
            effective.setdefault(rc_key, "0")

    remove_set: set[str] = set()
    for raw_k in remove_options or []:
        key = str(raw_k).strip()
        if not key:
            continue
        if not INTERNAL_OPTION_KEY_RE.match(key):
            raise ValueError(f"Invalid key in remove_internal_options: '{key}'.")
        if key in LOCKED_INTERNAL_OPTION_VALUES:
            raise ValueError(f"Refusing to remove permanently locked internal option '{key}'.")
        if enforce_security_locks and key in SECURITY_LOCKED_REMOTE_COMMAND_KEYS:
            raise ValueError(f"Refusing to remove security-locked internal option '{key}'.")
        effective.pop(key, None)
        remove_set.add(key)

    keys_to_strip_outside = set(effective.keys()) | remove_set

    preserved_lines: list[str] = []
    in_soc5_block = False
    for raw_line in (original_text or "").splitlines():
        stripped = raw_line.strip()
        if stripped == SOC5_BLOCK_BEGIN:
            in_soc5_block = True
            continue
        if stripped == SOC5_BLOCK_END:
            in_soc5_block = False
            continue
        if in_soc5_block:
            continue

        code_part = raw_line.split("#", 1)[0].strip()
        if code_part and "=" in code_part:
            k_part, v_part = code_part.split("=", 1)
            k_clean = k_part.strip()
            v_clean = v_part.strip()
            if k_clean in LOCKED_INTERNAL_OPTION_VALUES and v_clean != LOCKED_INTERNAL_OPTION_VALUES[k_clean]:
                # Remove unsafe unmanaged override; locked value will be written in SOC5 block
                continue
            if k_clean in keys_to_strip_outside:
                continue
        preserved_lines.append(raw_line)

    # Trim trailing blank lines before appending managed block cleanly
    while preserved_lines and preserved_lines[-1].strip() == "":
        preserved_lines.pop()

    if effective:
        block_lines = [SOC5_BLOCK_BEGIN]
        for k in sorted(effective.keys()):
            block_lines.append(f"{k}={effective[k]}")
        block_lines.append(SOC5_BLOCK_END)
        if preserved_lines:
            out_lines = preserved_lines + [""] + block_lines
        else:
            out_lines = block_lines
    else:
        out_lines = preserved_lines

    return ("\n".join(out_lines) + "\n") if out_lines else ""


def validate_staged_ossec_conf(base_dir: str, staged_ossec_path: str) -> tuple[bool, dict]:
    """Run all 5 Wazuh 5.0.0 daemons with `-c <staged_ossec.conf> -t` (read-only)."""
    passed: list[str] = []
    failed: dict[str, str] = {}
    for daemon in DAEMONS:
        bin_path = os.path.join(base_dir, "bin", daemon)
        if not os.path.isfile(bin_path):
            failed[daemon] = f"Binary not found: {bin_path}"
            continue
        rc, out, err = run_cmd([bin_path, "-c", staged_ossec_path, "-t"])
        if rc == 0:
            passed.append(daemon)
        else:
            lines = (err.strip() or out.strip() or f"exit {rc}").splitlines()
            failed[daemon] = lines[-1] if lines else f"exit {rc}"
    return (len(failed) == 0), {"passed_daemons": passed, "failed_daemons": failed}


def verify_staged_validator_capability(base_dir: str) -> dict:
    """Lab prerequisite check: prove `-c <staged> -t` accepts valid config AND rejects invalid config."""
    live_ossec = os.path.join(base_dir, "etc", "ossec.conf")
    if not os.path.isfile(live_ossec):
        return {"ok": False, "error": f"Live ossec.conf not found: {live_ossec}"}

    with open(live_ossec, "r", encoding="utf-8", errors="replace") as fh:
        live_text = fh.read()

    tmp_dir = tempfile.mkdtemp(prefix="soc5-staged-verify-")
    os.chmod(tmp_dir, 0o700)
    try:
        valid_path = os.path.join(tmp_dir, "valid_ossec.conf")
        invalid_path = os.path.join(tmp_dir, "invalid_ossec.conf")

        with open(valid_path, "w", encoding="utf-8") as fh:
            fh.write(live_text)
        os.chmod(valid_path, 0o640)

        # Deliberately malformed XML & unknown tag to verify daemons fail non-zero on invalid staged config
        with open(invalid_path, "w", encoding="utf-8") as fh:
            fh.write("<ossec_config>\n  <soc5_invalid_element>\n</ossec_config>\n")
        os.chmod(invalid_path, 0o640)

        valid_ok, valid_details = validate_staged_ossec_conf(base_dir, valid_path)
        invalid_ok, invalid_details = validate_staged_ossec_conf(base_dir, invalid_path)

        return {
            "ok": bool(valid_ok and (not invalid_ok)),
            "valid_staged_passed": valid_ok,
            "valid_details": valid_details,
            "invalid_staged_rejected": (not invalid_ok),
            "invalid_details": invalid_details,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def get_file_meta(path: str) -> dict:
    try:
        st = os.lstat(path)
        return {
            "exists": True,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": stat.S_IMODE(st.st_mode),
        }
    except OSError:
        return {"exists": False, "uid": None, "gid": None, "mode": None}


def resolve_default_wazuh_ownership(fallback_ref_path: str) -> tuple[int, int, int]:
    """Derive uid/gid/mode from ossec.conf (or root:wazuh 0640) for newly created files."""
    ref = get_file_meta(fallback_ref_path)
    if ref["exists"]:
        return int(ref["uid"]), int(ref["gid"]), int(ref["mode"])
    uid = os.geteuid()
    try:
        gid = grp.getgrnam("wazuh").gr_gid
    except KeyError:
        gid = os.getegid()
    return uid, gid, 0o640


def atomic_write_file(dest_path: str, content: str, uid: int, gid: int, mode: int) -> None:
    """Atomically write file in same directory with fsync + exact uid/gid/mode + os.replace."""
    parent = os.path.dirname(dest_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".soc5-tmp-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        try:
            os.chown(tmp_path, uid, gid)
        except PermissionError:
            # Non-root unit test environments cannot chown to another uid/gid
            pass
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def unified_diff_text(before: str, after: str, label: str) -> str:
    if before == after:
        return ""
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
        )
    )


def apply_or_check(cfg: dict, check_mode: bool) -> dict:
    base_dir = cfg["base_dir"]
    ossec_path = os.path.join(base_dir, "etc", "ossec.conf")
    lio_path = os.path.join(base_dir, "etc", "local_internal_options.conf")
    backup_root = cfg.get("backup_root") or os.path.join(base_dir, "backup", "soc5-local-config")

    ossec_st = get_file_meta(ossec_path)
    if not ossec_st["exists"]:
        raise FileNotFoundError(f"Required Wazuh config file not found: {ossec_path}")
    if os.path.islink(ossec_path):
        raise ValueError(f"Refusing to modify symlinked ossec.conf: {ossec_path}")
    if os.path.islink(lio_path):
        raise ValueError(f"Refusing to modify symlinked local_internal_options.conf: {lio_path}")

    with open(ossec_path, "r", encoding="utf-8", errors="replace") as fh:
        orig_ossec = fh.read()

    lio_st = get_file_meta(lio_path)
    orig_lio = ""
    if lio_st["exists"]:
        with open(lio_path, "r", encoding="utf-8", errors="replace") as fh:
            orig_lio = fh.read()

    ossec_cfg = cfg.get("ossec_config") or {}
    new_ossec, migration_notes = render_updated_ossec_conf(orig_ossec, ossec_cfg)

    new_lio = render_updated_local_internal_options(
        orig_lio if lio_st["exists"] else None,
        cfg.get("internal_options") or {},
        cfg.get("remove_internal_options") or [],
        enforce_security_locks=bool(cfg.get("enforce_security_locks", True)),
    )

    ossec_changed = new_ossec != orig_ossec
    lio_changed = (not lio_st["exists"] and bool(new_lio)) or (lio_st["exists"] and new_lio != orig_lio)
    any_changed = ossec_changed or lio_changed

    diffs = {
        "ossec.conf": unified_diff_text(orig_ossec, new_ossec, "etc/ossec.conf"),
        "local_internal_options.conf": unified_diff_text(orig_lio, new_lio, "etc/local_internal_options.conf"),
    }

    # Always run staged -c <staged> -t daemon validation before mutating live files or restarting
    staged_validation: dict = {"executed": False, "passed": True, "details": {}}
    if any_changed or bool(cfg.get("always_validate_staged", False)):
        tmp_dir = tempfile.mkdtemp(prefix="soc5-stage-")
        os.chmod(tmp_dir, 0o700)
        try:
            staged_ossec = os.path.join(tmp_dir, "ossec.conf")
            with open(staged_ossec, "w", encoding="utf-8") as fh:
                fh.write(new_ossec)
            os.chmod(staged_ossec, 0o640)
            ok_val, val_details = validate_staged_ossec_conf(base_dir, staged_ossec)
            staged_validation = {"executed": True, "passed": ok_val, "details": val_details}
            if not ok_val:
                return {
                    "ok": False,
                    "error": "Staged Wazuh 5.0.0 daemon -c <staged> -t validation failed; live config untouched.",
                    "changed": False,
                    "restart_required": False,
                    "staged_validation": staged_validation,
                    "diffs": diffs,
                }
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    changed_files: list[str] = []
    if ossec_changed:
        changed_files.append(ossec_path)
    if lio_changed:
        changed_files.append(lio_path)

    effective_lio: dict[str, str] = {}
    in_block = False
    for line in new_lio.splitlines():
        s = line.strip()
        if s == SOC5_BLOCK_BEGIN:
            in_block = True
            continue
        if s == SOC5_BLOCK_END:
            in_block = False
            continue
        if in_block and "=" in s and not s.startswith("#"):
            k, v = s.split("=", 1)
            effective_lio[k.strip()] = v.strip()

    if check_mode or not any_changed:
        return {
            "ok": True,
            "check_mode": check_mode,
            "changed": any_changed,
            "restart_required": any_changed,
            "changed_files": changed_files,
            "backup_dir": "",
            "migrations": migration_notes,
            "effective_internal_options": effective_lio,
            "staged_validation": staged_validation,
            "diffs": diffs,
        }

    # Create timestamped backup before mutating any live file
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = os.path.join(backup_root, f"{ts}-{os.getpid()}")
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    os.chmod(backup_dir, 0o700)

    manifest = {"created_utc": ts, "files": {}}
    for label, path, meta in (
        ("ossec.conf", ossec_path, ossec_st),
        ("local_internal_options.conf", lio_path, lio_st),
    ):
        entry = dict(meta)
        entry["path"] = path
        if meta["exists"]:
            bpath = os.path.join(backup_dir, label)
            shutil.copy2(path, bpath)
            entry["backup_file"] = bpath
        manifest["files"][label] = entry

    with open(os.path.join(backup_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)

    # Atomic replacement preserving original uid/gid/mode
    if ossec_changed:
        atomic_write_file(
            ossec_path,
            new_ossec,
            int(ossec_st["uid"]),
            int(ossec_st["gid"]),
            int(ossec_st["mode"]),
        )
    if lio_changed:
        if lio_st["exists"]:
            uid, gid, mode = int(lio_st["uid"]), int(lio_st["gid"]), int(lio_st["mode"])
        else:
            uid, gid, mode = resolve_default_wazuh_ownership(ossec_path)
        atomic_write_file(lio_path, new_lio, uid, gid, mode)

    return {
        "ok": True,
        "check_mode": False,
        "changed": True,
        "restart_required": True,
        "changed_files": changed_files,
        "backup_dir": backup_dir,
        "migrations": migration_notes,
        "effective_internal_options": effective_lio,
        "staged_validation": staged_validation,
        "diffs": diffs,
    }


def rollback_from_backup(backup_dir: str) -> dict:
    manifest_path = os.path.join(backup_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Rollback manifest not found: {manifest_path}")
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    restored: list[str] = []
    removed: list[str] = []
    for label, entry in (manifest.get("files") or {}).items():
        dest = entry["path"]
        if entry.get("exists"):
            bfile = entry["backup_file"]
            with open(bfile, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
            atomic_write_file(dest, content, int(entry["uid"]), int(entry["gid"]), int(entry["mode"]))
            restored.append(dest)
        else:
            if os.path.exists(dest):
                os.unlink(dest)
                removed.append(dest)

    return {"ok": True, "rolled_back": True, "backup_dir": backup_dir, "restored": restored, "removed": removed}


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Wazuh 5.0.0 scoped local configuration manager.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config-b64", help="Base64-encoded UTF-8 JSON config payload.")
    mode.add_argument("--config-json", help="JSON string config payload.")
    mode.add_argument("--verify-staged-validation", metavar="BASE_DIR", help="Verify all 5 daemons accept valid and reject invalid staged configs.")
    mode.add_argument("--rollback", metavar="BACKUP_DIR", help="Atomically restore files from a SOC5 backup directory.")
    parser.add_argument("--check", action="store_true", help="Dry-run mode: validate staged config and return diffs without writing.")
    args = parser.parse_args()

    try:
        if args.verify_staged_validation:
            res = verify_staged_validator_capability(args.verify_staged_validation)
            sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
            return 0 if res.get("ok") else 1

        if args.rollback:
            res = rollback_from_backup(args.rollback)
            sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
            return 0

        if args.config_b64:
            cfg = json.loads(base64.b64decode(args.config_b64).decode("utf-8"))
        else:
            cfg = json.loads(args.config_json)

        res = apply_or_check(cfg, check_mode=args.check)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        return fail_json(str(exc))


if __name__ == "__main__":
    sys.exit(main())
