#!/usr/bin/env python3
"""SOC5 Specialized Pre-Transform — Legacy WPK CA Migration for Wazuh 5.0.0.

Kept strictly separate from the generic soc5_config_engine, while participating in the
same transaction lock, backup manifest, staged validation, and verified rollback via the
engine's stdin/stdout pre-transform protocol.

Behavior:
- Scans all sibling <ossec_config> blocks (ignoring XML comments) for legacy WPK CA
  tags (<ca_store>, <ca_verification>) placed under <active-response>.
- Preserves any existing or migrated custom <ca_store> paths by migrating them into
  <agent-upgrade><ca_verification> (deduplicated, preserving order).
- Strips legacy <ca_store> and <ca_verification> tags from <active-response> while
  preserving comments, <disabled>, <repeated_offenders>, and all unrelated sections.
- No-op (changed=false) when no legacy WPK CA tags are present under <active-response>.
"""

from __future__ import annotations

import json
import re
import sys
from xml.sax.saxutils import escape as xml_escape

XML_TOKEN_RE = re.compile(
    r"(?P<comment><!--.*?-->)"
    r"|(?P<cdata><!\[CDATA\[.*?\]\]>)"
    r"|(?P<pi><\?.*?\?>)"
    r"|(?P<doctype><!DOCTYPE\b[^>]*>)"
    r"|(?P<close></(?P<close_name>[A-Za-z_][\w.:-]*)\s*>)"
    r"|(?P<open><(?P<open_name>[A-Za-z_][\w.:-]*)(?P<attrs>(?:\s+[^<>\"']*(?:\"[^\"]*\"|'[^']*')?)*?)\s*(?P<self>/)?>)",
    re.S,
)


def strip_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


class Node:
    __slots__ = ("tag", "start", "end", "inner_start", "inner_end", "self_closing", "children")

    def __init__(self, tag: str, start: int, end: int, inner_start: int, inner_end: int, self_closing: bool):
        self.tag = tag
        self.start = start
        self.end = end
        self.inner_start = inner_start
        self.inner_end = inner_end
        self.self_closing = self_closing
        self.children: list[Node] = []

    def find(self, tag: str) -> list["Node"]:
        return [c for c in self.children if c.tag == tag]


def scan_spans(text: str) -> list[Node]:
    roots: list[Node] = []
    stack: list[Node] = []
    for m in XML_TOKEN_RE.finditer(text):
        if m.group("comment") or m.group("cdata") or m.group("pi") or m.group("doctype"):
            continue
        if m.group("open"):
            node = Node(m.group("open_name"), m.start(), m.end(), m.end(), m.end(), bool(m.group("self")))
            (stack[-1].children if stack else roots).append(node)
            if not node.self_closing:
                stack.append(node)
        elif m.group("close"):
            name = m.group("close_name")
            if not stack or stack[-1].tag != name:
                raise ValueError(f"Mismatched closing tag </{name}>.")
            node = stack.pop()
            node.inner_end = m.start()
            node.end = m.end()
    if stack:
        raise ValueError("Unclosed XML tag(s).")
    return roots


def line_indent(text: str, offset: int) -> str:
    ls = text.rfind("\n", 0, offset) + 1
    m = re.match(r"^[ \t]*", text[ls:offset])
    return m.group(0) if m else ""


def full_line_span(text: str, start: int, end: int) -> tuple[int, int]:
    ls = text.rfind("\n", 0, start) + 1
    ns = ls if text[ls:start].strip() == "" else start
    le = text.find("\n", end)
    if le == -1:
        ne = len(text) if text[end:].strip() == "" else end
    else:
        ne = (le + 1) if text[end:le].strip() == "" else end
    return ns, ne


def apply_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return text
    out = text
    for s, e, repl in sorted(edits, key=lambda x: (x[0], x[1]), reverse=True):
        out = out[:s] + repl + out[e:]
    return out


def migrate_wpk_ca(xml_text: str) -> tuple[str, bool, list[str]]:
    roots = [n for n in scan_spans(xml_text) if n.tag == "ossec_config"]
    if not roots:
        raise ValueError("No <ossec_config> block found for WPK CA migration.")

    legacy_stores: list[str] = []
    legacy_ca_verify_val = ""
    remove_edits: list[tuple[int, int, str]] = []

    for r in roots:
        for ar in r.find("active-response"):
            for cs in ar.find("ca_store"):
                val = strip_comments(xml_text[cs.inner_start:cs.inner_end]).strip()
                if val and val not in legacy_stores:
                    legacy_stores.append(val)
                s, e = full_line_span(xml_text, cs.start, cs.end)
                remove_edits.append((s, e, ""))
            for cv in ar.find("ca_verification"):
                val = strip_comments(xml_text[cv.inner_start:cv.inner_end]).strip().lower()
                if val in ("yes", "no"):
                    legacy_ca_verify_val = val
                s, e = full_line_span(xml_text, cv.start, cv.end)
                remove_edits.append((s, e, ""))

    if not remove_edits:
        return xml_text, False, []

    text = apply_edits(xml_text, remove_edits)
    notes = ["migrated_legacy_wpk_ca_from_active_response"]

    # Collect existing <ca_store> entries already in <agent-upgrade><ca_verification>
    roots = [n for n in scan_spans(text) if n.tag == "ossec_config"]
    au_nodes = [au for r in roots for au in r.find("agent-upgrade")]

    existing_stores: list[str] = []
    for au in au_nodes:
        for cv in au.find("ca_verification"):
            for cs in cv.find("ca_store"):
                val = strip_comments(text[cs.inner_start:cs.inner_end]).strip()
                if val and val not in existing_stores:
                    existing_stores.append(val)

    stores_to_add = [s for s in legacy_stores if s not in existing_stores]
    verify_enabled = legacy_ca_verify_val or "yes"

    if au_nodes:
        au = au_nodes[-1]
        cv_nodes = au.find("ca_verification")
        if cv_nodes:
            if stores_to_add:
                cv = cv_nodes[-1]
                cv_indent = line_indent(text, cv.start)
                child_indent = cv_indent + "  "
                ins_lines = "".join(f"{child_indent}<ca_store>{xml_escape(s)}</ca_store>\n" for s in stores_to_add)
                ins_at = cv.inner_end
                ls = text.rfind("\n", 0, ins_at) + 1
                if text[ls:ins_at].strip() == "":
                    ins_at = ls
                    prefix = ""
                else:
                    prefix = "\n"
                text = apply_edits(text, [(ins_at, ins_at, f"{prefix}{ins_lines}")])
                notes.append("preserved_migrated_wpk_ca_stores")
        else:
            au_indent = line_indent(text, au.start)
            cv_indent = au_indent + "  "
            ch_indent = cv_indent + "  "
            lines = [f"{cv_indent}<ca_verification>", f"{ch_indent}<enabled>{verify_enabled}</enabled>"]
            for s in legacy_stores:
                lines.append(f"{ch_indent}<ca_store>{xml_escape(s)}</ca_store>")
            lines.append(f"{cv_indent}</ca_verification>")
            snippet = "\n".join(lines) + "\n"
            ins_at = au.inner_end
            ls = text.rfind("\n", 0, ins_at) + 1
            if text[ls:ins_at].strip() == "":
                ins_at = ls
                prefix = ""
            else:
                prefix = "\n"
            text = apply_edits(text, [(ins_at, ins_at, f"{prefix}{snippet}")])
            notes.append("preserved_migrated_wpk_ca_stores")
    else:
        # Insert minimal <agent-upgrade><ca_verification> block in last <ossec_config>
        target_root = roots[-1]
        cv_lines = [f"      <enabled>{verify_enabled}</enabled>"]
        for s in legacy_stores:
            cv_lines.append(f"      <ca_store>{xml_escape(s)}</ca_store>")
        au_xml = (
            "  <agent-upgrade>\n"
            "    <enabled>yes</enabled>\n"
            "    <ca_verification>\n"
            + "\n".join(cv_lines)
            + "\n    </ca_verification>\n"
            "  </agent-upgrade>\n"
        )
        ins_at = target_root.inner_end
        ls = text.rfind("\n", 0, ins_at) + 1
        if text[ls:ins_at].strip() == "":
            ins_at = ls
            prefix = "\n" if ins_at > 0 and not text[:ins_at].endswith("\n\n") else ""
        else:
            prefix = "\n\n"
        text = apply_edits(text, [(ins_at, ins_at, f"{prefix}{au_xml}")])
        notes.append("preserved_migrated_wpk_ca_stores")

    return text, (text != xml_text), notes


def main() -> int:
    try:
        req = json.loads(sys.stdin.read())
        content = str(req.get("content") or "")
        updated, changed, notes = migrate_wpk_ca(content)
        sys.stdout.write(
            json.dumps({"ok": True, "content": updated, "changed": changed, "absent": False, "notes": notes}, sort_keys=True)
            + "\n"
        )
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
