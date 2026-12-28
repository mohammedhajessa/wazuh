#!/usr/bin/env python3
"""SOC5 Generic Declarative Configuration Engine (Domain-Agnostic, Stdlib-Only).

Reusable by local Wazuh configurations, future Features, Custom Scripts, and External Tools.

Key guarantees:
- Purely data-driven: processes `soc5.config/v1` YAML units (compiled to JSON by Controller)
  and `soc5.policy/v1` ownership/lock policies without hardcoding domain settings.
- Reusable comment-preserving multi-root XML span processor + comment-preserving KV processor.
- Preserves unmanaged elements, unmanaged keys, and XML comments during replacement & removal.
- Resolves dependencies (strict or auto_include + cycle detection), rejects explicit conflicts,
  and automatically detects overlapping operations targeting the same path/key across units.
- Enforces canonical target paths (symlink rejection + allowed roots/targets), ownership
  policies (allowlist, forbidden sections, protected subtrees, banned patterns), and permanent
  security locks.
- Supports caller-supplied specialized `pre_transforms` and pluggable `staged_validator`
  inside the exact same transaction lock, backup manifest, atomic swap, and verified rollback.
- Acquires an exclusive per-endpoint flock transaction lock and verifies pre-write concurrency
  fingerprints (exists, sha256, mtime_ns, ino) before mutating any live file.
- Creates `0700` timestamped backups with SHA-256 + full metadata (`uid`, `gid`, `mode`,
  `mtime_ns`, `exists`) and performs verified rollback asserting post-restore checksums & modes.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import difflib
import fcntl
import grp
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

SUPPORTED_CONFIG_API = "soc5.config/v1"
SUPPORTED_POLICY_API = "soc5.policy/v1"

DEFAULT_KV_KEY_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
XML_TAG_RE = re.compile(r"^[A-Za-z_][\w.:-]*$")

LEGACY_SOC5_KV_BEGIN = "# BEGIN SOC5 MANAGED LOCAL INTERNAL OPTIONS"
LEGACY_SOC5_KV_END = "# END SOC5 MANAGED LOCAL INTERNAL OPTIONS"

XML_TOKEN_RE = re.compile(
    r"(?P<comment><!--.*?-->)"
    r"|(?P<cdata><!\[CDATA\[.*?\]\]>)"
    r"|(?P<pi><\?.*?\?>)"
    r"|(?P<doctype><!DOCTYPE\b[^>]*>)"
    r"|(?P<close></(?P<close_name>[A-Za-z_][\w.:-]*)\s*>)"
    r"|(?P<open><(?P<open_name>[A-Za-z_][\w.:-]*)(?P<attrs>(?:\s+[^<>\"']*(?:\"[^\"]*\"|'[^']*')?)*?)\s*(?P<self>/)?>)",
    re.S,
)

ATTR_RE = re.compile(r'([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')


def fail_json(message: str, details: dict | None = None) -> int:
    payload: dict = {"ok": False, "error": message}
    if details:
        payload["details"] = details
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    return 1


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Per-endpoint exclusive transaction lock (flock + cross-step lease)
# ---------------------------------------------------------------------------


def _lease_path_for(lock_path: str) -> str:
    return f"{lock_path}.lease"


def _read_active_lease(lease_path: str, now_epoch: float | None = None) -> dict | None:
    if not os.path.isfile(lease_path):
        return None
    try:
        with open(lease_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not data.get("transaction_id"):
            return None
        now = time.time() if now_epoch is None else now_epoch
        expires = float(data.get("expires_epoch", 0))
        if expires > now:
            return data
        return None
    except (OSError, ValueError, TypeError):
        return None


class TransactionLock:
    """Exclusive per-endpoint flock respecting cross-step transaction leases."""

    def __init__(self, lock_path: str, timeout_seconds: float = 30.0, transaction_id: str | None = None):
        self.lock_path = lock_path
        self.timeout_seconds = max(0.0, float(timeout_seconds))
        self.transaction_id = (str(transaction_id).strip() or None) if transaction_id is not None else None
        self._fd: int | None = None

    def __enter__(self) -> "TransactionLock":
        parent = os.path.dirname(os.path.abspath(self.lock_path))
        if parent:
            os.makedirs(parent, mode=0o755, exist_ok=True)
        lease_path = _lease_path_for(self.lock_path)
        deadline = time.monotonic() + self.timeout_seconds

        while True:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {self.timeout_seconds}s waiting for transaction lock '{self.lock_path}'."
                    )
                time.sleep(0.1)
                continue

            active_lease = _read_active_lease(lease_path)
            if active_lease is not None and active_lease.get("transaction_id") != self.transaction_id:
                owner = active_lease.get("transaction_id")
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {self.timeout_seconds}s: endpoint transaction lock '{self.lock_path}' "
                        f"is held by active transaction '{owner}'."
                    )
                time.sleep(0.1)
                continue

            self._fd = fd
            return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None


def acquire_transaction_lease(
    lock_path: str,
    transaction_id: str,
    ttl_seconds: float = 600.0,
    timeout_seconds: float = 30.0,
) -> dict:
    """Acquire an exclusive endpoint transaction lease spanning apply -> restart -> Core Validation -> rollback."""
    tx_id = str(transaction_id).strip()
    if not tx_id:
        raise ValueError("transaction_id must be non-empty.")
    lease_path = _lease_path_for(lock_path)
    with TransactionLock(lock_path, timeout_seconds=timeout_seconds, transaction_id=tx_id):
        now = time.time()
        payload = {
            "transaction_id": tx_id,
            "acquired_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_epoch": now + max(10.0, float(ttl_seconds)),
            "owner_pid": os.getpid(),
        }
        atomic_write_file(
            lease_path,
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            os.geteuid(),
            os.getegid(),
            0o600,
        )
    return {
        "ok": True,
        "acquired": True,
        "transaction_id": tx_id,
        "lock_file": lock_path,
        "lease_file": lease_path,
    }


def release_transaction_lease(lock_path: str, transaction_id: str, timeout_seconds: float = 30.0) -> dict:
    """Release an endpoint transaction lease ONLY if owned by transaction_id."""
    tx_id = str(transaction_id).strip()
    if not tx_id:
        raise ValueError("transaction_id must be non-empty.")
    lease_path = _lease_path_for(lock_path)
    released = False
    with TransactionLock(lock_path, timeout_seconds=timeout_seconds, transaction_id=tx_id):
        if os.path.isfile(lease_path):
            try:
                with open(lease_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                data = {}
            if data.get("transaction_id") == tx_id:
                os.unlink(lease_path)
                released = True
    return {
        "ok": True,
        "released": released,
        "transaction_id": tx_id,
        "lock_file": lock_path,
        "lease_file": lease_path,
    }


# ---------------------------------------------------------------------------
# Canonical path & file metadata/concurrency fingerprinting
# ---------------------------------------------------------------------------


def canonicalize_target_path(raw_path: str, allowed_roots: list[str] | None = None) -> str:
    """Enforce absolute, non-traversal, non-symlink canonical target paths."""
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError("Target path must be a non-empty string.")
    if "\x00" in raw_path:
        raise ValueError("Target path contains NUL byte.")
    if not os.path.isabs(raw_path):
        raise ValueError(f"Target path must be absolute: '{raw_path}'.")

    # Reject explicit '..' traversal segments before normalization
    parts = [p for p in raw_path.split("/") if p]
    if ".." in parts:
        raise ValueError(f"Refusing path with parent traversal '..': '{raw_path}'.")

    norm = os.path.normpath(raw_path)

    # Reject symlink on target itself or any existing intermediate directory
    walk = "/"
    for seg in parts:
        walk = os.path.join(walk, seg)
        if os.path.islink(walk):
            raise ValueError(f"Refusing symlinked path component '{walk}' while resolving '{raw_path}'.")

    parent = os.path.dirname(norm)
    real_parent = os.path.realpath(parent) if os.path.exists(parent) else parent
    canonical = os.path.normpath(os.path.join(real_parent, os.path.basename(norm)))

    if allowed_roots:
        norm_roots = [os.path.realpath(os.path.normpath(r)) for r in allowed_roots if str(r).strip()]
        if norm_roots:
            permitted = any(
                canonical == r or canonical.startswith(r.rstrip("/") + "/")
                for r in norm_roots
            )
            if not permitted:
                raise ValueError(
                    f"Target path '{canonical}' is outside allowed canonical roots: {norm_roots}."
                )
    return canonical


def capture_file_fingerprint(path: str) -> dict:
    """Capture complete metadata and SHA-256 fingerprint for concurrency checks & backup."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {
            "exists": False,
            "isreg": False,
            "islnk": False,
            "sha256": None,
            "uid": None,
            "gid": None,
            "mode": None,
            "size": None,
            "mtime_ns": None,
            "ino": None,
        }
    islnk = stat.S_ISLNK(st.st_mode)
    isreg = stat.S_ISREG(st.st_mode)
    digest = sha256_file(path) if (isreg and not islnk) else None
    return {
        "exists": True,
        "isreg": isreg,
        "islnk": islnk,
        "sha256": digest,
        "uid": int(st.st_uid),
        "gid": int(st.st_gid),
        "mode": int(stat.S_IMODE(st.st_mode)),
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
        "ino": int(st.st_ino),
    }


def assert_unchanged_fingerprint(path: str, expected: dict) -> None:
    """Detect concurrent external modifications between read and atomic write."""
    current = capture_file_fingerprint(path)
    if current["islnk"]:
        raise RuntimeError(f"Concurrent modification detected: '{path}' became a symlink.")
    for field in ("exists", "sha256", "mtime_ns", "ino", "size"):
        if current[field] != expected[field]:
            raise RuntimeError(
                f"Concurrent modification detected on '{path}' (field '{field}' changed from "
                f"{expected[field]!r} to {current[field]!r}); aborting write safely."
            )


def resolve_new_file_metadata(owner_reference: str | None, default_mode: int | None) -> tuple[int, int, int]:
    if owner_reference and os.path.exists(owner_reference) and not os.path.islink(owner_reference):
        ref = capture_file_fingerprint(owner_reference)
        mode = default_mode if default_mode is not None else int(ref["mode"])
        return int(ref["uid"]), int(ref["gid"]), mode
    uid = os.geteuid()
    gid = os.getegid()
    mode = default_mode if default_mode is not None else 0o640
    return uid, gid, mode


def atomic_write_file(
    dest_path: str,
    content: str,
    uid: int,
    gid: int,
    mode: int,
    mtime_ns: int | None = None,
) -> None:
    """Atomically write file in same directory with fsync + exact uid/gid/mode + os.replace."""
    parent = os.path.dirname(dest_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".soc5-engine-tmp-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        try:
            os.chown(tmp_path, uid, gid)
        except PermissionError:
            # Non-root test harness cannot chown to arbitrary uid/gid
            pass
        if mtime_ns is not None:
            try:
                os.utime(tmp_path, ns=(mtime_ns, mtime_ns))
            except OSError:
                pass
        os.replace(tmp_path, dest_path)
        # Fsync parent directory for rename durability
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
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


# ---------------------------------------------------------------------------
# Generic Comment-Preserving Multi-Root XML Span Engine
# ---------------------------------------------------------------------------


def strip_xml_comments(xml_text: str) -> str:
    return re.sub(r"<!--.*?-->", "", xml_text, flags=re.S)


def parse_xml_roots(xml_text: str) -> list[ET.Element]:
    cleaned = strip_xml_comments(xml_text).strip()
    if not cleaned:
        raise ValueError("XML document is empty.")
    root = ET.fromstring(f"<soc5_xml_root>{cleaned}</soc5_xml_root>")
    return list(root)


def parse_attr_string(raw_attrs: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in ATTR_RE.finditer(raw_attrs or ""):
        attrs[m.group(1)] = m.group(2) if m.group(2) is not None else (m.group(3) or "")
    return attrs


def format_attrs(attrs: dict[str, str]) -> str:
    if not attrs:
        return ""
    parts = []
    for k, v in attrs.items():
        if not XML_TAG_RE.match(k):
            raise ValueError(f"Invalid XML attribute name '{k}'.")
        esc = xml_escape(str(v), {'"': "&quot;"})
        parts.append(f'{k}="{esc}"')
    return " " + " ".join(parts)


class XmlSpanNode:
    """Exact source span of a real (non-commented) XML element."""

    __slots__ = (
        "tag",
        "attrs",
        "start",
        "end",
        "open_end",
        "inner_start",
        "inner_end",
        "self_closing",
        "children",
        "parent",
    )

    def __init__(
        self,
        tag: str,
        attrs: dict[str, str],
        start: int,
        end: int,
        open_end: int,
        inner_start: int,
        inner_end: int,
        self_closing: bool = False,
        parent: "XmlSpanNode | None" = None,
    ):
        self.tag = tag
        self.attrs = attrs
        self.start = start
        self.end = end
        self.open_end = open_end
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
    roots: list[XmlSpanNode] = []
    stack: list[XmlSpanNode] = []
    for m in XML_TOKEN_RE.finditer(xml_text):
        if m.group("comment") or m.group("cdata") or m.group("pi") or m.group("doctype"):
            continue
        if m.group("open"):
            tag = m.group("open_name")
            attrs = parse_attr_string(m.group("attrs") or "")
            self_closing = bool(m.group("self"))
            parent = stack[-1] if stack else None
            node = XmlSpanNode(
                tag=tag,
                attrs=attrs,
                start=m.start(),
                end=m.end(),
                open_end=m.end(),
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
    m = re.match(r"^[ \t]*", text[line_start:offset])
    return m.group(0) if m else ""


def full_line_span(text: str, start: int, end: int) -> tuple[int, int]:
    line_start = text.rfind("\n", 0, start) + 1
    new_start = line_start if text[line_start:start].strip() == "" else start
    line_end = text.find("\n", end)
    if line_end == -1:
        new_end = len(text) if text[end:].strip() == "" else end
    else:
        new_end = (line_end + 1) if text[end:line_end].strip() == "" else end
    return new_start, new_end


def apply_span_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return text
    ordered = sorted(edits, key=lambda e: (e[0], e[1]), reverse=True)
    for i in range(len(ordered) - 1):
        later_start = ordered[i][0]
        earlier_end = ordered[i + 1][1]
        if earlier_end > later_start:
            raise ValueError(f"Overlapping XML span edit ({earlier_end} > {later_start}).")
    out = text
    for start, end, repl in ordered:
        out = out[:start] + repl + out[end:]
    return out


def match_attr_filter(node: XmlSpanNode, attr_filter: dict | None) -> bool:
    if not attr_filter:
        return True
    for k, expected in attr_filter.items():
        if node.attrs.get(str(k)) != str(expected):
            return False
    return True


def select_xml_nodes(xml_text: str, selector: dict) -> list[XmlSpanNode]:
    """Select XML nodes matching root + path + optional has_child + attr_filter + match_policy."""
    root_tag = str(selector.get("root") or "").strip()
    if not root_tag or not XML_TAG_RE.match(root_tag):
        raise ValueError(f"Invalid XML selector.root: '{root_tag}'.")
    raw_path = str(selector.get("path") or "").strip().strip("/")
    segments = [s.strip() for s in raw_path.split("/") if s.strip()] if raw_path else []
    for seg in segments:
        if not XML_TAG_RE.match(seg):
            raise ValueError(f"Invalid XML selector path segment: '{seg}'.")

    roots = [n for n in scan_xml_spans(xml_text) if n.tag == root_tag]
    if not roots:
        return []

    nodes = roots
    for seg in segments:
        next_nodes: list[XmlSpanNode] = []
        for n in nodes:
            next_nodes.extend(n.find_children(seg))
        nodes = next_nodes

    has_child = selector.get("has_child")
    if has_child:
        nodes = [n for n in nodes if n.find_children(str(has_child))]

    parent_has_child = selector.get("parent_has_child")
    if parent_has_child:
        nodes = [n for n in nodes if n.parent is not None and n.parent.find_children(str(parent_has_child))]

    attr_filter = selector.get("attr_filter")
    if attr_filter:
        nodes = [n for n in nodes if match_attr_filter(n, attr_filter)]

    match_policy = str(selector.get("match_policy") or "last").strip().lower()
    if not nodes:
        return []
    if match_policy == "all":
        return nodes
    if match_policy == "first":
        return [nodes[0]]
    if match_policy == "last":
        return [nodes[-1]]
    raise ValueError(f"Invalid selector.match_policy '{match_policy}' (expected all|first|last).")


def insert_child_snippet(xml_text: str, parent: XmlSpanNode, snippet_lines: list[str], blank_before: bool = False) -> str:
    parent_indent = line_indent_at(xml_text, parent.start)
    child_indent = parent_indent + "  "
    block = "\n".join(f"{child_indent}{ln}" for ln in snippet_lines) + "\n"
    if parent.self_closing:
        attr_str = format_attrs(parent.attrs)
        repl = f"<{parent.tag}{attr_str}>\n{block}{parent_indent}</{parent.tag}>"
        return apply_span_edits(xml_text, [(parent.start, parent.end, repl)])
    insert_at = parent.inner_end
    line_start = xml_text.rfind("\n", 0, insert_at) + 1
    if xml_text[line_start:insert_at].strip() == "":
        insert_at = line_start
        prefix = "\n" if (blank_before and insert_at > 0 and not xml_text[:insert_at].endswith("\n\n")) else ""
    else:
        prefix = "\n\n" if blank_before else "\n"
    return apply_span_edits(xml_text, [(insert_at, insert_at, f"{prefix}{block}")])


def ensure_selector_targets(xml_text: str, selector: dict) -> tuple[str, list[XmlSpanNode]]:
    """Return matched nodes, creating missing ancestor/leaf elements when create_in permits."""
    matched = select_xml_nodes(xml_text, selector)
    if matched:
        return xml_text, matched

    create_in = str(selector.get("create_in") or "none").strip().lower()
    if create_in == "none":
        return xml_text, []

    root_tag = str(selector["root"]).strip()
    raw_path = str(selector.get("path") or "").strip().strip("/")
    segments = [s.strip() for s in raw_path.split("/") if s.strip()] if raw_path else []
    if not segments:
        return xml_text, []

    roots = [n for n in scan_xml_spans(xml_text) if n.tag == root_tag]
    if not roots:
        raise ValueError(f"Cannot create <{raw_path}>: no <{root_tag}> root block found.")

    # Walk down existing path creating missing segments cleanly
    cur_text = xml_text
    if create_in in ("last_root", "parent"):
        existing_prefix_len = 0
        for prefix_len in range(len(segments) - 1, 0, -1):
            sub_sel = {
                "root": root_tag,
                "path": "/".join(segments[:prefix_len]),
                "match_policy": "last",
            }
            if selector.get("parent_has_child") and prefix_len == len(segments) - 1:
                sub_sel["has_child"] = selector["parent_has_child"]
            elif selector.get("has_child") and prefix_len == 1:
                sub_sel["has_child"] = selector["has_child"]
            if select_xml_nodes(cur_text, sub_sel):
                existing_prefix_len = prefix_len
                break

        if create_in == "parent" and existing_prefix_len == 0 and len(segments) > 1:
            raise ValueError(f"Cannot create <{raw_path}>: required parent <{segments[0]}> does not exist.")

        for idx in range(existing_prefix_len, len(segments)):
            seg = segments[idx]
            if idx == 0:
                parent_roots = [n for n in scan_xml_spans(cur_text) if n.tag == root_tag]
                parent = parent_roots[-1]
                cur_text = insert_child_snippet(cur_text, parent, [f"<{seg}>", f"</{seg}>"], blank_before=True)
            else:
                parent_sel = {
                    "root": root_tag,
                    "path": "/".join(segments[:idx]),
                    "match_policy": "last",
                }
                if selector.get("parent_has_child") and idx == len(segments) - 1:
                    parent_sel["has_child"] = selector["parent_has_child"]
                elif selector.get("has_child") and idx == 1:
                    parent_sel["has_child"] = selector["has_child"]
                parents = select_xml_nodes(cur_text, parent_sel)
                if not parents:
                    raise ValueError(f"Parent path '{parent_sel['path']}' not found while creating '{raw_path}'.")
                cur_text = insert_child_snippet(cur_text, parents[-1], [f"<{seg}>", f"</{seg}>"], blank_before=False)
    else:
        raise ValueError(f"Invalid selector.create_in '{create_in}' (expected none|last_root|parent).")

    return cur_text, select_xml_nodes(cur_text, selector)


def normalize_typed_value(raw_val: object, op: dict, field_name: str) -> str:
    val_type = str(op.get("value_type") or "string").strip().lower()
    if val_type == "yes_no":
        if isinstance(raw_val, bool):
            out = "yes" if raw_val else "no"
        else:
            s = str(raw_val).strip().lower()
            if s in ("yes", "true", "1"):
                out = "yes"
            elif s in ("no", "false", "0"):
                out = "no"
            else:
                raise ValueError(f"Invalid yes/no value for '{field_name}': '{raw_val}'.")
    elif val_type == "positive_int":
        s = str(raw_val).strip()
        if not s.isdigit() or int(s) <= 0:
            raise ValueError(f"Expected positive integer for '{field_name}', got '{raw_val}'.")
        out = s
    elif val_type == "string":
        out = str(raw_val).strip()
        if op.get("allow_empty", False) is False and out == "":
            raise ValueError(f"Value for '{field_name}' cannot be empty.")
    else:
        raise ValueError(f"Unsupported value_type '{val_type}'.")

    allowed_values = op.get("allowed_values")
    if allowed_values:
        allowed_strs = [str(v) for v in allowed_values]
        if out not in allowed_strs:
            raise ValueError(f"Invalid value '{out}' for '{field_name}' (allowed: {allowed_strs}).")
    return out


def upsert_xml_scalar_child(xml_text: str, parent: XmlSpanNode, child_tag: str, value: str) -> str:
    if not XML_TAG_RE.match(child_tag):
        raise ValueError(f"Invalid XML child tag '{child_tag}'.")
    escaped = xml_escape(value)
    matches = parent.find_children(child_tag)
    if matches:
        edits: list[tuple[int, int, str]] = []
        for dup in matches[:-1]:
            s, e = full_line_span(xml_text, dup.start, dup.end)
            edits.append((s, e, ""))
        target = matches[-1]
        cur_val = strip_xml_comments(target.text_slice(xml_text)).strip()
        if target.self_closing or cur_val != value:
            attr_str = format_attrs(target.attrs)
            edits.append((target.start, target.end, f"<{child_tag}{attr_str}>{escaped}</{child_tag}>"))
        return apply_span_edits(xml_text, edits)
    return insert_child_snippet(xml_text, parent, [f"<{child_tag}>{escaped}</{child_tag}>"], blank_before=False)


def render_xml_child_item(child_tag: str, item: object, op: dict) -> tuple[str, dict[str, str], str]:
    """Normalize a child item into (rendered_xml, attrs_dict, text_value)."""
    if not XML_TAG_RE.match(child_tag):
        raise ValueError(f"Invalid XML child_tag '{child_tag}'.")
    schema = str(op.get("items_schema") or "scalar").strip().lower()
    if schema == "scalar":
        val = str(item).strip()
        if not val:
            raise ValueError(f"Empty scalar item for <{child_tag}>.")
        return f"<{child_tag}>{xml_escape(val)}</{child_tag}>", {}, val
    if schema == "text_with_attributes":
        if not isinstance(item, dict):
            raise ValueError(f"Item for <{child_tag}> with items_schema=text_with_attributes must be a mapping.")
        val = str(item.get("value", "")).strip()
        attrs: dict[str, str] = {}
        raw_attrs = item.get("attributes")
        if isinstance(raw_attrs, dict):
            for ak, av in raw_attrs.items():
                if av is not None:
                    attrs[str(ak)] = "yes" if av is True else ("no" if av is False else str(av).strip())
        else:
            # Support concise flat mapping {key: "...", value: "...", hidden: true}
            for ak, av in item.items():
                if ak == "value" or av is None:
                    continue
                attrs[str(ak)] = "yes" if av is True else ("no" if av is False else str(av).strip())
        req_attrs = op.get("required_attributes") or []
        for req in req_attrs:
            if not str(attrs.get(req, "")).strip():
                raise ValueError(f"Missing required attribute '{req}' on <{child_tag}> item.")
        attr_str = format_attrs(attrs)
        return f"<{child_tag}{attr_str}>{xml_escape(val)}</{child_tag}>", attrs, val
    raise ValueError(f"Unsupported items_schema '{schema}'.")


def apply_xml_operation(xml_text: str, op: dict, unit_id: str) -> str:
    kind = str(op.get("op") or "").strip().lower()
    selector = op.get("selector") or {}
    if not isinstance(selector, dict):
        raise ValueError(f"Unit '{unit_id}': operation '{kind}' requires a selector mapping.")

    if kind == "xml_ensure_element":
        sel = dict(selector)
        sel.setdefault("create_in", "last_root")
        text, _ = ensure_selector_targets(xml_text, sel)
        return text

    if kind == "xml_set_text":
        value = normalize_typed_value(op.get("value", ""), op, f"{unit_id}.{op.get('child') or selector.get('path')}")
        text, targets = ensure_selector_targets(xml_text, selector)
        if not targets:
            return text
        child = op.get("child")
        # Edit right-to-left by re-selecting per index so offsets remain valid across sibling blocks
        for idx in range(len(targets) - 1, -1, -1):
            cur_targets = select_xml_nodes(text, selector)
            if idx >= len(cur_targets):
                continue
            node = cur_targets[idx]
            if child:
                text = upsert_xml_scalar_child(text, node, str(child).strip(), value)
            else:
                cur_val = strip_xml_comments(node.text_slice(text)).strip()
                if node.self_closing or cur_val != value:
                    attr_str = format_attrs(node.attrs)
                    text = apply_span_edits(
                        text,
                        [(node.start, node.end, f"<{node.tag}{attr_str}>{xml_escape(value)}</{node.tag}>")],
                    )
        return text

    if kind == "xml_set_attributes":
        raw_attrs = op.get("attributes")
        if not isinstance(raw_attrs, dict):
            raise ValueError(f"Unit '{unit_id}': xml_set_attributes requires an 'attributes' mapping.")
        text, targets = ensure_selector_targets(xml_text, selector)
        for idx in range(len(targets) - 1, -1, -1):
            cur_targets = select_xml_nodes(text, selector)
            if idx >= len(cur_targets):
                continue
            node = cur_targets[idx]
            merged = dict(node.attrs)
            for k, v in raw_attrs.items():
                if v is None:
                    merged.pop(str(k), None)
                else:
                    merged[str(k)] = "yes" if v is True else ("no" if v is False else str(v).strip())
            if merged != node.attrs:
                attr_str = format_attrs(merged)
                new_open = f"<{node.tag}{attr_str}/>" if node.self_closing else f"<{node.tag}{attr_str}>"
                text = apply_span_edits(text, [(node.start, node.open_end, new_open)])
        return text

    if kind == "xml_replace_children":
        child_tag = str(op.get("child_tag") or "").strip()
        if not child_tag or not XML_TAG_RE.match(child_tag):
            raise ValueError(f"Unit '{unit_id}': xml_replace_children requires valid 'child_tag'.")
        raw_items = op.get("items") or []
        if not isinstance(raw_items, list):
            raise ValueError(f"Unit '{unit_id}': xml_replace_children 'items' must be a list.")
        preserve_when_empty = bool(op.get("preserve_existing_when_empty", False))
        fallback_items = op.get("fallback_items") or []

        text, targets = ensure_selector_targets(xml_text, selector)
        if not targets:
            return text

        for idx in range(len(targets) - 1, -1, -1):
            cur_targets = select_xml_nodes(text, selector)
            if idx >= len(cur_targets):
                continue
            parent = cur_targets[idx]
            existing_children = parent.find_children(child_tag)

            effective_raw = raw_items
            if not raw_items and preserve_when_empty:
                if existing_children:
                    # Preserve existing/migrated children verbatim!
                    continue
                effective_raw = fallback_items

            rendered_entries = [render_xml_child_item(child_tag, it, op) for it in effective_raw]
            desired_sig = [(attrs, val) for _, attrs, val in rendered_entries]
            existing_sig = [
                (dict(c.attrs), strip_xml_comments(c.text_slice(text)).strip())
                for c in existing_children
            ]
            if existing_sig == desired_sig:
                continue

            # Surgically replace ONLY <child_tag> nodes while preserving comments & unmanaged sibling elements!
            parent_indent = line_indent_at(text, parent.start)
            child_indent = parent_indent + "  "
            replacement_block = "".join(f"{child_indent}{xml_ln}\n" for xml_ln, _, _ in rendered_entries)

            if existing_children:
                edits: list[tuple[int, int, str]] = []
                # Replace first matched child span with new children, delete subsequent matched children
                first_s, first_e = full_line_span(text, existing_children[0].start, existing_children[0].end)
                edits.append((first_s, first_e, replacement_block))
                for extra in existing_children[1:]:
                    es, ee = full_line_span(text, extra.start, extra.end)
                    edits.append((es, ee, ""))
                text = apply_span_edits(text, edits)
            elif rendered_entries:
                text = insert_child_snippet(text, parent, [xml_ln for xml_ln, _, _ in rendered_entries])
        return text

    if kind == "xml_ensure_absent":
        children_tags = [str(c).strip() for c in (op.get("children") or []) if str(c).strip()]
        child_tag = str(op.get("child_tag") or "").strip()
        if child_tag:
            children_tags.append(child_tag)
        child_attr_filter = op.get("child_attr_filter")
        preserve_unmanaged = bool(op.get("preserve_unmanaged_children", False))

        targets = select_xml_nodes(xml_text, selector)
        if not targets:
            return xml_text

        text = xml_text
        if children_tags:
            tag_set = set(children_tags)
            edits: list[tuple[int, int, str]] = []
            for parent in targets:
                for ch in parent.children:
                    if ch.tag in tag_set and match_attr_filter(ch, child_attr_filter):
                        s, e = full_line_span(text, ch.start, ch.end)
                        edits.append((s, e, ""))
            return apply_span_edits(text, edits)

        # Removing matched elements themselves
        edits = []
        for node in targets:
            if preserve_unmanaged and node.children:
                # Preserve container if unmanaged children exist
                continue
            s, e = full_line_span(text, node.start, node.end)
            edits.append((s, e, ""))
        return apply_span_edits(text, edits)

    if kind == "xml_managed_block":
        block_id = str(op.get("block_id") or "").strip()
        section = str(op.get("section") or "").strip()
        state = str(op.get("state") or "present").strip().lower()
        root_tag = str(op.get("root") or "ossec_config").strip()
        if not block_id or "-->" in block_id or "<!--" in block_id:
            raise ValueError(f"Unit '{unit_id}': xml_managed_block requires a valid 'block_id'.")
        if not section or not XML_TAG_RE.match(section):
            raise ValueError(f"Unit '{unit_id}': xml_managed_block requires a valid 'section' tag.")
        if state not in ("present", "absent"):
            raise ValueError(f"Unit '{unit_id}': xml_managed_block 'state' must be 'present' or 'absent'.")

        begin_marker = f"<!-- BEGIN SOC5 MANAGED: {block_id} -->"
        end_marker = f"<!-- END SOC5 MANAGED: {block_id} -->"

        begin_matches = list(re.finditer(rf"^[ \t]*{re.escape(begin_marker)}[ \t]*\r?$", xml_text, flags=re.M))
        end_matches = list(re.finditer(rf"^[ \t]*{re.escape(end_marker)}[ \t]*\r?$", xml_text, flags=re.M))
        if len(begin_matches) != len(end_matches) or len(begin_matches) > 1:
            raise ValueError(
                f"Unit '{unit_id}': corrupted or duplicate SOC5 managed XML markers for '{block_id}'."
            )
        if begin_matches and begin_matches[0].start() >= end_matches[0].start():
            raise ValueError(
                f"Unit '{unit_id}': inverted SOC5 managed XML markers for '{block_id}'."
            )

        if state == "absent":
            if not begin_matches:
                return xml_text
            bs = begin_matches[0].start()
            ee = end_matches[0].end()
            if ee < len(xml_text) and xml_text[ee] == "\n":
                ee += 1
            # Clean a single extra leading blank line if removal leaves double blank lines
            if bs >= 2 and xml_text[bs - 2 : bs] == "\n\n":
                bs -= 1
            return xml_text[:bs] + xml_text[ee:]

        raw_snippet = str(op.get("xml_snippet") or "").strip()
        if not raw_snippet:
            raise ValueError(f"Unit '{unit_id}': xml_managed_block state='present' requires non-empty 'xml_snippet'.")
        if "SOC5 MANAGED:" in raw_snippet:
            raise ValueError(f"Unit '{unit_id}': xml_snippet must not contain nested 'SOC5 MANAGED:' markers.")
        try:
            parsed_nodes = parse_xml_roots(raw_snippet)
        except Exception as exc:
            raise ValueError(f"Unit '{unit_id}': invalid XML in xml_snippet: {exc}") from exc
        if len(parsed_nodes) != 1 or parsed_nodes[0].tag != section:
            raise ValueError(
                f"Unit '{unit_id}': xml_snippet must contain exactly one '<{section}>' root element."
            )

        roots = [n for n in scan_xml_spans(xml_text) if n.tag == root_tag]
        if not roots:
            raise ValueError(f"Unit '{unit_id}': no <{root_tag}> block found for xml_managed_block '{block_id}'.")

        indent = "  "
        if begin_matches:
            indent = line_indent_at(xml_text, begin_matches[0].start())
            if not indent:
                indent = "  "
        snippet_lines = [ln.rstrip() for ln in raw_snippet.splitlines()]
        indented_snippet = "\n".join(f"{indent}{ln}" if ln else "" for ln in snippet_lines)
        rendered_block = f"{indent}{begin_marker}\n{indented_snippet}\n{indent}{end_marker}\n"

        if begin_matches:
            bs = begin_matches[0].start()
            ee = end_matches[0].end()
            if ee < len(xml_text) and xml_text[ee] == "\n":
                ee += 1
            if xml_text[bs:ee] == rendered_block:
                return xml_text
            return xml_text[:bs] + rendered_block + xml_text[ee:]

        # Insert inside last <ossec_config> block right before </ossec_config>
        target_root = roots[-1]
        ins_at = target_root.inner_end
        ls = xml_text.rfind("\n", 0, ins_at) + 1
        if xml_text[ls:ins_at].strip() == "":
            ins_at = ls
            prefix = "\n" if ins_at > 0 and not xml_text[:ins_at].endswith("\n\n") else ""
        else:
            prefix = "\n\n"
        return xml_text[:ins_at] + prefix + rendered_block + xml_text[ins_at:]

    raise ValueError(f"Unit '{unit_id}': unsupported XML operation '{kind}'.")


# ---------------------------------------------------------------------------
# Generic Comment-Preserving Key-Value (KV) Engine
# ---------------------------------------------------------------------------


def block_markers_for_unit(block_id: str) -> tuple[str, str]:
    return f"# BEGIN SOC5 MANAGED: {block_id}", f"# END SOC5 MANAGED: {block_id}"


def parse_kv_map(text: str, sep: str = "=") -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        code = line.split("#", 1)[0].strip()
        if code and sep in code:
            k, v = code.split(sep, 1)
            out[k.strip()] = v.strip()
    return out


def apply_kv_unit(
    original_text: str,
    unit: dict,
    policy_kv: dict | None,
    enforce_security_locks: bool,
) -> tuple[str, dict[str, str]]:
    """Apply KV unit inside its own delimited block while preserving comments & all other keys."""
    unit_id = unit["id"]
    target = unit["target"]
    sep = str(target.get("separator") or "=")
    block_id = str(target.get("managed_block_id") or unit_id).strip()
    begin_marker, end_marker = block_markers_for_unit(block_id)

    permanent_locks: dict[str, str] = {
        str(k): str(v) for k, v in ((policy_kv or {}).get("permanent_locks") or {}).items()
    }
    enforced_defaults: dict[str, str] = {
        str(k): str(v) for k, v in ((policy_kv or {}).get("enforced_security_defaults") or {}).items()
    }

    set_map: dict[str, str] = {}
    remove_set: set[str] = set()
    strip_duplicates: set[str] = set()

    for op in unit.get("operations") or []:
        kind = str(op.get("op") or "").strip().lower()
        key = str(op.get("key") or "").strip()
        if not DEFAULT_KV_KEY_RE.match(key):
            raise ValueError(f"Unit '{unit_id}': invalid KV key syntax '{key}'.")

        if kind == "kv_set":
            val = normalize_typed_value(op.get("value", ""), op, f"{unit_id}.{key}")
            if "\n" in val or "\r" in val:
                raise ValueError(f"Unit '{unit_id}': KV value for '{key}' cannot contain newlines.")
            if key in permanent_locks and val != permanent_locks[key]:
                raise ValueError(
                    f"Security policy violation in unit '{unit_id}': '{key}' is permanently locked to "
                    f"'{permanent_locks[key]}', refusing '{val}'."
                )
            if enforce_security_locks and key in enforced_defaults and val != enforced_defaults[key]:
                raise ValueError(
                    f"Security policy violation in unit '{unit_id}': '{key}' must be '{enforced_defaults[key]}' "
                    f"while security locks are enforced, refusing '{val}'."
                )
            set_map[key] = val
            remove_set.discard(key)
            if bool(op.get("strip_unmanaged_duplicates", True)):
                strip_duplicates.add(key)
        elif kind == "kv_ensure_absent":
            if key in permanent_locks:
                raise ValueError(
                    f"Security policy violation in unit '{unit_id}': refusing to remove permanently locked key '{key}'."
                )
            if enforce_security_locks and key in enforced_defaults:
                raise ValueError(
                    f"Security policy violation in unit '{unit_id}': refusing to remove security-locked key '{key}'."
                )
            set_map.pop(key, None)
            remove_set.add(key)
        else:
            raise ValueError(f"Unit '{unit_id}': unsupported KV operation '{kind}'.")

    # Ensure permanent locks are never violated by unmanaged lines when this unit touches the locked file
    unsafe_locked_keys = set(permanent_locks.keys())
    owned_keys = set(set_map.keys()) | remove_set

    preserved_lines: list[str] = []
    in_this_block = False
    in_legacy_block = False
    legacy_unowned_lines: list[str] = []

    for raw_line in (original_text or "").splitlines():
        stripped = raw_line.strip()
        if stripped == begin_marker:
            in_this_block = True
            continue
        if stripped == end_marker:
            in_this_block = False
            continue
        if in_this_block:
            # Drop only keys managed by this unit; preserve any manual lines inside block if someone edited it
            code = raw_line.split("#", 1)[0].strip()
            if code and sep in code:
                k_clean = code.split(sep, 1)[0].strip()
                if k_clean not in owned_keys:
                    preserved_lines.append(raw_line)
            continue

        # Seamless migration from pre-engine legacy SOC5 block without disturbing unowned keys
        if stripped == LEGACY_SOC5_KV_BEGIN:
            in_legacy_block = True
            continue
        if stripped == LEGACY_SOC5_KV_END:
            in_legacy_block = False
            if legacy_unowned_lines:
                preserved_lines.append(LEGACY_SOC5_KV_BEGIN)
                preserved_lines.extend(legacy_unowned_lines)
                preserved_lines.append(LEGACY_SOC5_KV_END)
                legacy_unowned_lines = []
            continue
        if in_legacy_block:
            code = raw_line.split("#", 1)[0].strip()
            if code and sep in code:
                k_clean = code.split(sep, 1)[0].strip()
                if k_clean in owned_keys:
                    continue
            legacy_unowned_lines.append(raw_line)
            continue

        code = raw_line.split("#", 1)[0].strip()
        if code and sep in code:
            k_part, v_part = code.split(sep, 1)
            k_clean = k_part.strip()
            v_clean = v_part.strip()
            if k_clean in unsafe_locked_keys and v_clean != permanent_locks[k_clean]:
                # Neutralize unsafe unmanaged override of a permanently locked key
                set_map.setdefault(k_clean, permanent_locks[k_clean])
                continue
            if k_clean in remove_set or k_clean in strip_duplicates:
                continue
        preserved_lines.append(raw_line)

    while preserved_lines and preserved_lines[-1].strip() == "":
        preserved_lines.pop()

    if set_map:
        block_lines = [begin_marker]
        for k in sorted(set_map.keys()):
            block_lines.append(f"{k}{sep}{set_map[k]}")
        block_lines.append(end_marker)
        out_lines = (preserved_lines + [""] + block_lines) if preserved_lines else block_lines
    else:
        out_lines = preserved_lines

    rendered = ("\n".join(out_lines) + "\n") if out_lines else ""
    return rendered, set_map


# ---------------------------------------------------------------------------
# Dependency Resolution, Conflict Rejection & Automatic Overlap Detection
# ---------------------------------------------------------------------------


def resolve_unit_order_and_conflicts(
    catalog: dict[str, dict],
    selected_ids: list[str],
    dependency_mode: str = "strict",
) -> list[dict]:
    """Validate selection, reject conflicts, resolve dependencies (strict/auto_include), topo sort."""
    for uid in selected_ids:
        if uid not in catalog:
            raise ValueError(f"Requested configuration unit '{uid}' not found in catalog.")

    mode = str(dependency_mode or "strict").strip().lower()
    if mode not in ("strict", "auto_include"):
        raise ValueError(f"Invalid dependency_mode '{mode}' (expected strict|auto_include).")

    selected_set: list[str] = []
    seen: set[str] = set()
    queue = list(selected_ids)

    while queue:
        uid = queue.pop(0)
        if uid in seen:
            continue
        seen.add(uid)
        selected_set.append(uid)
        deps = [str(d).strip() for d in (catalog[uid].get("dependencies") or []) if str(d).strip()]
        for dep in deps:
            if dep not in catalog:
                raise ValueError(f"Configuration unit '{uid}' depends on unknown unit '{dep}'.")
            if dep not in seen and dep not in queue:
                if mode == "strict" and dep not in selected_ids:
                    raise ValueError(
                        f"Missing required dependency: unit '{uid}' requires '{dep}' "
                        f"(select '{dep}' explicitly or set dependency_mode='auto_include')."
                    )
                queue.append(dep)

    # Check bidirectional explicit conflicts
    active_set = set(selected_set)
    for uid in selected_set:
        for conflict in (catalog[uid].get("conflicts") or []):
            c_id = str(conflict).strip()
            if c_id in active_set and c_id != uid:
                raise ValueError(f"Configuration conflict detected: '{uid}' conflicts with '{c_id}'.")

    # Topological sort with explicit cycle detection
    visited: dict[str, int] = {}  # 0/absent=unvisited, 1=visiting, 2=done
    ordered_ids: list[str] = []

    def dfs(uid: str, trail: list[str]) -> None:
        state = visited.get(uid, 0)
        if state == 1:
            cycle = " -> ".join(trail + [uid])
            raise ValueError(f"Dependency cycle detected among configuration units: {cycle}.")
        if state == 2:
            return
        visited[uid] = 1
        for dep in (catalog[uid].get("dependencies") or []):
            dep_id = str(dep).strip()
            if dep_id in active_set:
                dfs(dep_id, trail + [uid])
        visited[uid] = 2
        ordered_ids.append(uid)

    for uid in selected_set:
        dfs(uid, [])

    return [catalog[uid] for uid in ordered_ids]


def operation_footprints(unit: dict, canonical_target: str) -> list[tuple[str, str]]:
    """Return list of (format, normalized_footprint) touched by each active operation in unit."""
    fmt = str(unit["target"]["format"]).strip().lower()
    fps: list[tuple[str, str]] = []
    for op in unit.get("operations") or []:
        kind = str(op.get("op") or "").strip().lower()
        if fmt == "kv":
            key = str(op.get("key") or "").strip()
            fps.append(("kv", f"{canonical_target}::kv::{key}"))
        elif fmt == "xml":
            if kind == "xml_managed_block":
                block_id = str(op.get("block_id") or "").strip()
                fps.append(("xml_block", f"{canonical_target}::xml_block::{block_id}"))
                continue
            sel = op.get("selector") or {}
            root = str(sel.get("root") or "").strip()
            path = str(sel.get("path") or "").strip().strip("/")
            base = f"{root}/{path}" if path else root
            if kind == "xml_set_text" and op.get("child"):
                fps.append(("xml", f"{canonical_target}::xml::{base}/{str(op['child']).strip()}"))
            elif kind == "xml_replace_children":
                fps.append(("xml", f"{canonical_target}::xml::{base}/{str(op.get('child_tag') or '').strip()}"))
            elif kind == "xml_ensure_absent" and (op.get("children") or op.get("child_tag")):
                for ch in (op.get("children") or []):
                    fps.append(("xml", f"{canonical_target}::xml::{base}/{str(ch).strip()}"))
                if op.get("child_tag"):
                    fps.append(("xml", f"{canonical_target}::xml::{base}/{str(op['child_tag']).strip()}"))
            else:
                fps.append(("xml", f"{canonical_target}::xml::{base}"))
    return fps


def xml_paths_overlap(a: str, b: str) -> bool:
    """Two XML paths overlap if equal or one is an ancestor prefix of the other."""
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def detect_overlapping_operations(ordered_units: list[dict], canonical_targets: dict[str, str]) -> None:
    """Fail fast if two distinct selected configuration units operate on overlapping paths or keys."""
    seen_kv: dict[str, str] = {}
    seen_xml_blocks: dict[str, str] = {}
    seen_xml: list[tuple[str, str, str]] = []  # (target, xml_path, unit_id)

    for unit in ordered_units:
        uid = unit["id"]
        c_target = canonical_targets[uid]
        for fmt, fp in operation_footprints(unit, c_target):
            if fmt == "kv":
                owner = seen_kv.get(fp)
                if owner and owner != uid:
                    key_name = fp.split("::kv::", 1)[1]
                    raise ValueError(
                        f"Overlapping KV configuration detected on '{c_target}' key '{key_name}': "
                        f"units '{owner}' and '{uid}' both target this key."
                    )
                seen_kv[fp] = uid
            elif fmt == "xml_block":
                owner = seen_xml_blocks.get(fp)
                if owner and owner != uid:
                    bid = fp.split("::xml_block::", 1)[1]
                    raise ValueError(
                        f"Overlapping XML managed block detected on '{c_target}' block '{bid}': "
                        f"units '{owner}' and '{uid}' both target this block."
                    )
                seen_xml_blocks[fp] = uid
            elif fmt == "xml":
                xml_path = fp.split("::xml::", 1)[1]
                for prev_target, prev_path, prev_uid in seen_xml:
                    if prev_target == c_target and prev_uid != uid and xml_paths_overlap(prev_path, xml_path):
                        raise ValueError(
                            f"Overlapping XML configuration detected on '{c_target}': "
                            f"unit '{prev_uid}' ('{prev_path}') overlaps unit '{uid}' ('{xml_path}')."
                        )
                seen_xml.append((c_target, xml_path, uid))


# ---------------------------------------------------------------------------
# Declarative Policy Guardrails (Ownership & Protected Fingerprints)
# ---------------------------------------------------------------------------


def match_policy_rule(canonical_path: str, rules: list[dict]) -> dict | None:
    for rule in rules or []:
        exact = str(rule.get("canonical_path") or "").strip()
        suffix = str(rule.get("target_suffix") or "").strip()
        if exact and os.path.normpath(exact) == canonical_path:
            return rule
        if suffix and canonical_path.endswith(suffix):
            return rule
    return None


def strip_soc5_managed_xml_blocks(xml_text: str) -> str:
    """Remove SOC5-managed XML comment blocks so unmanaged sibling sections can be fingerprinted."""
    return re.sub(
        r"<!--\s*BEGIN SOC5 MANAGED:\s*[^\n]+?-->.*?<!--\s*END SOC5 MANAGED:\s*[^\n]+?-->",
        "",
        xml_text,
        flags=re.S,
    )


def validate_xml_operation_against_policy(unit: dict, xml_policy: dict | None) -> None:
    if not xml_policy:
        return
    uid = unit["id"]
    allowed_paths = [str(p).strip().strip("/") for p in (xml_policy.get("allowed_paths") or []) if str(p).strip()]
    forbidden_sections = {str(s).strip() for s in (xml_policy.get("forbidden_sections") or []) if str(s).strip()}
    managed_only_sections = {
        str(s).strip() for s in (xml_policy.get("managed_block_only_sections") or []) if str(s).strip()
    }
    protected_children = {
        str(s).strip() for s in (xml_policy.get("protected_agent_children") or []) if str(s).strip()
    }

    for op in unit.get("operations") or []:
        kind = str(op.get("op") or "").strip().lower()
        if kind == "xml_managed_block":
            section = str(op.get("section") or "").strip()
            if section in forbidden_sections:
                raise ValueError(
                    f"Ownership policy violation in unit '{uid}': section '<{section}>' is forbidden/Manager-owned."
                )
            if managed_only_sections and section not in managed_only_sections:
                raise ValueError(
                    f"Ownership policy violation in unit '{uid}': xml_managed_block section '<{section}>' "
                    f"is not in policy managed_block_only_sections."
                )
            continue

        sel = op.get("selector") or {}
        root = str(sel.get("root") or "").strip()
        rel_path = str(sel.get("path") or "").strip().strip("/")
        target_paths: list[str] = []
        base = f"{root}/{rel_path}" if rel_path else root
        if op.get("child"):
            target_paths.append(f"{base}/{str(op['child']).strip()}")
        elif op.get("children"):
            for ch in op["children"]:
                target_paths.append(f"{base}/{str(ch).strip()}")
        elif op.get("child_tag"):
            target_paths.append(f"{base}/{str(op['child_tag']).strip()}")
        else:
            target_paths.append(base)

        for full_p in target_paths:
            segs = [s for s in full_p.split("/") if s]
            if len(segs) >= 2 and (segs[1] in forbidden_sections or segs[1] in managed_only_sections):
                raise ValueError(
                    f"Ownership policy violation in unit '{uid}': section '<{segs[1]}>' is forbidden/Manager-owned "
                    f"(or managed-block-only)."
                )
            if len(segs) >= 3 and segs[1] == "agent" and segs[2] in protected_children:
                raise ValueError(
                    f"Ownership policy violation in unit '{uid}': '<agent><{segs[2]}>' is protected."
                )
            if allowed_paths:
                permitted = any(
                    full_p == ap or full_p.startswith(ap + "/")
                    for ap in allowed_paths
                )
                if not permitted:
                    raise ValueError(
                        f"Ownership policy violation in unit '{uid}': XML path '{full_p}' is not in policy allowed_paths."
                    )


def extract_protected_xml_fingerprint(xml_text: str, xml_policy: dict | None) -> list[str]:
    if not xml_policy:
        return []
    forbidden = {str(s).strip() for s in (xml_policy.get("forbidden_sections") or []) if str(s).strip()}
    managed_only = {
        str(s).strip() for s in (xml_policy.get("managed_block_only_sections") or []) if str(s).strip()
    }
    protected_agent = {
        str(s).strip() for s in (xml_policy.get("protected_agent_children") or []) if str(s).strip()
    }
    sig: list[str] = []
    # Fingerprint forbidden sections & protected <agent> children across the ENTIRE document
    for blk in parse_xml_roots(xml_text):
        for child in blk:
            if child.tag in forbidden:
                sig.append(f"section:{child.tag}:{ET.tostring(child, encoding='unicode').strip()}")
        for agent in blk.iter("agent"):
            for prot in sorted(protected_agent):
                for el in agent.findall(prot):
                    sig.append(f"agent:{prot}:{ET.tostring(el, encoding='unicode').strip()}")
    # Fingerprint unmanaged <localfile>, <wodle>, <socket> elements OUTSIDE SOC5 managed blocks
    if managed_only:
        unmanaged_text = strip_soc5_managed_xml_blocks(xml_text)
        for blk in parse_xml_roots(unmanaged_text):
            for child in blk:
                if child.tag in managed_only:
                    sig.append(f"unmanaged:{child.tag}:{ET.tostring(child, encoding='unicode').strip()}")
    return sig


def verify_rendered_xml_against_policy(original_text: str, rendered_text: str, xml_policy: dict | None) -> None:
    parse_xml_roots(rendered_text)
    if not xml_policy:
        return
    cleaned = strip_xml_comments(rendered_text)
    for pat in (xml_policy.get("banned_patterns") or []):
        if re.search(str(pat), cleaned):
            raise ValueError(f"Policy violation: candidate XML matches banned pattern '{pat}'.")
    if extract_protected_xml_fingerprint(original_text, xml_policy) != extract_protected_xml_fingerprint(
        rendered_text, xml_policy
    ):
        raise ValueError(
            "Ownership safety violation: protected/forbidden XML sections changed during rendering."
        )


# ---------------------------------------------------------------------------
# Specialized Pre-Transforms & Pluggable Staged Validator
# ---------------------------------------------------------------------------


def run_pre_transform(transform: dict, content: str, canonical_path: str) -> tuple[str, bool, bool, list[str]]:
    argv = [str(a) for a in (transform.get("argv") or [])]
    if not argv:
        raise ValueError(f"Pre-transform '{transform.get('id')}' missing argv.")
    req = json.dumps(
        {
            "id": transform.get("id"),
            "path": canonical_path,
            "content": content,
            "params": transform.get("params") or {},
        }
    )
    proc = subprocess.run(
        argv,
        input=req,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Specialized pre-transform '{transform.get('id')}' failed (rc={proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    res = json.loads(proc.stdout)
    if not res.get("ok"):
        raise RuntimeError(f"Specialized pre-transform '{transform.get('id')}' rejected input: {res.get('error')}")
    return (
        str(res.get("content", "")),
        bool(res.get("changed", False)),
        bool(res.get("absent", False)),
        list(res.get("notes") or []),
    )


def run_staged_validator(validator: dict, staged_files: dict[str, str], live_targets: dict[str, str]) -> dict:
    """Invoke caller-provided staged validator on staged candidate files BEFORE any live write."""
    argv = [str(a) for a in (validator.get("argv") or [])]
    if not argv:
        return {"executed": False, "passed": True, "details": {}}
    req = json.dumps(
        {
            "staged_files": staged_files,
            "live_targets": live_targets,
            "params": validator.get("params") or {},
        }
    )
    proc = subprocess.run(
        argv,
        input=req,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=45,
        check=False,
    )
    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        parsed = {"raw_stdout": proc.stdout.strip(), "raw_stderr": proc.stderr.strip()}
    passed = (proc.returncode == 0) and bool(parsed.get("ok", False))
    return {"executed": True, "passed": passed, "rc": proc.returncode, "details": parsed}


# ---------------------------------------------------------------------------
# Transaction Execution (Apply / Check) & Verified Rollback
# ---------------------------------------------------------------------------


def validate_unit_schema(unit: dict) -> None:
    if unit.get("api_version") != SUPPORTED_CONFIG_API:
        raise ValueError(
            f"Unsupported config unit api_version '{unit.get('api_version')}' (expected '{SUPPORTED_CONFIG_API}')."
        )
    if not str(unit.get("id") or "").strip():
        raise ValueError("Configuration unit missing required 'id'.")
    target = unit.get("target")
    if not isinstance(target, dict) or not target.get("path") or target.get("format") not in ("xml", "kv"):
        raise ValueError(f"Unit '{unit['id']}': target must specify 'path' and format ('xml' or 'kv').")
    if not isinstance(unit.get("operations"), list):
        raise ValueError(f"Unit '{unit['id']}': 'operations' must be a list.")


def execute_transaction(plan: dict, check_mode: bool) -> dict:
    policy = plan.get("policy") or {}
    if policy and policy.get("api_version") != SUPPORTED_POLICY_API:
        raise ValueError(
            f"Unsupported policy api_version '{policy.get('api_version')}' (expected '{SUPPORTED_POLICY_API}')."
        )

    allowed_roots = list(plan.get("allowed_roots") or [])
    enforce_locks = bool(plan.get("enforce_security_locks", True))
    backup_root = str(plan.get("backup_root") or "/var/tmp/soc5-config-backups")
    lock_file = str(plan.get("lock_file") or os.path.join(backup_root, ".soc5-config-engine.lock"))
    lock_timeout = float(plan.get("lock_timeout_seconds", 30.0))
    transaction_id = plan.get("transaction_id")

    raw_catalog = plan.get("catalog") or {}
    catalog: dict[str, dict] = {}
    for uid, u in raw_catalog.items():
        validate_unit_schema(u)
        catalog[u["id"]] = u

    selected_ids = [str(i).strip() for i in (plan.get("selected_ids") or []) if str(i).strip()]
    dep_mode = str(plan.get("dependency_mode") or "strict")
    ordered_units = resolve_unit_order_and_conflicts(catalog, selected_ids, dependency_mode=dep_mode)

    # Pre-transforms (specialized operations participating in the same transaction)
    pre_transforms = list(plan.get("pre_transforms") or [])

    # Canonicalize every target path up-front
    canonical_targets: dict[str, str] = {}
    target_meta_opts: dict[str, dict] = {}
    for unit in ordered_units:
        c_path = canonicalize_target_path(str(unit["target"]["path"]), allowed_roots=allowed_roots)
        canonical_targets[unit["id"]] = c_path
        target_meta_opts.setdefault(c_path, unit["target"])

    for tr in pre_transforms:
        c_path = canonicalize_target_path(str(tr["target_path"]), allowed_roots=allowed_roots)
        tr["_canonical_path"] = c_path
        target_meta_opts.setdefault(
            c_path,
            {
                "path": c_path,
                "format": tr.get("format", "raw"),
                "create_if_missing": bool(tr.get("create_if_missing", False)),
                "default_mode": tr.get("default_mode"),
                "owner_reference": tr.get("owner_reference"),
            },
        )

    # Detect overlapping operations across distinct selected units
    detect_overlapping_operations(ordered_units, canonical_targets)

    # Validate XML operations against policy BEFORE touching endpoint files
    xml_policies = policy.get("xml_policies") or []
    kv_policies = policy.get("kv_policies") or []
    for unit in ordered_units:
        if unit["target"]["format"] == "xml":
            xpol = match_policy_rule(canonical_targets[unit["id"]], xml_policies)
            validate_xml_operation_against_policy(unit, xpol)

    with TransactionLock(lock_file, timeout_seconds=lock_timeout, transaction_id=transaction_id):
        # 1. Read every target file & capture initial concurrency fingerprints
        all_targets = sorted(target_meta_opts.keys())
        initial_fps: dict[str, dict] = {}
        original_contents: dict[str, str] = {}
        working_contents: dict[str, str] = {}
        target_desired_absent: dict[str, bool] = {p: False for p in all_targets}

        for c_path in all_targets:
            fp = capture_file_fingerprint(c_path)
            if fp["islnk"]:
                raise ValueError(f"Refusing to modify symlinked target file '{c_path}'.")
            if fp["exists"] and not fp["isreg"]:
                raise ValueError(f"Refusing to modify non-regular target file '{c_path}'.")
            if not fp["exists"] and not bool(target_meta_opts[c_path].get("create_if_missing", False)):
                raise FileNotFoundError(f"Required target file does not exist: '{c_path}'.")
            initial_fps[c_path] = fp
            if fp["exists"]:
                with open(c_path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            else:
                text = ""
            original_contents[c_path] = text
            working_contents[c_path] = text

        # 2. Execute specialized pre-transforms in-memory inside the same transaction
        transform_notes: list[str] = []
        restart_required_by_target: dict[str, bool] = {}
        applied_pre_transforms: list[str] = []

        for tr in pre_transforms:
            c_path = tr["_canonical_path"]
            new_text, tr_changed, tr_absent, notes = run_pre_transform(tr, working_contents[c_path], c_path)
            working_contents[c_path] = "" if tr_absent else new_text
            target_desired_absent[c_path] = tr_absent
            transform_notes.extend(notes)
            if tr_changed:
                applied_pre_transforms.append(str(tr.get("id", "pre_transform")))
                if bool(tr.get("restart_required", True)):
                    restart_required_by_target[c_path] = True

        # 3. Execute selected declarative units in topological order
        effective_kv_by_target: dict[str, dict[str, str]] = {}
        applied_units: list[str] = []
        changed_units: list[str] = []

        for unit in ordered_units:
            uid = unit["id"]
            c_path = canonical_targets[uid]
            fmt = unit["target"]["format"]
            before_unit = working_contents[c_path]

            if fmt == "xml":
                cur_text = before_unit
                for op in unit.get("operations") or []:
                    cur_text = apply_xml_operation(cur_text, op, uid)
                working_contents[c_path] = cur_text
                target_desired_absent[c_path] = False
            elif fmt == "kv":
                kv_pol = match_policy_rule(c_path, kv_policies)
                cur_text, eff_kv = apply_kv_unit(before_unit, unit, kv_pol, enforce_security_locks=enforce_locks)
                working_contents[c_path] = cur_text
                target_desired_absent[c_path] = False
                effective_kv_by_target.setdefault(c_path, {}).update(eff_kv)

            applied_units.append(uid)
            if working_contents[c_path] != before_unit:
                changed_units.append(uid)
                if bool(unit.get("restart_required", True)):
                    restart_required_by_target[c_path] = True

        # 4. Verify XML policy & protected AST fingerprints after all transforms + units
        for c_path in all_targets:
            if target_meta_opts[c_path].get("format") == "xml" and not target_desired_absent[c_path]:
                xpol = match_policy_rule(c_path, xml_policies)
                verify_rendered_xml_against_policy(original_contents[c_path], working_contents[c_path], xpol)

        # 5. Compute diffs & change summary
        changed_targets: list[str] = []
        diffs: dict[str, str] = {}
        for c_path in all_targets:
            fp = initial_fps[c_path]
            if target_desired_absent[c_path]:
                changed = bool(fp["exists"])
                diffs[c_path] = unified_diff_text(original_contents[c_path], "", c_path.lstrip("/")) if changed else ""
            else:
                changed = (not fp["exists"] and bool(working_contents[c_path])) or (
                    fp["exists"] and working_contents[c_path] != original_contents[c_path]
                )
                diffs[c_path] = unified_diff_text(original_contents[c_path], working_contents[c_path], c_path.lstrip("/"))
            if changed:
                changed_targets.append(c_path)

        any_changed = bool(changed_targets)
        restart_required = any(restart_required_by_target.get(p, False) for p in changed_targets)

        # 6. Run pluggable staged validator on candidate temp files BEFORE touching live paths
        staged_validator = plan.get("staged_validator") or {}
        staged_validation: dict = {"executed": False, "passed": True, "details": {}}
        if staged_validator and (any_changed or bool(plan.get("always_validate_staged", False))):
            tmp_dir = tempfile.mkdtemp(prefix="soc5-engine-stage-")
            os.chmod(tmp_dir, 0o700)
            try:
                staged_files: dict[str, str] = {}
                live_map: dict[str, str] = {}
                for idx, c_path in enumerate(all_targets):
                    if target_desired_absent[c_path]:
                        continue
                    staged_path = os.path.join(tmp_dir, f"{idx}_{os.path.basename(c_path)}")
                    with open(staged_path, "w", encoding="utf-8") as fh:
                        fh.write(working_contents[c_path])
                    os.chmod(staged_path, 0o444)
                    staged_files[c_path] = staged_path
                    live_map[c_path] = c_path
                if staged_files:
                    staged_validation = run_staged_validator(staged_validator, staged_files, live_map)
                    if not staged_validation["passed"]:
                        return {
                            "ok": False,
                            "error": "Staged validation failed; live configuration files untouched.",
                            "changed": False,
                            "restart_required": False,
                            "selected_units": applied_units,
                            "changed_units": [],
                            "changed_files": [],
                            "staged_validation": staged_validation,
                            "diffs": diffs,
                        }
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        if check_mode or not any_changed:
            return {
                "ok": True,
                "check_mode": check_mode,
                "changed": any_changed,
                "restart_required": restart_required,
                "selected_units": applied_units,
                "changed_units": changed_units,
                "applied_pre_transforms": applied_pre_transforms,
                "changed_files": changed_targets,
                "backup_dir": "",
                "notes": transform_notes,
                "effective_kv": effective_kv_by_target,
                "staged_validation": staged_validation,
                "diffs": diffs,
            }

        # 7. Re-verify pre-write concurrency fingerprints inside the lock immediately before backup/write
        for c_path in changed_targets:
            assert_unchanged_fingerprint(c_path, initial_fps[c_path])

        # 8. Create 0700 timestamped backup with SHA-256 & full metadata manifest
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        os.makedirs(backup_root, mode=0o700, exist_ok=True)
        backup_dir = tempfile.mkdtemp(prefix=f"{ts}-{os.getpid()}-", dir=backup_root)
        os.chmod(backup_dir, 0o700)

        manifest = {
            "api_version": "soc5.backup/v1",
            "created_utc": ts,
            "selected_units": applied_units,
            "applied_pre_transforms": applied_pre_transforms,
            "files": [],
        }
        for idx, c_path in enumerate(changed_targets):
            fp = initial_fps[c_path]
            entry = dict(fp)
            entry["path"] = c_path
            if fp["exists"]:
                bpath = os.path.join(backup_dir, f"{idx}_{os.path.basename(c_path)}")
                shutil.copy2(c_path, bpath)
                os.chmod(bpath, 0o600)
                entry["backup_file"] = bpath
            manifest["files"].append(entry)

        manifest_path = os.path.join(backup_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
        os.chmod(manifest_path, 0o600)

        # 9. Atomic replacement (or removal) preserving exact uid/gid/mode
        for c_path in changed_targets:
            if target_desired_absent[c_path]:
                if os.path.exists(c_path):
                    os.unlink(c_path)
                continue
            fp = initial_fps[c_path]
            if fp["exists"]:
                uid, gid, mode = int(fp["uid"]), int(fp["gid"]), int(fp["mode"])
            else:
                opts = target_meta_opts[c_path]
                raw_mode = opts.get("default_mode")
                parsed_mode = int(str(raw_mode), 8) if raw_mode is not None else None
                uid, gid, mode = resolve_new_file_metadata(opts.get("owner_reference"), parsed_mode)
            atomic_write_file(c_path, working_contents[c_path], uid, gid, mode)

        return {
            "ok": True,
            "check_mode": False,
            "changed": True,
            "restart_required": restart_required,
            "selected_units": applied_units,
            "changed_units": changed_units,
            "applied_pre_transforms": applied_pre_transforms,
            "changed_files": changed_targets,
            "backup_dir": backup_dir,
            "notes": transform_notes,
            "effective_kv": effective_kv_by_target,
            "staged_validation": staged_validation,
            "diffs": diffs,
        }


def verified_rollback(
    backup_dir: str,
    lock_file: str | None = None,
    lock_timeout: float = 30.0,
    transaction_id: str | None = None,
) -> dict:
    """Restore all backed-up files + metadata atomically and verify SHA-256 & modes."""
    manifest_path = os.path.join(backup_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Rollback manifest not found: '{manifest_path}'.")
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    effective_lock = lock_file or os.path.join(os.path.dirname(backup_dir), ".soc5-config-engine.lock")
    restored: list[str] = []
    removed: list[str] = []
    verification_errors: list[str] = []

    with TransactionLock(effective_lock, timeout_seconds=lock_timeout, transaction_id=transaction_id):
        for entry in manifest.get("files") or []:
            dest = entry["path"]
            if entry.get("exists"):
                bfile = entry["backup_file"]
                with open(bfile, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
                atomic_write_file(
                    dest,
                    content,
                    int(entry["uid"]),
                    int(entry["gid"]),
                    int(entry["mode"]),
                    mtime_ns=entry.get("mtime_ns"),
                )
                restored.append(dest)
                # Strict post-restore checksum & metadata verification
                after = capture_file_fingerprint(dest)
                if after["sha256"] != entry["sha256"]:
                    verification_errors.append(
                        f"Checksum mismatch after rollback on '{dest}': expected {entry['sha256']}, got {after['sha256']}."
                    )
                if after["mode"] != int(entry["mode"]):
                    verification_errors.append(
                        f"Mode mismatch after rollback on '{dest}': expected {oct(entry['mode'])}, got {oct(after['mode'])}."
                    )
                if os.geteuid() == 0 and (after["uid"] != int(entry["uid"]) or after["gid"] != int(entry["gid"])):
                    verification_errors.append(
                        f"Ownership mismatch after rollback on '{dest}': expected {entry['uid']}:{entry['gid']}, "
                        f"got {after['uid']}:{after['gid']}."
                    )
            else:
                if os.path.exists(dest) or os.path.islink(dest):
                    os.unlink(dest)
                    removed.append(dest)
                if os.path.exists(dest) or os.path.islink(dest):
                    verification_errors.append(f"Failed to remove newly created file '{dest}' during rollback.")

    files_verified = len(verification_errors) == 0
    return {
        "ok": files_verified,
        "files_verified": files_verified,
        "backup_dir": backup_dir,
        "restored": restored,
        "removed": removed,
        "verification_errors": verification_errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Generic Declarative Configuration Engine.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan-b64", help="Base64-encoded UTF-8 JSON transaction plan.")
    mode.add_argument("--plan-json", help="JSON string transaction plan.")
    mode.add_argument("--plan-file", help="Path to JSON transaction plan file.")
    mode.add_argument("--rollback", metavar="BACKUP_DIR", help="Atomically restore and verify backup manifest.")
    mode.add_argument("--acquire-lease", metavar="LOCK_FILE", help="Acquire cross-step endpoint transaction lease.")
    mode.add_argument("--release-lease", metavar="LOCK_FILE", help="Release cross-step endpoint transaction lease.")
    parser.add_argument("--check", action="store_true", help="Dry-run mode: validate staged configs and emit diffs only.")
    parser.add_argument("--lock-file", default=None, help="Optional lock file path for --rollback.")
    parser.add_argument("--transaction-id", default=None, help="Transaction lease owner ID.")
    parser.add_argument("--lease-ttl", type=float, default=600.0, help="Lease TTL in seconds.")
    parser.add_argument("--lock-timeout", type=float, default=30.0, help="Lock acquisition timeout in seconds.")
    args = parser.parse_args()

    try:
        if args.acquire_lease:
            res = acquire_transaction_lease(
                args.acquire_lease,
                transaction_id=args.transaction_id or "",
                ttl_seconds=args.lease_ttl,
                timeout_seconds=args.lock_timeout,
            )
            sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
            return 0 if res.get("ok") else 1

        if args.release_lease:
            res = release_transaction_lease(
                args.release_lease,
                transaction_id=args.transaction_id or "",
                timeout_seconds=args.lock_timeout,
            )
            sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
            return 0 if res.get("ok") else 1

        if args.rollback:
            res = verified_rollback(
                args.rollback,
                lock_file=args.lock_file,
                lock_timeout=args.lock_timeout,
                transaction_id=args.transaction_id,
            )
            sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
            return 0 if res.get("ok") else 1

        if args.plan_b64:
            plan = json.loads(base64.b64decode(args.plan_b64).decode("utf-8"))
        elif args.plan_json:
            plan = json.loads(args.plan_json)
        else:
            with open(args.plan_file, "r", encoding="utf-8") as fh:
                plan = json.load(fh)

        if args.transaction_id and not plan.get("transaction_id"):
            plan["transaction_id"] = args.transaction_id

        res = execute_transaction(plan, check_mode=args.check)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        return fail_json(str(exc))


if __name__ == "__main__":
    sys.exit(main())
