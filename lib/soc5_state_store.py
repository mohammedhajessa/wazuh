#!/usr/bin/env python3
"""SOC5 Shared Endpoint State Registry & Provenance Library (stdlib-only).

Maintains `/var/lib/soc5/state.json` (`api_version: soc5.state/v1`, `0600 root:root`)
with exclusive `fcntl.flock` locking and atomic writes.

Shared by:
- `roles/soc5_pkg_manager`
- `roles/soc5_artifact_manager`
- `roles/soc5_service_manager`
- `roles/soc5_feature_manager` (Slice 5)
- `roles/soc5_tool_manager` (future Slice 6)

Core Provenance & Reference-Count Invariants:
1. Every managed resource (`package:*`, `service:*`, `timer:*`, `artifact:*`) records both
   its `provenance` (`soc5_created` vs `pre_existing`), its `pre_existing_state`, and its
   `owners` / `active_owners` reference lists.
2. Original `pre_existing` provenance is IMMUTABLE once captured and can never be
   downgraded to `soc5_created`.
3. `pre_existing` or untracked resources are NEVER removed, stopped, or disabled
   automatically.
4. `soc5_created` resources shared by multiple owners (`refcount > 0`) are NEVER removed,
   stopped, or disabled while any other owner still references them.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import fcntl
import json
import os
import re
import sys
import tempfile
import time
from contextlib import contextmanager
from typing import Iterator

SUPPORTED_STATE_API = "soc5.state/v1"
DEFAULT_STATE_FILE = "/var/lib/soc5/state.json"
OWNER_REF_RE = re.compile(r"^(feature|script|tool|config):[a-z0-9][a-z0-9_-]*$")
VALID_RESOURCE_TYPES = frozenset({"package", "service", "timer", "artifact"})


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_owner_ref(owner_ref: str) -> str:
    ref = str(owner_ref or "").strip()
    if not OWNER_REF_RE.match(ref):
        raise ValueError(
            f"Invalid owner_ref '{ref}' (expected '<feature|script|tool|config>:<id>')."
        )
    return ref


def make_resource_key(resource_type: str, name: str) -> str:
    rtype = str(resource_type or "").strip().lower()
    if rtype not in VALID_RESOURCE_TYPES:
        raise ValueError(f"Unsupported resource_type '{rtype}' (expected {sorted(VALID_RESOURCE_TYPES)}).")
    rname = str(name or "").strip()
    if not rname:
        raise ValueError(f"Resource name for type '{rtype}' cannot be empty.")
    if rtype == "artifact":
        if not os.path.isabs(rname) or ".." in rname.split("/"):
            raise ValueError(f"Artifact resource name must be an absolute normalized path without '..': '{rname}'.")
        rname = os.path.normpath(rname)
    return f"{rtype}:{rname}"


def empty_state() -> dict:
    return {
        "api_version": SUPPORTED_STATE_API,
        "updated_at": utc_now_iso(),
        "units": {},
        "resources": {},
    }


def _atomic_write_json(path: str, payload: dict) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".soc5-state-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


@contextmanager
def state_lock(state_file: str, timeout_seconds: float = 30.0) -> Iterator[None]:
    """Acquire an exclusive flock for safe state.json read-modify-write operations."""
    abs_path = os.path.abspath(state_file)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    lock_path = f"{abs_path}.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + float(timeout_seconds)
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {timeout_seconds}s waiting for SOC5 state lock '{lock_path}'."
                    )
                time.sleep(0.05)
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def load_state(state_file: str = DEFAULT_STATE_FILE) -> dict:
    if not os.path.exists(state_file):
        return empty_state()
    if os.path.islink(state_file):
        raise ValueError(f"Refusing to load symlinked SOC5 state file '{state_file}'.")
    with open(state_file, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("api_version") != SUPPORTED_STATE_API:
        raise ValueError(
            f"Unsupported or corrupt SOC5 state file '{state_file}' "
            f"(api_version={data.get('api_version') if isinstance(data, dict) else None!r})."
        )
    data.setdefault("units", {})
    data.setdefault("resources", {})
    return data


def save_state(state_file: str, state: dict) -> None:
    if os.path.islink(state_file):
        raise ValueError(f"Refusing to overwrite symlinked SOC5 state file '{state_file}'.")
    out = copy.deepcopy(state)
    out["api_version"] = SUPPORTED_STATE_API
    out["updated_at"] = utc_now_iso()
    _atomic_write_json(state_file, out)


def register_resource(
    state: dict,
    resource_type: str,
    name: str,
    owner_ref: str,
    pre_existing: bool,
    pre_existing_state: dict | None = None,
    active: bool = True,
    metadata: dict | None = None,
) -> dict:
    """Register or add an owner reference to a tracked resource while preserving provenance."""
    owner = validate_owner_ref(owner_ref)
    key = make_resource_key(resource_type, name)
    resources = state.setdefault("resources", {})
    now = utc_now_iso()

    existing = resources.get(key)
    if existing is not None:
        # Original provenance (especially pre_existing) is IMMUTABLE once captured!
        owners = list(existing.get("owners") or [])
        if owner not in owners:
            owners.append(owner)
        existing["owners"] = owners

        active_owners = list(existing.get("active_owners") or [])
        if active and owner not in active_owners:
            active_owners.append(owner)
        existing["active_owners"] = active_owners

        if metadata:
            merged_meta = dict(existing.get("metadata") or {})
            merged_meta.update(metadata)
            existing["metadata"] = merged_meta
        existing["updated_at"] = now
        return copy.deepcopy(existing)

    provenance = "pre_existing" if bool(pre_existing) else "soc5_created"
    entry = {
        "type": str(resource_type).strip().lower(),
        "name": key.split(":", 1)[1],
        "provenance": provenance,
        "pre_existing_state": copy.deepcopy(pre_existing_state or {}),
        "owners": [owner],
        "active_owners": [owner] if active else [],
        "metadata": copy.deepcopy(metadata or {}),
        "recorded_at": now,
        "updated_at": now,
    }
    resources[key] = entry
    return copy.deepcopy(entry)


def evaluate_removal(state: dict, resource_type: str, name: str, owner_ref: str) -> dict:
    """Decide whether a package/artifact/unit file may be removed for `owner_ref`."""
    owner = validate_owner_ref(owner_ref)
    key = make_resource_key(resource_type, name)
    entry = (state.get("resources") or {}).get(key)

    if entry is None:
        return {
            "resource_key": key,
            "allowed": False,
            "reason": "untracked_external_resource",
            "provenance": "untracked",
            "remaining_owners": [],
            "refcount_after": 0,
        }

    provenance = str(entry.get("provenance") or "pre_existing")
    owners = list(entry.get("owners") or [])
    remaining = [o for o in owners if o != owner]

    if provenance != "soc5_created":
        return {
            "resource_key": key,
            "allowed": False,
            "reason": "pre_existing_resource_protected",
            "provenance": provenance,
            "remaining_owners": remaining,
            "refcount_after": len(remaining),
        }

    if remaining:
        return {
            "resource_key": key,
            "allowed": False,
            "reason": "shared_resource_still_referenced",
            "provenance": provenance,
            "remaining_owners": remaining,
            "refcount_after": len(remaining),
        }

    return {
        "resource_key": key,
        "allowed": True,
        "reason": "soc5_created_zero_remaining_owners",
        "provenance": provenance,
        "remaining_owners": [],
        "refcount_after": 0,
    }


def evaluate_service_stop_disable(state: dict, resource_type: str, name: str, owner_ref: str) -> dict:
    """Decide whether a systemd service or timer may be stopped/disabled for `owner_ref`."""
    owner = validate_owner_ref(owner_ref)
    key = make_resource_key(resource_type, name)
    entry = (state.get("resources") or {}).get(key)

    if entry is None:
        return {
            "resource_key": key,
            "allowed_stop": False,
            "allowed_disable": False,
            "reason": "untracked_external_service",
            "provenance": "untracked",
            "remaining_active_owners": [],
            "remaining_owners": [],
        }

    provenance = str(entry.get("provenance") or "pre_existing")
    owners = list(entry.get("owners") or [])
    active_owners = list(entry.get("active_owners") or [])
    remaining_owners = [o for o in owners if o != owner]
    remaining_active = [o for o in active_owners if o != owner]

    if provenance != "soc5_created":
        return {
            "resource_key": key,
            "allowed_stop": False,
            "allowed_disable": False,
            "reason": "pre_existing_service_protected",
            "provenance": provenance,
            "remaining_active_owners": remaining_active,
            "remaining_owners": remaining_owners,
        }

    if remaining_active:
        return {
            "resource_key": key,
            "allowed_stop": False,
            "allowed_disable": False,
            "reason": "shared_service_still_active_for_other_owners",
            "provenance": provenance,
            "remaining_active_owners": remaining_active,
            "remaining_owners": remaining_owners,
        }

    return {
        "resource_key": key,
        "allowed_stop": True,
        "allowed_disable": True,
        "reason": "soc5_created_zero_remaining_active_owners",
        "provenance": provenance,
        "remaining_active_owners": [],
        "remaining_owners": remaining_owners,
    }


def release_resource_owner(
    state: dict,
    resource_type: str,
    name: str,
    owner_ref: str,
    deactivate_only: bool = False,
    remove_if_unowned: bool = False,
) -> dict | None:
    """Release an owner's active (and optionally full) reference on a tracked resource."""
    owner = validate_owner_ref(owner_ref)
    key = make_resource_key(resource_type, name)
    resources = state.setdefault("resources", {})
    entry = resources.get(key)
    if entry is None:
        return None

    active_owners = [o for o in (entry.get("active_owners") or []) if o != owner]
    entry["active_owners"] = active_owners

    if not deactivate_only:
        owners = [o for o in (entry.get("owners") or []) if o != owner]
        entry["owners"] = owners

    entry["updated_at"] = utc_now_iso()

    if remove_if_unowned and not entry.get("owners"):
        del resources[key]
        return None
    return copy.deepcopy(entry)


def set_unit_state(
    state: dict,
    owner_ref: str,
    status: str,
    version: str = "",
    metadata: dict | None = None,
) -> dict:
    owner = validate_owner_ref(owner_ref)
    kind, uid = owner.split(":", 1)
    units = state.setdefault("units", {})
    now = utc_now_iso()
    cur = units.get(owner) or {"kind": kind, "id": uid, "installed_at": now}
    cur["status"] = str(status).strip()
    if version:
        cur["version"] = str(version)
    cur["updated_at"] = now
    if metadata is not None:
        merged = dict(cur.get("metadata") or {})
        merged.update(metadata)
        cur["metadata"] = merged
    units[owner] = cur
    return copy.deepcopy(cur)


def remove_unit_state(state: dict, owner_ref: str) -> None:
    owner = validate_owner_ref(owner_ref)
    (state.get("units") or {}).pop(owner, None)


def list_active_units(state: dict, kind: str | None = None) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for ref, info in (state.get("units") or {}).items():
        if kind and info.get("kind") != kind:
            continue
        if info.get("status") not in ("removed", ""):
            out[ref] = copy.deepcopy(info)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Shared State Registry & Provenance CLI.")
    parser.add_argument("--state-file", default=DEFAULT_STATE_FILE, help="Path to state.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("dump", help="Print current state JSON")

    p_snap = sub.add_parser("snapshot", help="Save a snapshot of current state.json")
    p_snap.add_argument("--out", required=True)

    p_rest = sub.add_parser("restore", help="Restore state.json from snapshot")
    p_rest.add_argument("--snapshot", required=True)

    p_unit = sub.add_parser("set-unit", help="Update unit lifecycle status")
    p_unit.add_argument("--owner-ref", required=True)
    p_unit.add_argument("--status", required=True)
    p_unit.add_argument("--version", default="")
    p_unit.add_argument("--metadata-json", default="{}")

    p_rm_unit = sub.add_parser("remove-unit", help="Remove unit entry from state")
    p_rm_unit.add_argument("--owner-ref", required=True)

    args = parser.parse_args()
    try:
        if args.cmd == "dump":
            st = load_state(args.state_file)
            sys.stdout.write(json.dumps({"ok": True, "state": st}, sort_keys=True) + "\n")
            return 0
        if args.cmd == "snapshot":
            with state_lock(args.state_file):
                existed = os.path.exists(args.state_file)
                st = load_state(args.state_file)
                _atomic_write_json(args.out, {"existed": existed, "state": st})
            sys.stdout.write(json.dumps({"ok": True, "snapshot": args.out, "existed": existed}, sort_keys=True) + "\n")
            return 0
        if args.cmd == "restore":
            with open(args.snapshot, "r", encoding="utf-8") as fh:
                snap = json.load(fh)
            with state_lock(args.state_file):
                if snap.get("existed"):
                    save_state(args.state_file, snap["state"])
                elif os.path.exists(args.state_file):
                    os.unlink(args.state_file)
            sys.stdout.write(json.dumps({"ok": True, "restored": True}, sort_keys=True) + "\n")
            return 0
        if args.cmd == "set-unit":
            meta = json.loads(args.metadata_json or "{}")
            with state_lock(args.state_file):
                st = load_state(args.state_file)
                rec = set_unit_state(st, args.owner_ref, args.status, version=args.version, metadata=meta)
                save_state(args.state_file, st)
            sys.stdout.write(json.dumps({"ok": True, "unit": rec}, sort_keys=True) + "\n")
            return 0
        if args.cmd == "remove-unit":
            with state_lock(args.state_file):
                st = load_state(args.state_file)
                remove_unit_state(st, args.owner_ref)
                save_state(args.state_file, st)
            sys.stdout.write(json.dumps({"ok": True, "removed": args.owner_ref}, sort_keys=True) + "\n")
            return 0
        return 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
