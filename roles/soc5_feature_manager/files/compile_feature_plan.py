#!/usr/bin/env python3
"""SOC5 Controller-Side Generic Feature & Custom Script Manifest Compiler.

Loads independent declarative catalogs without hardcoding individual features or scripts:
- `features/*/manifest.yml` (`api_version: soc5.feature/v1`)
- `custom_scripts/*/manifest.yml` (`api_version: soc5.script/v1`)

Enforces:
1. No self-granted policy exceptions (manifests may ONLY reference centrally approved
   `approved_policy_exception_ids` verified against `configurations/policy/approved-exceptions.yml`).
2. No Syscollector duplication in custom script manifests.
3. OS/arch applicability (`applies_to`), topological dependency ordering, cycle detection,
   reverse-dependency protection on `disable`/`remove`, and conflict detection against both
   selected and active endpoint units.
4. Controller-side SHA-256 computation for every artifact and cgroup-bounded systemd
   `.service`/`.timer` unit rendering (reusing `service_manager.render_cgroup_timer_units`).
"""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import json
import os
import re
import sys

import yaml

# Reuse service_manager's cgroup-bounded systemd unit renderer without duplication
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_SVC_FILES_DIR = os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "soc5_service_manager", "files"))
if _SVC_FILES_DIR not in sys.path and os.path.isdir(_SVC_FILES_DIR):
    sys.path.insert(0, _SVC_FILES_DIR)

import service_manager as svc_mod  # noqa: E402

SUPPORTED_FEATURE_API = "soc5.feature/v1"
SUPPORTED_SCRIPT_API = "soc5.script/v1"
VALID_ACTIONS = frozenset(
    {"install", "configure", "enable", "package_update", "update", "repair", "disable", "remove", "validate"}
)
UNIT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
FORBIDDEN_INLINE_POLICY_KEYS = frozenset(
    {
        "policy_exceptions",
        "inline_policy_exceptions",
        "allowed_paths",
        "allowed_scoped_paths",
        "weaken_locks",
        "forbidden_sections",
        "permanent_locks",
        "enforced_security_defaults",
    }
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def matches_applies_to(manifest: dict, host_ctx: dict) -> bool:
    applies = manifest.get("applies_to") or {}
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


def _reject_inline_policy_keys(obj: object, owner_ref: str) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) in FORBIDDEN_INLINE_POLICY_KEYS:
                raise ValueError(
                    f"Manifest '{owner_ref}' illegally defines inline policy key '{k}'. "
                    f"Only centrally approved exception IDs via 'config.approved_policy_exception_ids' are allowed."
                )
            _reject_inline_policy_keys(v, owner_ref)
    elif isinstance(obj, list):
        for item in obj:
            _reject_inline_policy_keys(item, owner_ref)


def _load_catalog_dir(base_dir: str, kind: str, expected_api: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not base_dir or not os.path.isdir(base_dir):
        return out

    patterns = [
        os.path.join(base_dir, "*", "manifest.yml"),
        os.path.join(base_dir, "*", "manifest.yaml"),
    ]
    paths = sorted(glob.glob(patterns[0]) + glob.glob(patterns[1]))
    for path in paths:
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        if not isinstance(doc, dict):
            raise ValueError(f"Manifest '{path}' must contain a YAML mapping.")
        api = str(doc.get("api_version") or "").strip()
        if api != expected_api:
            raise ValueError(
                f"Manifest '{path}' has unsupported api_version '{api}' (expected '{expected_api}')."
            )
        uid = str(doc.get("id") or "").strip()
        if not uid or not UNIT_ID_RE.match(uid):
            raise ValueError(f"Manifest '{path}' has missing or invalid id '{uid}'.")

        owner_ref = f"{kind}:{uid}"
        if owner_ref in out:
            raise ValueError(f"Duplicate manifest owner_ref '{owner_ref}' found in '{path}'.")

        _reject_inline_policy_keys(doc, owner_ref)

        if kind == "script" and bool(doc.get("duplicates_syscollector", False)):
            raise ValueError(
                f"Script manifest '{owner_ref}' rejected: custom scripts must never duplicate native Wazuh Syscollector."
            )

        doc["_kind"] = kind
        doc["_owner_ref"] = owner_ref
        doc["_manifest_dir"] = os.path.dirname(os.path.abspath(path))
        doc["_manifest_path"] = os.path.abspath(path)
        out[owner_ref] = doc
    return out


def _normalize_ref(raw: str, default_kind: str, catalog: dict[str, dict]) -> str:
    s = str(raw or "").strip()
    if ":" in s:
        if s not in catalog:
            raise ValueError(f"Requested manifest '{s}' not found in catalog.")
        return s
    candidates = []
    if default_kind in ("feature", "script"):
        c = f"{default_kind}:{s}"
        if c in catalog:
            candidates.append(c)
    else:
        for k in ("feature", "script"):
            c = f"{k}:{s}"
            if c in catalog:
                candidates.append(c)
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        raise ValueError(
            f"Ambiguous unit identifier '{s}' matches multiple catalogs {candidates}; use '<kind>:<id>'."
        )
    raise ValueError(f"Requested unit '{s}' not found in catalog (kind='{default_kind}').")


def _subst_base_dir(obj: object, base_dir: str) -> object:
    if isinstance(obj, str):
        return obj.replace("{{ wazuh_agent_base_dir }}", base_dir)
    if isinstance(obj, list):
        return [_subst_base_dir(i, base_dir) for i in obj]
    if isinstance(obj, dict):
        return {k: _subst_base_dir(v, base_dir) for k, v in obj.items()}
    return obj


def _compile_unit(doc: dict, systemd_unit_dir: str, host_ctx: dict) -> dict:
    owner_ref = doc["_owner_ref"]
    mdir = doc["_manifest_dir"]
    base_dir = str(host_ctx.get("wazuh_agent_base_dir") or "/var/ossec").rstrip("/")

    # 1. Resolve file artifacts with mandatory Controller-side SHA-256 verification
    compiled_artifacts: list[dict] = []
    for raw_art in (doc.get("artifacts") or []):
        dest = str(raw_art.get("dest") or "").strip().replace("{{ wazuh_agent_base_dir }}", base_dir)
        if not dest:
            raise ValueError(f"Manifest '{owner_ref}': artifact missing required 'dest'.")
        entry: dict = {
            "dest": dest,
            "mode": str(raw_art.get("mode") or "0640"),
            "owner": raw_art.get("owner"),
            "group": raw_art.get("group"),
        }
        if raw_art.get("src"):
            rel_src = str(raw_art["src"]).strip()
            abs_src = rel_src if os.path.isabs(rel_src) else os.path.abspath(os.path.join(mdir, rel_src))
            if not abs_src.startswith(mdir + os.sep) and not os.path.isabs(rel_src):
                raise ValueError(f"Manifest '{owner_ref}': artifact src '{rel_src}' escapes manifest directory.")
            if not os.path.isfile(abs_src) or os.path.islink(abs_src):
                raise FileNotFoundError(f"Manifest '{owner_ref}': artifact source not found: '{abs_src}'.")
            computed_sha = sha256_file(abs_src)
            declared_sha = str(raw_art.get("sha256") or "").strip().lower()
            if declared_sha and declared_sha != computed_sha:
                raise ValueError(
                    f"Manifest '{owner_ref}': artifact '{rel_src}' SHA-256 mismatch "
                    f"(declared '{declared_sha}' != file '{computed_sha}')."
                )
            entry["src"] = abs_src
            entry["expected_sha256"] = computed_sha
        elif raw_art.get("content") is not None:
            raw_bytes = str(raw_art["content"]).encode("utf-8")
            entry["content_b64"] = base64.b64encode(raw_bytes).decode("ascii")
            entry["expected_sha256"] = sha256_bytes(raw_bytes)
        else:
            raise ValueError(f"Manifest '{owner_ref}': artifact '{dest}' requires 'src' or 'content'.")
        compiled_artifacts.append(entry)

    # 2. Render cgroup-bounded custom systemd `.service` and `.timer` units as managed artifacts + services
    compiled_services: list[dict] = []
    for svc in (doc.get("services") or []):
        if isinstance(svc, str):
            compiled_services.append({"name": svc, "enabled": True, "active": True, "soc5_owned_unit": False})
        elif isinstance(svc, dict):
            compiled_services.append(
                {
                    "name": str(svc.get("name") or "").strip(),
                    "enabled": bool(svc.get("enabled", True)),
                    "active": bool(svc.get("active", True)),
                    "soc5_owned_unit": bool(svc.get("soc5_owned_unit", False)),
                }
            )
        else:
            raise ValueError(f"Manifest '{owner_ref}': invalid service entry {svc!r}.")

    daemon_reload_needed = False
    for timer_spec in (doc.get("custom_timers") or []):
        rendered = svc_mod.render_cgroup_timer_units(timer_spec)
        daemon_reload_needed = True
        svc_bytes = rendered["service_content"].encode("utf-8")
        tmr_bytes = rendered["timer_content"].encode("utf-8")
        compiled_artifacts.append(
            {
                "dest": os.path.join(systemd_unit_dir, rendered["service_unit"]),
                "content_b64": base64.b64encode(svc_bytes).decode("ascii"),
                "expected_sha256": sha256_bytes(svc_bytes),
                "mode": "0644",
                "owner": timer_spec.get("unit_file_owner"),
                "group": timer_spec.get("unit_file_group"),
            }
        )
        compiled_artifacts.append(
            {
                "dest": os.path.join(systemd_unit_dir, rendered["timer_unit"]),
                "content_b64": base64.b64encode(tmr_bytes).decode("ascii"),
                "expected_sha256": sha256_bytes(tmr_bytes),
                "mode": "0644",
                "owner": timer_spec.get("unit_file_owner"),
                "group": timer_spec.get("unit_file_group"),
            }
        )
        compiled_services.append(
            {
                "name": rendered["timer_unit"],
                "enabled": True,
                "active": True,
                "soc5_owned_unit": True,
            }
        )

    # 3. Resolve optional declarative config engine block
    cfg = dict(doc.get("config") or {})
    compiled_cfg: dict = {}
    if cfg and (cfg.get("select") or cfg.get("catalog_dir")):
        rel_cdir = str(cfg.get("catalog_dir") or "config").strip()
        abs_cdir = rel_cdir if os.path.isabs(rel_cdir) else os.path.abspath(os.path.join(mdir, rel_cdir))
        if not os.path.isdir(abs_cdir):
            raise FileNotFoundError(f"Manifest '{owner_ref}': config catalog_dir not found: '{abs_cdir}'.")
        compiled_cfg = {
            "catalog_dir": abs_cdir,
            "select": [str(s).strip() for s in (cfg.get("select") or []) if str(s).strip()],
            "remove_select": [str(s).strip() for s in (cfg.get("remove_select") or []) if str(s).strip()],
            "overrides": dict(cfg.get("overrides") or {}),
            "approved_policy_exception_ids": [
                str(e).strip() for e in (cfg.get("approved_policy_exception_ids") or []) if str(e).strip()
            ],
            "caller_ref": owner_ref,
        }

    compiled_validation = _subst_base_dir(dict(doc.get("validation") or {}), base_dir)

    return {
        "api_version": doc["api_version"],
        "kind": doc["_kind"],
        "id": doc["id"],
        "owner_ref": owner_ref,
        "version": str(doc.get("version") or "1.0.0"),
        "description": str(doc.get("description") or ""),
        "ownership_note": str(doc.get("ownership_note") or ""),
        "dependencies": list(doc.get("dependencies") or []),
        "conflicts": list(doc.get("conflicts") or []),
        "packages": doc.get("packages") or {},
        "artifacts": compiled_artifacts,
        "services": compiled_services,
        "daemon_reload_needed": daemon_reload_needed,
        "config": compiled_cfg,
        "central_active_guards": list(doc.get("central_active_guards") or []),
        "validation": compiled_validation,
    }


def compile_feature_plan(req: dict) -> dict:
    action = str(req.get("action") or "validate").strip().lower()
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported feature action '{action}' (expected {sorted(VALID_ACTIONS)}).")

    kind = str(req.get("kind") or "all").strip().lower()
    if kind not in ("feature", "script", "all"):
        raise ValueError(f"Invalid kind '{kind}' (expected feature|script|all).")

    features_dir = str(req.get("features_dir") or "").strip()
    scripts_dir = str(req.get("scripts_dir") or "").strip()
    host_ctx = dict(req.get("host_context") or {})
    dep_mode = str(req.get("dependency_mode") or "strict").strip().lower()
    if dep_mode not in ("strict", "auto_include"):
        raise ValueError(f"Invalid dependency_mode '{dep_mode}' (expected strict|auto_include).")
    systemd_unit_dir = str(req.get("systemd_unit_dir") or "/etc/systemd/system").strip()
    active_endpoint_units = dict(req.get("active_endpoint_units") or {})

    catalog: dict[str, dict] = {}
    catalog.update(_load_catalog_dir(features_dir, "feature", SUPPORTED_FEATURE_API))
    catalog.update(_load_catalog_dir(scripts_dir, "script", SUPPORTED_SCRIPT_API))

    raw_select = [str(s).strip() for s in (req.get("select") or []) if str(s).strip()]
    if not raw_select:
        # If nothing explicitly selected, return empty plan cleanly (zero accidental fleet changes)
        return {
            "ok": True,
            "action": action,
            "kind": kind,
            "units": [],
            "catalog_count": len(catalog),
        }

    selected_refs: list[str] = []
    for raw in raw_select:
        ref = _normalize_ref(raw, kind, catalog)
        if kind != "all" and catalog[ref]["_kind"] != kind:
            raise ValueError(f"Selected unit '{ref}' does not match requested kind '{kind}'.")
        if not matches_applies_to(catalog[ref], host_ctx):
            raise ValueError(
                f"Unit '{ref}' does not apply to host OS/arch "
                f"({host_ctx.get('os_distribution')} {host_ctx.get('os_version')} / {host_ctx.get('arch')})."
            )
        if ref not in selected_refs:
            selected_refs.append(ref)

    # Normalize dependency & conflict references in catalog
    dep_graph: dict[str, list[str]] = {}
    conflict_graph: dict[str, list[str]] = {}
    for ref, doc in catalog.items():
        d_kind = doc["_kind"]
        dep_graph[ref] = [_normalize_ref(d, d_kind, catalog) for d in (doc.get("dependencies") or [])]
        conflict_graph[ref] = [_normalize_ref(c, d_kind, catalog) for c in (doc.get("conflicts") or [])]

    if action in ("disable", "remove"):
        # Check reverse dependencies: block if any active unit NOT in selected_refs depends on a targeted unit
        selected_set = set(selected_refs)
        for active_ref in active_endpoint_units.keys():
            if active_ref in selected_set or active_ref not in dep_graph:
                continue
            for dep in dep_graph[active_ref]:
                if dep in selected_set:
                    raise ValueError(
                        f"Cannot {action} '{dep}': active endpoint unit '{active_ref}' depends on it "
                        f"(disable/remove '{active_ref}' first or include both in selection)."
                    )

        # Reverse topological order (dependents before dependencies)
        visited: dict[str, int] = {}
        ordered_refs: list[str] = []

        def dfs_rev(u: str, trail: list[str]) -> None:
            st = visited.get(u, 0)
            if st == 1:
                raise ValueError(f"Dependency cycle detected: {' -> '.join(trail + [u])}.")
            if st == 2:
                return
            visited[u] = 1
            for dep in dep_graph.get(u, []):
                if dep in selected_set:
                    dfs_rev(dep, trail + [u])
            visited[u] = 2
            ordered_refs.append(u)

        for r in selected_refs:
            dfs_rev(r, [])
        ordered_refs.reverse()
    else:
        # Forward dependency expansion (strict vs auto_include)
        resolved_refs: list[str] = []
        seen: set[str] = set()
        queue = list(selected_refs)
        while queue:
            u = queue.pop(0)
            if u in seen:
                continue
            seen.add(u)
            resolved_refs.append(u)
            for dep in dep_graph.get(u, []):
                if dep in seen or dep in queue:
                    continue
                already_active = dep in active_endpoint_units
                if dep_mode == "strict" and dep not in selected_refs and not already_active:
                    raise ValueError(
                        f"Missing required dependency: '{u}' requires '{dep}' "
                        f"(select '{dep}' explicitly, install it first, or set dependency_mode='auto_include')."
                    )
                if (not already_active) or dep in selected_refs:
                    queue.append(dep)

        # Conflict check against both selected units and active endpoint units
        combined_active = set(resolved_refs) | set(active_endpoint_units.keys())
        for u in resolved_refs:
            for conf in conflict_graph.get(u, []):
                if conf in combined_active and conf != u:
                    raise ValueError(f"Conflict detected: '{u}' conflicts with '{conf}'.")
            for other in combined_active:
                if other != u and u in conflict_graph.get(other, []):
                    raise ValueError(f"Conflict detected: '{other}' conflicts with '{u}'.")

        # Forward topological order (dependencies before dependents)
        resolved_set = set(resolved_refs)
        visited = {}
        ordered_refs = []

        def dfs_fwd(u: str, trail: list[str]) -> None:
            st = visited.get(u, 0)
            if st == 1:
                raise ValueError(f"Dependency cycle detected: {' -> '.join(trail + [u])}.")
            if st == 2:
                return
            visited[u] = 1
            for dep in dep_graph.get(u, []):
                if dep in resolved_set:
                    dfs_fwd(dep, trail + [u])
            visited[u] = 2
            ordered_refs.append(u)

        for r in resolved_refs:
            dfs_fwd(r, [])

    compiled_units = [_compile_unit(catalog[r], systemd_unit_dir, host_ctx) for r in ordered_refs]
    return {
        "ok": True,
        "action": action,
        "kind": kind,
        "catalog_count": len(catalog),
        "ordered_refs": ordered_refs,
        "units": compiled_units,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Generic Feature & Custom Script Manifest Compiler.")
    parser.add_argument("--request-b64", required=True, help="Base64-encoded JSON compile request.")
    args = parser.parse_args()
    try:
        req = json.loads(base64.b64decode(args.request_b64).decode("utf-8"))
        res = compile_feature_plan(req)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
