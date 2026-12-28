#!/usr/bin/env python3
"""SOC5 Shared Offline Package Manager Primitive (stdlib-only).

Manages OS packages strictly through existing local/Nexus APT repositories:
- NEVER modifies APT sources, preferences, or GPG keyrings.
- NEVER touches `wazuh-agent` or other forbidden Wazuh core packages.
- Strictly separates `install` (`state: present`), explicit `package_update`
  (`--only-upgrade`), `remove` (provenance + refcount gated), `verify` (read-only),
  and `rollback` (honest partial-package reporting).

Uses `soc5_state_store.py` (staged alongside this script or on PYTHONPATH) to track
`pre_existing` vs `soc5_created` provenance and multi-owner reference counts.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys

# Ensure sibling / repo lib/soc5_state_store.py is importable
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
for _candidate in (_SCRIPT_DIR, os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "..", "lib"))):
    if _candidate not in sys.path and os.path.isdir(_candidate):
        sys.path.insert(0, _candidate)

import soc5_state_store as store  # noqa: E402

FORBIDDEN_PACKAGES = frozenset(
    {
        "wazuh-agent",
        "wazuh-manager",
        "wazuh-indexer",
        "wazuh-dashboard",
    }
)
PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+._-]{0,127}$")
VALID_ACTIONS = frozenset({"install", "package_update", "remove", "verify", "rollback"})


def resolve_os_key(host_ctx: dict) -> str:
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
    raise ValueError(
        f"Unsupported OS context for package resolution: distribution='{dist}', version='{ver}', major='{major}'."
    )


def resolve_package_list(packages_spec: object, host_ctx: dict) -> list[str]:
    """Resolve OS-aware package specification (`common` + `ubuntu24`/`ubuntu26`/`debian13`) or flat list."""
    raw_list: list[str] = []
    if isinstance(packages_spec, list):
        raw_list = [str(p).strip() for p in packages_spec if str(p).strip()]
    elif isinstance(packages_spec, dict):
        os_key = resolve_os_key(host_ctx)
        for p in (packages_spec.get("common") or []):
            s = str(p).strip()
            if s:
                raw_list.append(s)
        for p in (packages_spec.get(os_key) or []):
            s = str(p).strip()
            if s:
                raw_list.append(s)
    elif packages_spec is not None:
        raise ValueError("packages specification must be a list or OS-keyed mapping.")

    resolved: list[str] = []
    seen: set[str] = set()
    for pkg in raw_list:
        if pkg in FORBIDDEN_PACKAGES:
            raise ValueError(
                f"Package '{pkg}' is forbidden in soc5_pkg_manager (managed exclusively by wazuh_install/WPK)."
            )
        if not PKG_NAME_RE.match(pkg):
            raise ValueError(f"Invalid Debian package name '{pkg}'.")
        if pkg not in seen:
            seen.add(pkg)
            resolved.append(pkg)
    return resolved


class _MockPkgBackend:
    """Deterministic file-backed package backend for offline unit & Ansible integration tests."""

    def __init__(self, db_path: str):
        self.db_path = db_path

    def _load(self) -> dict:
        if not os.path.exists(self.db_path):
            return {"installed": {}, "available": {}, "fail_remove": []}
        with open(self.db_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("installed", {})
        data.setdefault("available", {})
        data.setdefault("fail_remove", [])
        return data

    def _save(self, data: dict) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        with open(self.db_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)

    def query_installed(self, pkg: str) -> tuple[bool, str]:
        db = self._load()
        ver = db["installed"].get(pkg)
        if ver:
            return True, str(ver)
        return False, ""

    def install(self, pkgs: list[str], cache_refresh: bool = False) -> tuple[bool, str]:
        db = self._load()
        for p in pkgs:
            if p not in db["available"] and p not in db["installed"]:
                return False, f"E: Unable to locate package {p} in configured offline Nexus APT repository"
        for p in pkgs:
            if p not in db["installed"]:
                db["installed"][p] = str(db["available"][p])
        self._save(db)
        return True, f"mock installed: {', '.join(pkgs)}"

    def upgrade(self, pkgs: list[str], cache_refresh: bool = False) -> tuple[bool, str]:
        db = self._load()
        for p in pkgs:
            if p not in db["installed"]:
                return False, f"Package {p} is not installed; cannot upgrade"
            if p in db["available"]:
                db["installed"][p] = str(db["available"][p])
        self._save(db)
        return True, f"mock upgraded: {', '.join(pkgs)}"

    def remove(self, pkgs: list[str]) -> tuple[bool, str]:
        db = self._load()
        fail_set = set(db.get("fail_remove") or [])
        failed = [p for p in pkgs if p in fail_set]
        if failed:
            return False, f"mock apt remove refused/failed for {', '.join(failed)}"
        for p in pkgs:
            db["installed"].pop(p, None)
        self._save(db)
        return True, f"mock removed: {', '.join(pkgs)}"


class _RealAptBackend:
    """Real Debian/Ubuntu dpkg-query + offline Nexus apt-get backend (never modifies APT sources)."""

    def _apt_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        env["APT_LISTCHANGES_FRONTEND"] = "none"
        return env

    def query_installed(self, pkg: str) -> tuple[bool, str]:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Status}|${Version}\n", pkg],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return False, ""
        line = (proc.stdout or "").strip()
        if "|" not in line:
            return False, ""
        status, version = line.split("|", 1)
        if status.strip() == "install ok installed":
            return True, version.strip()
        return False, ""

    def _maybe_refresh(self, cache_refresh: bool) -> tuple[bool, str]:
        if not cache_refresh:
            return True, ""
        proc = subprocess.run(
            ["apt-get", "update", "-o", "Acquire::Retries=1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._apt_env(),
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()
        return True, ""

    def install(self, pkgs: list[str], cache_refresh: bool = False) -> tuple[bool, str]:
        ok, err = self._maybe_refresh(cache_refresh)
        if not ok:
            return False, f"apt-get update failed: {err}"
        proc = subprocess.run(
            [
                "apt-get",
                "install",
                "-y",
                "--no-install-recommends",
                "--no-upgrade",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
            ]
            + list(pkgs),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._apt_env(),
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()
        return True, (proc.stdout or "").strip()

    def upgrade(self, pkgs: list[str], cache_refresh: bool = False) -> tuple[bool, str]:
        ok, err = self._maybe_refresh(cache_refresh)
        if not ok:
            return False, f"apt-get update failed: {err}"
        proc = subprocess.run(
            [
                "apt-get",
                "install",
                "-y",
                "--only-upgrade",
                "--no-install-recommends",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
            ]
            + list(pkgs),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._apt_env(),
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()
        return True, (proc.stdout or "").strip()

    def remove(self, pkgs: list[str]) -> tuple[bool, str]:
        proc = subprocess.run(
            ["apt-get", "remove", "-y"] + list(pkgs),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._apt_env(),
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()
        return True, (proc.stdout or "").strip()


def execute_pkg_action(req: dict, check_mode: bool = False) -> dict:
    action = str(req.get("action") or "").strip().lower()
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported package action '{action}' (expected {sorted(VALID_ACTIONS)}).")

    owner_ref = store.validate_owner_ref(str(req.get("owner_ref") or ""))
    state_file = str(req.get("state_file") or store.DEFAULT_STATE_FILE)
    host_ctx = dict(req.get("host_context") or {})
    cache_refresh = bool(req.get("cache_refresh", False))
    mock_db = str(req.get("mock_pkg_db_file") or "").strip()
    backend = _MockPkgBackend(mock_db) if mock_db else _RealAptBackend()

    if action == "rollback":
        tx_record = dict(req.get("transaction_record") or {})
        newly_installed = [str(p) for p in (tx_record.get("newly_installed") or [])]
        upgraded = list(tx_record.get("upgraded") or [])
        removed_on_rb: list[str] = []
        retained_on_rb: list[dict] = []

        with store.state_lock(state_file):
            st = store.load_state(state_file)
            for pkg in newly_installed:
                dec = store.evaluate_removal(st, "package", pkg, owner_ref)
                if not dec["allowed"]:
                    retained_on_rb.append({"package": pkg, "reason": dec["reason"]})
                    continue
                if check_mode:
                    removed_on_rb.append(pkg)
                    continue
                ok, msg = backend.remove([pkg])
                still_present, _ = backend.query_installed(pkg)
                if ok and not still_present:
                    store.release_resource_owner(st, "package", pkg, owner_ref, remove_if_unowned=True)
                    removed_on_rb.append(pkg)
                else:
                    retained_on_rb.append({"package": pkg, "reason": msg or "package_still_installed_after_remove"})

            for up in upgraded:
                retained_on_rb.append(
                    {
                        "package": up.get("package"),
                        "reason": "upgraded_package_not_auto_downgraded",
                        "from_version": up.get("from_version"),
                        "to_version": up.get("to_version"),
                    }
                )
            if not check_mode:
                store.save_state(state_file, st)

        rb_status = (
            "rollback_partial_packages_retained" if retained_on_rb else "rollback_verified_recovered"
        )
        return {
            "ok": True,
            "action": "rollback",
            "check_mode": check_mode,
            "changed": bool(removed_on_rb),
            "rollback_status": rb_status,
            "removed_packages": removed_on_rb,
            "retained_packages": retained_on_rb,
        }

    pkgs = resolve_package_list(req.get("packages"), host_ctx)

    if action == "verify":
        installed_map: dict[str, str] = {}
        missing: list[str] = []
        for p in pkgs:
            is_inst, ver = backend.query_installed(p)
            if is_inst:
                installed_map[p] = ver
            else:
                missing.append(p)
        return {
            "ok": True,
            "action": "verify",
            "check_mode": check_mode,
            "changed": False,
            "resolved_packages": pkgs,
            "installed": installed_map,
            "missing": missing,
            "all_installed": len(missing) == 0,
        }

    with store.state_lock(state_file):
        st = store.load_state(state_file)

        if action == "install":
            to_install: list[str] = []
            pre_existing_found: dict[str, str] = {}
            already_tracked_present: dict[str, str] = {}
            newly_installed: list[str] = []

            for p in pkgs:
                is_inst, ver = backend.query_installed(p)
                if is_inst:
                    if f"package:{p}" in (st.get("resources") or {}):
                        already_tracked_present[p] = ver
                    else:
                        pre_existing_found[p] = ver
                else:
                    to_install.append(p)

            if to_install and not check_mode:
                ok, out_msg = backend.install(to_install, cache_refresh=cache_refresh)
                if not ok:
                    return {
                        "ok": False,
                        "action": "install",
                        "error": f"Offline APT install failed for {to_install}: {out_msg}",
                        "resolved_packages": pkgs,
                    }

            changed = bool(to_install)
            installed_versions: dict[str, str] = {}
            for p in pkgs:
                if p in to_install:
                    if check_mode:
                        installed_versions[p] = "planned"
                        newly_installed.append(p)
                    else:
                        is_inst, ver = backend.query_installed(p)
                        if not is_inst:
                            return {
                                "ok": False,
                                "action": "install",
                                "error": f"Package '{p}' not reported installed after apt-get install.",
                            }
                        installed_versions[p] = ver
                        newly_installed.append(p)
                        store.register_resource(
                            st,
                            "package",
                            p,
                            owner_ref,
                            pre_existing=False,
                            pre_existing_state={"installed": False, "version": ""},
                            active=True,
                            metadata={"installed_version": ver},
                        )
                else:
                    ver = pre_existing_found.get(p) or already_tracked_present.get(p) or ""
                    installed_versions[p] = ver
                    if not check_mode:
                        prev_entry = (st.get("resources") or {}).get(f"package:{p}")
                        prev_owners = list((prev_entry or {}).get("owners") or [])
                        if prev_entry is None or owner_ref not in prev_owners:
                            changed = True
                        store.register_resource(
                            st,
                            "package",
                            p,
                            owner_ref,
                            pre_existing=True,
                            pre_existing_state={"installed": True, "version": ver},
                            active=True,
                            metadata={"installed_version": ver},
                        )

            if not check_mode:
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": "install",
                "check_mode": check_mode,
                "changed": changed,
                "owner_ref": owner_ref,
                "resolved_packages": pkgs,
                "installed_versions": installed_versions,
                "newly_installed": newly_installed,
                "pre_existing_detected": pre_existing_found,
                "transaction_record": {
                    "newly_installed": newly_installed,
                    "upgraded": [],
                },
            }

        if action == "package_update":
            if not pkgs:
                return {
                    "ok": True,
                    "action": "package_update",
                    "check_mode": check_mode,
                    "changed": False,
                    "owner_ref": owner_ref,
                    "resolved_packages": [],
                    "upgraded": [],
                    "transaction_record": {"newly_installed": [], "upgraded": []},
                }

            before_versions: dict[str, str] = {}
            missing_for_update: list[str] = []
            for p in pkgs:
                is_inst, ver = backend.query_installed(p)
                if not is_inst:
                    missing_for_update.append(p)
                else:
                    before_versions[p] = ver
            if missing_for_update:
                return {
                    "ok": False,
                    "action": "package_update",
                    "error": (
                        f"Cannot run explicit package_update: packages {missing_for_update} are not installed "
                        f"(run install first)."
                    ),
                }

            upgraded: list[dict] = []
            if not check_mode:
                ok, out_msg = backend.upgrade(pkgs, cache_refresh=cache_refresh)
                if not ok:
                    return {
                        "ok": False,
                        "action": "package_update",
                        "error": f"Offline APT package_update failed for {pkgs}: {out_msg}",
                    }
                for p in pkgs:
                    _, after_ver = backend.query_installed(p)
                    if after_ver != before_versions[p]:
                        upgraded.append(
                            {"package": p, "from_version": before_versions[p], "to_version": after_ver}
                        )
                        if f"package:{p}" in (st.get("resources") or {}):
                            st["resources"][f"package:{p}"].setdefault("metadata", {})["installed_version"] = after_ver
                            st["resources"][f"package:{p}"]["updated_at"] = store.utc_now_iso()
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": "package_update",
                "check_mode": check_mode,
                "changed": bool(upgraded),
                "owner_ref": owner_ref,
                "resolved_packages": pkgs,
                "upgraded": upgraded,
                "transaction_record": {"newly_installed": [], "upgraded": upgraded},
            }

        if action == "remove":
            removed: list[str] = []
            skipped: list[dict] = []
            changed = False

            for p in pkgs:
                dec = store.evaluate_removal(st, "package", p, owner_ref)
                if not dec["allowed"]:
                    skipped.append(
                        {
                            "package": p,
                            "reason": dec["reason"],
                            "provenance": dec["provenance"],
                            "remaining_owners": dec["remaining_owners"],
                        }
                    )
                    if not check_mode and f"package:{p}" in (st.get("resources") or {}):
                        prev_owners = list(st["resources"][f"package:{p}"].get("owners") or [])
                        if owner_ref in prev_owners:
                            store.release_resource_owner(
                                st, "package", p, owner_ref, remove_if_unowned=True
                            )
                            changed = True
                    continue

                is_inst, _ = backend.query_installed(p)
                if is_inst and not check_mode:
                    ok, out_msg = backend.remove([p])
                    if not ok:
                        return {
                            "ok": False,
                            "action": "remove",
                            "error": f"Failed removing soc5_created package '{p}': {out_msg}",
                            "removed": removed,
                            "skipped": skipped,
                        }
                if not check_mode:
                    store.release_resource_owner(st, "package", p, owner_ref, remove_if_unowned=True)
                removed.append(p)
                if is_inst:
                    changed = True

            if not check_mode:
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": "remove",
                "check_mode": check_mode,
                "changed": changed,
                "owner_ref": owner_ref,
                "resolved_packages": pkgs,
                "removed": removed,
                "skipped": skipped,
            }

    raise RuntimeError(f"Unhandled package action '{action}'.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Shared Offline Package Manager Primitive.")
    parser.add_argument("--request-b64", required=True, help="Base64-encoded JSON request.")
    parser.add_argument("--check", action="store_true", help="Check mode (no live APT or state changes).")
    args = parser.parse_args()
    try:
        req = json.loads(base64.b64decode(args.request_b64).decode("utf-8"))
        res = execute_pkg_action(req, check_mode=args.check)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
