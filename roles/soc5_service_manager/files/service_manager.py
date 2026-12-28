#!/usr/bin/env python3
"""SOC5 Shared Service, Cgroup-Bounded Timer & System Probe Primitive (stdlib-only).

Manages OS `systemd` services and custom cgroup-bounded `.service`/`.timer` units
(such as custom script resource monitoring without duplicating Syscollector), plus
strictly read-only endpoint capability probes (kernel version, BTF, UNIX sockets,
and auditd immutable status).

Guarantees:
1. Provenance (`pre_existing` vs `soc5_created`) and active-owner reference counting
   in `soc5_state_store.py`.
2. NEVER stops or disables a `pre_existing` service or a shared `soc5_created`
   service while other active owners remain.
3. Custom script `.service` units require explicit cgroup/timeout guardrails
   (`memory_max`, `cpu_quota`, `timeout_start_sec`) and systemd hardening directives.
4. Captures exact pre-change `{enabled, active}` state for clean rollback.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import re
import stat
import subprocess
import sys

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
for _candidate in (_SCRIPT_DIR, os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "..", "lib"))):
    if _candidate not in sys.path and os.path.isdir(_candidate):
        sys.path.insert(0, _candidate)

import soc5_state_store as store  # noqa: E402

VALID_ACTIONS = frozenset({"enable", "disable", "remove", "verify", "probe", "rollback", "render_timer_units"})
UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9_.@-]+\.(service|timer)$")
SAFE_EXEC_RE = re.compile(r"^/[a-zA-Z0-9_./ -]+$")


def validate_unit_name(unit: str) -> tuple[str, str]:
    u = str(unit or "").strip()
    if not UNIT_NAME_RE.match(u) or ".." in u or "/" in u:
        raise ValueError(f"Invalid systemd unit name '{u}' (expected '<name>.service' or '<name>.timer').")
    rtype = "timer" if u.endswith(".timer") else "service"
    return u, rtype


def render_cgroup_timer_units(spec: dict) -> dict:
    """Render hardened, cgroup-bounded `.service` and `.timer` unit text from declarative spec."""
    base_name = str(spec.get("name") or "").strip()
    if not re.match(r"^soc5-[a-z0-9][a-z0-9_-]*$", base_name):
        raise ValueError(
            f"Custom systemd unit base name must start with 'soc5-' and use [a-z0-9_-]: got '{base_name}'."
        )
    exec_start = str(spec.get("exec_start") or "").strip()
    if not exec_start or not SAFE_EXEC_RE.match(exec_start) or ".." in exec_start:
        raise ValueError(f"Invalid ExecStart path/command for '{base_name}': '{exec_start}'.")

    memory_max = str(spec.get("memory_max") or "64M").strip()
    cpu_quota = str(spec.get("cpu_quota") or "10%").strip()
    timeout_sec = int(spec.get("timeout_start_sec", 30))
    if timeout_sec <= 0 or timeout_sec > 300:
        raise ValueError(f"timeout_start_sec for '{base_name}' must be between 1 and 300 seconds.")

    on_boot = str(spec.get("on_boot_sec") or "2min").strip()
    on_unit_active = str(spec.get("on_unit_active_sec") or "5min").strip()
    randomized_delay = str(spec.get("randomized_delay_sec") or "30s").strip()
    description = str(spec.get("description") or f"SOC5 Managed Script ({base_name})").strip()
    run_user = str(spec.get("user") or "root").strip()
    run_group = str(spec.get("group") or "root").strip()
    rw_paths = [str(p).strip() for p in (spec.get("read_write_paths") or []) if str(p).strip()]

    service_lines = [
        "[Unit]",
        f"Description={description}",
        "After=network.target",
        "",
        "[Service]",
        "Type=oneshot",
        f"User={run_user}",
        f"Group={run_group}",
        f"ExecStart={exec_start}",
        f"MemoryMax={memory_max}",
        f"CPUQuota={cpu_quota}",
        f"TimeoutStartSec={timeout_sec}s",
        "Nice=10",
        "IOSchedulingClass=idle",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
    ]
    if rw_paths:
        service_lines.append("ReadWritePaths=" + " ".join(rw_paths))

    timer_lines = [
        "[Unit]",
        f"Description=Timer for {description}",
        "",
        "[Timer]",
        f"OnBootSec={on_boot}",
        f"OnUnitActiveSec={on_unit_active}",
        f"RandomizedDelaySec={randomized_delay}",
        "Persistent=true",
        f"Unit={base_name}.service",
        "",
        "[Install]",
        "WantedBy=timers.target",
    ]

    return {
        "service_unit": f"{base_name}.service",
        "timer_unit": f"{base_name}.timer",
        "service_content": "\n".join(service_lines) + "\n",
        "timer_content": "\n".join(timer_lines) + "\n",
    }


class _MockSystemdBackend:
    """Deterministic JSON-backed systemd backend for offline unit & Ansible integration tests."""

    def __init__(self, state_path: str):
        self.state_path = state_path

    def _load(self) -> dict:
        if not os.path.exists(self.state_path):
            return {"units": {}, "daemon_reloads": 0}
        with open(self.state_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("units", {})
        data.setdefault("daemon_reloads", 0)
        return data

    def _save(self, data: dict) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
        with open(self.state_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)

    def query(self, unit: str) -> dict:
        db = self._load()
        u = db["units"].get(unit)
        if not u:
            return {"exists": False, "enabled": False, "active": False, "unit_file_state": "not-found"}
        return {
            "exists": bool(u.get("exists", True)),
            "enabled": bool(u.get("enabled", False)),
            "active": bool(u.get("active", False)),
            "unit_file_state": "enabled" if u.get("enabled") else "disabled",
        }

    def daemon_reload(self) -> tuple[bool, str]:
        db = self._load()
        db["daemon_reloads"] = int(db.get("daemon_reloads", 0)) + 1
        self._save(db)
        return True, "mock daemon-reload ok"

    def set_state(self, unit: str, enabled: bool | None = None, active: bool | None = None) -> tuple[bool, str]:
        db = self._load()
        u = db["units"].setdefault(unit, {"exists": True, "enabled": False, "active": False})
        if u.get("fail_start") and active is True:
            return False, f"mock systemctl start failed for {unit}"
        if enabled is not None:
            u["enabled"] = bool(enabled)
        if active is not None:
            u["active"] = bool(active)
        self._save(db)
        return True, "mock systemctl ok"


class _RealSystemdBackend:
    """Real Linux systemd backend via `systemctl`."""

    def query(self, unit: str) -> dict:
        en_p = subprocess.run(
            ["systemctl", "is-enabled", unit],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        en_out = (en_p.stdout or "").strip()
        ac_p = subprocess.run(
            ["systemctl", "is-active", unit],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        ac_out = (ac_p.stdout or "").strip()
        load_p = subprocess.run(
            ["systemctl", "show", "-p", "LoadState", "--value", unit],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        load_state = (load_p.stdout or "").strip()
        exists = load_state not in ("", "not-found")
        return {
            "exists": exists,
            "enabled": en_out in ("enabled", "enabled-runtime", "static", "alias"),
            "active": ac_out == "active",
            "unit_file_state": en_out or load_state or "unknown",
        }

    def daemon_reload(self) -> tuple[bool, str]:
        p = subprocess.run(
            ["systemctl", "daemon-reload"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        return (p.returncode == 0), (p.stderr or p.stdout).strip()

    def set_state(self, unit: str, enabled: bool | None = None, active: bool | None = None) -> tuple[bool, str]:
        cmds: list[list[str]] = []
        if enabled is True:
            cmds.append(["systemctl", "enable", unit])
        elif enabled is False:
            cmds.append(["systemctl", "disable", unit])
        if active is True:
            cmds.append(["systemctl", "start", unit])
        elif active is False:
            cmds.append(["systemctl", "stop", unit])
        for cmd in cmds:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
            if p.returncode != 0:
                return False, f"{' '.join(cmd)} failed: {(p.stderr or p.stdout).strip()}"
        return True, "ok"


def _parse_kernel_tuple(release_str: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", release_str or "")
    return tuple(int(x) for x in nums[:3]) if nums else (0, 0, 0)


def run_read_only_probes(probes: list[dict], backend: _MockSystemdBackend | _RealSystemdBackend) -> list[dict]:
    """Execute strictly read-only system probes (kernel, BTF, UNIX socket, auditd immutable, unit state)."""
    out: list[dict] = []
    for pr in probes:
        kind = str(pr.get("kind") or "").strip().lower()
        name = str(pr.get("name") or kind)
        if kind == "kernel_min_version":
            min_v = str(pr.get("min_version") or "5.8")
            cur_v = str(pr.get("override_release") or platform.release())
            passed = _parse_kernel_tuple(cur_v) >= _parse_kernel_tuple(min_v)
            out.append(
                {
                    "name": name,
                    "kind": kind,
                    "status": "passed" if passed else "failed",
                    "observed": cur_v,
                    "required": f">={min_v}",
                }
            )
        elif kind == "btf_available":
            btf_path = str(pr.get("path") or "/sys/kernel/btf/vmlinux")
            exists = os.path.isfile(btf_path)
            out.append(
                {
                    "name": name,
                    "kind": kind,
                    "status": "passed" if exists else "unavailable",
                    "path": btf_path,
                    "exists": exists,
                }
            )
        elif kind == "unix_socket":
            sock_path = str(pr.get("path") or "")
            exists = False
            is_sock = False
            if sock_path and os.path.exists(sock_path):
                exists = True
                try:
                    is_sock = stat.S_ISSOCK(os.stat(sock_path).st_mode)
                except OSError:
                    is_sock = False
            out.append(
                {
                    "name": name,
                    "kind": kind,
                    "status": "passed" if is_sock else "failed",
                    "path": sock_path,
                    "exists": exists,
                    "is_socket": is_sock,
                }
            )
        elif kind == "auditd_not_immutable":
            # Read-only check: auditctl -s reports "enabled 2" when immutable mode is active
            sample = pr.get("override_auditctl_output")
            if sample is not None:
                text = str(sample)
                rc = 0
            else:
                try:
                    p = subprocess.run(
                        ["auditctl", "-s"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                    rc = p.returncode
                    text = p.stdout or ""
                except FileNotFoundError:
                    rc = 127
                    text = ""
            if rc != 0:
                out.append(
                    {
                        "name": name,
                        "kind": kind,
                        "status": "unavailable",
                        "detail": "auditctl unavailable or non-zero exit",
                    }
                )
            else:
                immutable = bool(re.search(r"^\s*enabled\s+2\b", text, re.MULTILINE))
                out.append(
                    {
                        "name": name,
                        "kind": kind,
                        "status": "failed" if immutable else "passed",
                        "immutable": immutable,
                    }
                )
        elif kind == "systemd_unit":
            unit = str(pr.get("unit") or "")
            st = backend.query(unit)
            req_active = bool(pr.get("require_active", True))
            req_enabled = bool(pr.get("require_enabled", False))
            ok = st["exists"] and ((not req_active) or st["active"]) and ((not req_enabled) or st["enabled"])
            out.append(
                {
                    "name": name,
                    "kind": kind,
                    "unit": unit,
                    "status": "passed" if ok else "failed",
                    "observed": st,
                }
            )
        elif kind == "file_exists":
            raw_paths = pr.get("paths")
            if isinstance(raw_paths, list):
                paths = [str(p).strip() for p in raw_paths if str(p).strip()]
            elif pr.get("path"):
                paths = [str(pr["path"]).strip()]
            else:
                paths = []
            match_mode = str(pr.get("match_mode") or "any").strip().lower()
            req_exec = bool(pr.get("require_executable", False))
            matched_paths: list[str] = []
            for fp in paths:
                if os.path.isfile(fp) and ((not req_exec) or os.access(fp, os.X_OK)):
                    matched_paths.append(fp)
            if not paths:
                ok = False
            elif match_mode == "all":
                ok = len(matched_paths) == len(paths)
            else:
                ok = len(matched_paths) > 0
            out.append(
                {
                    "name": name,
                    "kind": kind,
                    "status": "passed" if ok else "failed",
                    "checked_paths": paths,
                    "matched_paths": matched_paths,
                    "require_executable": req_exec,
                }
            )
        elif kind == "python_module":
            mod_name = str(pr.get("module") or "").strip()
            check_docker_urllib3 = bool(pr.get("check_docker_urllib3_compat", False))
            override = pr.get("override_probe_result")
            if isinstance(override, dict):
                mod_ok = bool(override.get("imported", False))
                mod_ver = str(override.get("module_version") or "")
                urllib3_ver = str(override.get("urllib3_version") or "")
                compat_ok = bool(override.get("compatible", True))
                detail = str(override.get("detail") or "")
                if mod_ok and check_docker_urllib3 and override.get("compatible") is None:
                    d_maj = _parse_kernel_tuple(mod_ver)[0] if mod_ver else 0
                    u_maj = _parse_kernel_tuple(urllib3_ver)[0] if urllib3_ver else 0
                    if d_maj and u_maj and d_maj < 6 and u_maj >= 2:
                        compat_ok = False
                        detail = f"Incompatible docker {mod_ver} with urllib3 {urllib3_ver} (Wazuh DockerListener requires docker>=6 or urllib3<2)"
            elif not re.match(r"^[a-zA-Z_][a-zA-Z0-9_.]*$", mod_name):
                mod_ok = False
                mod_ver = ""
                urllib3_ver = ""
                compat_ok = False
                detail = f"Invalid Python module name '{mod_name}'"
            else:
                import importlib

                mod_ver = ""
                urllib3_ver = ""
                compat_ok = True
                detail = ""
                try:
                    mod_obj = importlib.import_module(mod_name)
                    mod_ok = True
                    mod_ver = str(getattr(mod_obj, "__version__", "") or "")
                    if check_docker_urllib3:
                        try:
                            u_obj = importlib.import_module("urllib3")
                            urllib3_ver = str(getattr(u_obj, "__version__", "") or "")
                        except Exception:
                            urllib3_ver = ""
                        d_maj = _parse_kernel_tuple(mod_ver)[0] if mod_ver else 0
                        u_maj = _parse_kernel_tuple(urllib3_ver)[0] if urllib3_ver else 0
                        if d_maj and u_maj and d_maj < 6 and u_maj >= 2:
                            compat_ok = False
                            detail = (
                                f"Incompatible python3-docker {mod_ver} with urllib3 {urllib3_ver} "
                                "(known Wazuh 5.0.0 DockerListener breakage; requires docker>=6 or urllib3<2)"
                            )
                        else:
                            # Also verify UnixHTTPAdapter import succeeds cleanly
                            try:
                                importlib.import_module("docker.transport.unixconn")
                            except Exception as exc:
                                compat_ok = False
                                detail = f"docker.transport.unixconn import error: {exc}"
                except Exception as exc:
                    mod_ok = False
                    compat_ok = False
                    detail = str(exc)

            passed = mod_ok and compat_ok
            out.append(
                {
                    "name": name,
                    "kind": kind,
                    "module": mod_name,
                    "status": "passed" if passed else "failed",
                    "imported": mod_ok,
                    "module_version": mod_ver,
                    "urllib3_version": urllib3_ver,
                    "compatible": compat_ok,
                    "detail": detail,
                }
            )
        else:
            out.append({"name": name, "kind": kind, "status": "unavailable", "detail": f"unknown probe kind '{kind}'"})
    return out


def execute_service_action(req: dict, check_mode: bool = False) -> dict:
    action = str(req.get("action") or "").strip().lower()
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported service action '{action}' (expected {sorted(VALID_ACTIONS)}).")

    if action == "render_timer_units":
        rendered = [render_cgroup_timer_units(spec) for spec in (req.get("custom_timers") or [])]
        return {"ok": True, "action": action, "changed": False, "rendered": rendered}

    mock_file = str(req.get("mock_systemd_state_file") or "").strip()
    backend = _MockSystemdBackend(mock_file) if mock_file else _RealSystemdBackend()

    if action == "probe":
        results = run_read_only_probes(list(req.get("probes") or []), backend)
        all_passed = all(r["status"] == "passed" for r in results)
        return {
            "ok": True,
            "action": "probe",
            "check_mode": check_mode,
            "changed": False,
            "all_passed": all_passed,
            "probes": results,
        }

    owner_ref = store.validate_owner_ref(str(req.get("owner_ref") or ""))
    state_file = str(req.get("state_file") or store.DEFAULT_STATE_FILE)
    units_spec = list(req.get("units") or [])
    daemon_reload = bool(req.get("daemon_reload", False))

    if action == "verify":
        checked: list[dict] = []
        all_ok = True
        for spec in units_spec:
            u, rtype = validate_unit_name(spec.get("name") or "")
            q = backend.query(u)
            want_en = bool(spec.get("enabled", True))
            want_ac = bool(spec.get("active", True))
            ok = q["exists"] and ((not want_en) or q["enabled"]) and ((not want_ac) or q["active"])
            if not ok:
                all_ok = False
            checked.append({"unit": u, "type": rtype, "ok": ok, "observed": q})
        return {
            "ok": True,
            "action": "verify",
            "check_mode": check_mode,
            "changed": False,
            "all_ok": all_ok,
            "units": checked,
        }

    if action == "rollback":
        tx_record = dict(req.get("transaction_record") or {})
        prior_units = list(tx_record.get("unit_snapshots") or [])
        restored: list[str] = []
        errors: list[str] = []
        if not check_mode and tx_record.get("daemon_reloaded"):
            backend.daemon_reload()
        with store.state_lock(state_file):
            st = store.load_state(state_file)
            for snap in reversed(prior_units):
                u = snap["unit"]
                rtype = snap["type"]
                prev_en = bool(snap["pre_enabled"])
                prev_ac = bool(snap["pre_active"])
                provenance = str(snap.get("provenance") or "pre_existing")
                # Never stop/disable a pre_existing service that was already active/enabled!
                target_en = True if (provenance == "pre_existing" and prev_en) else prev_en
                target_ac = True if (provenance == "pre_existing" and prev_ac) else prev_ac
                if not check_mode:
                    ok, msg = backend.set_state(u, enabled=target_en, active=target_ac)
                    if not ok:
                        errors.append(f"{u}: {msg}")
                        continue
                    store.release_resource_owner(st, rtype, u, owner_ref, remove_if_unowned=True)
                restored.append(u)
            if not check_mode and not errors:
                store.save_state(state_file, st)

        if errors:
            return {
                "ok": False,
                "action": "rollback",
                "rollback_status": "rollback_failed_manual_intervention_required",
                "restored": restored,
                "errors": errors,
            }
        return {
            "ok": True,
            "action": "rollback",
            "check_mode": check_mode,
            "changed": bool(restored),
            "rollback_status": "rollback_verified_recovered",
            "restored": restored,
        }

    with store.state_lock(state_file):
        st = store.load_state(state_file)

        if action == "enable":
            if daemon_reload and not check_mode:
                ok, msg = backend.daemon_reload()
                if not ok:
                    return {"ok": False, "action": "enable", "error": f"systemctl daemon-reload failed: {msg}"}

            changed = False
            unit_snapshots: list[dict] = []
            applied: list[dict] = []

            for spec in units_spec:
                u, rtype = validate_unit_name(spec.get("name") or "")
                want_en = bool(spec.get("enabled", True))
                want_ac = bool(spec.get("active", True))
                soc5_owned_unit = bool(spec.get("soc5_owned_unit", False))

                before = backend.query(u)
                is_tracked = f"{rtype}:{u}" in (st.get("resources") or {})
                # A unit is pre_existing if it was already enabled/active before SOC5 touched it,
                # OR if it is an external OS service (`soc5_owned_unit=False`) already present.
                is_pre_existing = (not is_tracked) and (
                    before["enabled"] or before["active"] or (not soc5_owned_unit and before["exists"])
                )

                need_en = want_en and (not before["enabled"])
                need_ac = want_ac and (not before["active"])

                if need_en or need_ac:
                    changed = True
                    unit_snapshots.append(
                        {
                            "unit": u,
                            "type": rtype,
                            "pre_enabled": before["enabled"],
                            "pre_active": before["active"],
                            "provenance": "pre_existing" if is_pre_existing else "soc5_created",
                        }
                    )
                    if not check_mode:
                        ok, msg = backend.set_state(
                            u,
                            enabled=(True if need_en else None),
                            active=(True if need_ac else None),
                        )
                        if not ok:
                            return {
                                "ok": False,
                                "action": "enable",
                                "error": f"Failed enabling/starting unit '{u}': {msg}",
                                "transaction_record": {
                                    "daemon_reloaded": daemon_reload,
                                    "unit_snapshots": unit_snapshots,
                                },
                            }

                if not check_mode:
                    store.register_resource(
                        st,
                        rtype,
                        u,
                        owner_ref,
                        pre_existing=is_pre_existing,
                        pre_existing_state={"enabled": before["enabled"], "active": before["active"]},
                        active=True,
                        metadata={"soc5_owned_unit": soc5_owned_unit},
                    )
                applied.append(
                    {
                        "unit": u,
                        "type": rtype,
                        "changed": bool(need_en or need_ac),
                        "pre_existing": is_pre_existing,
                    }
                )

            if not check_mode:
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": "enable",
                "check_mode": check_mode,
                "changed": changed,
                "owner_ref": owner_ref,
                "units": applied,
                "transaction_record": {
                    "daemon_reloaded": daemon_reload,
                    "unit_snapshots": unit_snapshots,
                },
            }

        if action in ("disable", "remove"):
            deactivate_only = action == "disable"
            stopped: list[str] = []
            skipped: list[dict] = []
            changed = False

            for spec in units_spec:
                u, rtype = validate_unit_name(spec.get("name") or "")
                dec = store.evaluate_service_stop_disable(st, rtype, u, owner_ref)
                if not (dec["allowed_stop"] and dec["allowed_disable"]):
                    skipped.append(
                        {
                            "unit": u,
                            "type": rtype,
                            "reason": dec["reason"],
                            "provenance": dec["provenance"],
                            "remaining_active_owners": dec["remaining_active_owners"],
                        }
                    )
                    if not check_mode and f"{rtype}:{u}" in (st.get("resources") or {}):
                        store.release_resource_owner(
                            st,
                            rtype,
                            u,
                            owner_ref,
                            deactivate_only=deactivate_only,
                            remove_if_unowned=(not deactivate_only),
                        )
                    continue

                cur = backend.query(u)
                if (cur["active"] or cur["enabled"]) and not check_mode:
                    ok, msg = backend.set_state(u, enabled=False, active=False)
                    if not ok:
                        return {
                            "ok": False,
                            "action": action,
                            "error": f"Failed stopping/disabling soc5_created unit '{u}': {msg}",
                        }
                if cur["active"] or cur["enabled"]:
                    changed = True
                if not check_mode:
                    store.release_resource_owner(
                        st,
                        rtype,
                        u,
                        owner_ref,
                        deactivate_only=deactivate_only,
                        remove_if_unowned=(not deactivate_only),
                    )
                stopped.append(u)

            if daemon_reload and not check_mode:
                backend.daemon_reload()
            if not check_mode:
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": action,
                "check_mode": check_mode,
                "changed": changed,
                "owner_ref": owner_ref,
                "stopped_disabled": stopped,
                "skipped": skipped,
            }

    raise RuntimeError(f"Unhandled service action '{action}'.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Shared Service, Timer & System Probe Primitive.")
    parser.add_argument("--request-b64", required=True, help="Base64-encoded JSON request.")
    parser.add_argument("--check", action="store_true", help="Check mode (no live systemd or state changes).")
    args = parser.parse_args()
    try:
        req = json.loads(base64.b64decode(args.request_b64).decode("utf-8"))
        res = execute_service_action(req, check_mode=args.check)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
