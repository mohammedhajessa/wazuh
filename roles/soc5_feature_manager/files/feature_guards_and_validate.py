#!/usr/bin/env python3
"""SOC5 Endpoint Central-Active Guards & Strictly Read-Only 4-Tier Feature Validator (stdlib-only).

Two strictly read-only subcommands:
1. `check-central-guards`: Inspects `/var/ossec/etc/shared/agent.conf` BEFORE any
   `disable` or `remove` action. Fails closed if an active centrally configured Wazuh
   Manager policy relies on the feature being disabled/removed (unless caller passes
   `force_remove_with_central_ref=true`).
2. `validate`: Executes strictly read-only 4-Tier Feature Validation distinguishing:
   - Tier 1 (`local_readiness`): packages, artifacts (SHA-256 + mode), system probes
   - Tier 2 (`central_config`): central `agent.conf` enablement (`passed | disabled | not_applicable | unavailable`)
   - Tier 3 (`runtime`): systemd service/timer state + optional bounded runtime log patterns
   - Tier 4 (`telemetry_delivery`): bounded `ossec.log` (+ daily rotated `.log.gz`) delivery
     or custom script output freshness — NEVER conflating startup with telemetry delivery!
"""

from __future__ import annotations

import argparse
import base64
import datetime
import glob
import gzip
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
for _candidate in (
    _SCRIPT_DIR,
    os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "..", "lib")),
    os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "soc5_pkg_manager", "files")),
    os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "soc5_artifact_manager", "files")),
    os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "soc5_service_manager", "files")),
):
    if _candidate not in sys.path and os.path.isdir(_candidate):
        sys.path.insert(0, _candidate)

import artifact_manager as art_mod  # noqa: E402
import pkg_manager as pkg_mod  # noqa: E402
import service_manager as svc_mod  # noqa: E402


def parse_multi_root_xml(xml_text: str) -> list[ET.Element]:
    wrapped = f"<soc5_root_wrapper>\n{xml_text}\n</soc5_root_wrapper>"
    root = ET.fromstring(wrapped)
    return list(root)


def _element_is_disabled(el: ET.Element) -> bool:
    dis = el.find("disabled")
    if dis is not None and (dis.text or "").strip().lower() == "yes":
        return True
    en = el.find("enabled")
    if en is not None and (en.text or "").strip().lower() == "no":
        return True
    return False


def _match_central_rule(agent_conf_roots: list[ET.Element], rule: dict) -> dict:
    """Evaluate a declarative XML check against parsed `<agent_config>` blocks in `agent.conf`.

    Rule keys:
    - `section`: XML tag inside `<agent_config>` (e.g. `wodle`, `syscheck`, `localfile`)
    - `attr_filter`: optional `{attr: value}` on section element (e.g. `{name: docker-listener}`)
    - `child_tag`: optional descendant tag (e.g. `directories`, `target`, `provider`)
    - `child_attr_filter`: optional `{attr: value}` on descendant tag (e.g. `{whodata: yes}`)
    - `child_text_equals` / `child_text_prefix`: optional text match on descendant tag
    """
    section = str(rule.get("section") or "").strip()
    attr_filter = dict(rule.get("attr_filter") or {})
    child_tag = str(rule.get("child_tag") or "").strip()
    child_attr_filter = dict(rule.get("child_attr_filter") or {})
    child_text_eq = rule.get("child_text_equals")
    child_text_prefix = rule.get("child_text_prefix")

    found_any = False
    found_active = False
    found_disabled = False

    for cfg_blk in agent_conf_roots:
        if cfg_blk.tag not in ("agent_config", "ossec_config"):
            continue
        for sec in cfg_blk.findall(section):
            if any(sec.attrib.get(str(k)) != str(v) for k, v in attr_filter.items()):
                continue

            matched_inner = True
            if child_tag:
                matched_inner = False
                for ch in sec.findall(f".//{child_tag}"):
                    if any(ch.attrib.get(str(k)) != str(v) for k, v in child_attr_filter.items()):
                        continue
                    txt = (ch.text or "").strip()
                    if child_text_eq is not None and txt != str(child_text_eq):
                        continue
                    if child_text_prefix is not None and not txt.startswith(str(child_text_prefix)):
                        continue
                    matched_inner = True
                    break

            if not matched_inner:
                continue

            found_any = True
            if _element_is_disabled(sec):
                found_disabled = True
            else:
                found_active = True

    return {
        "found_any": found_any,
        "found_active": found_active,
        "found_disabled": found_disabled,
    }


def check_central_active_guards(req: dict) -> dict:
    agent_conf_path = str(req.get("agent_conf_path") or "/var/ossec/etc/shared/agent.conf")
    guards = list(req.get("central_active_guards") or [])
    force = bool(req.get("force_remove_with_central_ref", False))
    owner_ref = str(req.get("owner_ref") or "")

    if not guards:
        return {"ok": True, "blocked": False, "matches": [], "agent_conf_present": os.path.isfile(agent_conf_path)}

    if not os.path.isfile(agent_conf_path):
        return {
            "ok": True,
            "blocked": False,
            "matches": [],
            "agent_conf_present": False,
            "note": f"Central agent.conf not present at '{agent_conf_path}'; no active central reference detected.",
        }

    with open(agent_conf_path, "r", encoding="utf-8", errors="replace") as fh:
        raw_xml = fh.read()
    try:
        roots = parse_multi_root_xml(raw_xml)
    except ET.ParseError as exc:
        return {
            "ok": False,
            "blocked": True,
            "error": f"Cannot parse central '{agent_conf_path}' for pre-disable guard check (fail-closed): {exc}",
        }

    active_matches: list[dict] = []
    for g in guards:
        res = _match_central_rule(roots, g)
        if res["found_active"]:
            active_matches.append(
                {
                    "description": str(g.get("description") or g.get("section") or "central_policy"),
                    "section": g.get("section"),
                    "attr_filter": g.get("attr_filter") or {},
                }
            )

    if active_matches and not force:
        return {
            "ok": False,
            "blocked": True,
            "agent_conf_present": True,
            "matches": active_matches,
            "error": (
                f"Refusing to disable/remove '{owner_ref}': active central Wazuh Manager configuration in "
                f"'{agent_conf_path}' still depends on it ({active_matches}). Remove/disable the central policy "
                f"on Wazuh Manager first, or override explicitly with soc5_feature_force_remove_with_central_ref=true."
            ),
        }

    return {
        "ok": True,
        "blocked": False,
        "forced": bool(active_matches and force),
        "agent_conf_present": True,
        "matches": active_matches,
    }


def _read_bounded_logs(log_file: str, rotated_glob: str, max_bytes: int = 2 * 1024 * 1024) -> tuple[str, list[str]]:
    """Read bounded tail of active ossec.log plus most recent daily rotated log if needed."""
    sources: list[str] = []
    chunks: list[str] = []

    if log_file and os.path.isfile(log_file):
        size = os.path.getsize(log_file)
        with open(log_file, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            chunks.append(fh.read().decode("utf-8", errors="replace"))
        sources.append(log_file)

    if rotated_glob:
        rotated = sorted(glob.glob(rotated_glob), key=os.path.getmtime, reverse=True)
        for rpath in rotated[:2]:
            try:
                if rpath.endswith(".gz"):
                    with gzip.open(rpath, "rt", encoding="utf-8", errors="replace") as gz:
                        chunks.append(gz.read(max_bytes))
                else:
                    with open(rpath, "r", encoding="utf-8", errors="replace") as fh:
                        chunks.append(fh.read(max_bytes))
                sources.append(rpath)
            except OSError:
                continue

    return "\n".join(chunks), sources


def run_four_tier_validation(req: dict) -> dict:
    unit = dict(req.get("unit") or {})
    owner_ref = str(unit.get("owner_ref") or "")
    val_spec = dict(unit.get("validation") or {})
    host_ctx = dict(req.get("host_context") or {})
    state_file = str(req.get("state_file") or "/var/lib/soc5/state.json")
    allowed_roots = list(req.get("allowed_roots") or [])
    agent_conf_path = str(req.get("agent_conf_path") or "/var/ossec/etc/shared/agent.conf")
    ossec_log_path = str(req.get("ossec_log_path") or "/var/ossec/logs/ossec.log")
    rotated_log_glob = str(req.get("rotated_log_glob") or "")
    mock_pkg_db = str(req.get("mock_pkg_db_file") or "")
    mock_systemd = str(req.get("mock_systemd_state_file") or "")

    # ------------------------------------------------------------------
    # Tier 1: Local Readiness (packages, artifacts SHA-256/mode, probes)
    # ------------------------------------------------------------------
    t1_checks: list[dict] = []
    t1_failed = False

    pkgs = unit.get("packages") or {}
    if pkgs:
        pkg_res = pkg_mod.execute_pkg_action(
            {
                "action": "verify",
                "owner_ref": owner_ref,
                "packages": pkgs,
                "state_file": state_file,
                "host_context": host_ctx,
                "mock_pkg_db_file": mock_pkg_db,
            },
            check_mode=True,
        )
        ok_p = bool(pkg_res.get("all_installed"))
        if not ok_p:
            t1_failed = True
        t1_checks.append(
            {
                "check": "packages",
                "status": "passed" if ok_p else "failed",
                "installed": pkg_res.get("installed", {}),
                "missing": pkg_res.get("missing", []),
            }
        )

    artifacts = list(unit.get("artifacts") or [])
    if artifacts:
        art_res = art_mod.execute_artifact_action(
            {
                "action": "verify",
                "owner_ref": owner_ref,
                "artifacts": artifacts,
                "allowed_roots": allowed_roots,
                "state_file": state_file,
            },
            check_mode=True,
        )
        ok_a = bool(art_res.get("all_valid"))
        if not ok_a:
            t1_failed = True
        t1_checks.append(
            {
                "check": "artifacts",
                "status": "passed" if ok_a else "failed",
                "results": art_res.get("results", []),
            }
        )

    probe_overrides = dict(req.get("probe_overrides") or {})
    raw_probes = list(val_spec.get("probes") or [])
    probes = []
    for pr in raw_probes:
        merged_pr = dict(pr)
        ov = probe_overrides.get(str(merged_pr.get("name") or ""))
        if isinstance(ov, dict):
            merged_pr.update(ov)
        probes.append(merged_pr)
    if probes:
        pr_res = svc_mod.execute_service_action(
            {
                "action": "probe",
                "probes": probes,
                "mock_systemd_state_file": mock_systemd,
            },
            check_mode=True,
        )
        for pr in pr_res.get("probes") or []:
            if pr["status"] == "failed":
                t1_failed = True
            t1_checks.append({"check": f"probe:{pr['name']}", **pr})

    if t1_failed:
        tier1_status = "failed"
    elif any(c.get("status") == "unavailable" for c in t1_checks):
        tier1_status = "unavailable"
    elif t1_checks:
        tier1_status = "passed"
    else:
        tier1_status = "not_applicable"

    # ------------------------------------------------------------------
    # Tier 2: Central Configuration (Wazuh Manager agent.conf)
    # ------------------------------------------------------------------
    central_checks = list(val_spec.get("central_checks") or [])
    t2_details: list[dict] = []
    if not central_checks:
        tier2_status = "not_applicable"
    elif not os.path.isfile(agent_conf_path):
        tier2_status = "unavailable"
        t2_details.append({"reason": f"Central agent.conf not present at '{agent_conf_path}'."})
    else:
        with open(agent_conf_path, "r", encoding="utf-8", errors="replace") as fh:
            raw_xml = fh.read()
        try:
            roots = parse_multi_root_xml(raw_xml)
            statuses: list[str] = []
            for chk in central_checks:
                m = _match_central_rule(roots, chk)
                if m["found_active"]:
                    st = "passed"
                elif m["found_disabled"]:
                    st = "disabled"
                else:
                    st = "unavailable"
                statuses.append(st)
                t2_details.append({"section": chk.get("section"), "status": st, **m})
            if all(s == "passed" for s in statuses):
                tier2_status = "passed"
            elif any(s == "disabled" for s in statuses):
                tier2_status = "disabled"
            else:
                tier2_status = "unavailable"
        except ET.ParseError as exc:
            tier2_status = "failed"
            t2_details.append({"error": f"Malformed agent.conf XML: {exc}"})

    # ------------------------------------------------------------------
    # Tier 3: Runtime Functionality (services/timers + runtime log patterns)
    # ------------------------------------------------------------------
    services = list(unit.get("services") or [])
    runtime_patterns = [str(p) for p in (val_spec.get("runtime_log_patterns") or []) if str(p)]
    runtime_negative_patterns = [str(p) for p in (val_spec.get("runtime_negative_log_patterns") or []) if str(p)]
    t3_checks: list[dict] = []
    t3_statuses: list[str] = []

    if services:
        svc_res = svc_mod.execute_service_action(
            {
                "action": "verify",
                "owner_ref": owner_ref,
                "units": services,
                "state_file": state_file,
                "mock_systemd_state_file": mock_systemd,
            },
            check_mode=True,
        )
        ok_s = bool(svc_res.get("all_ok"))
        t3_statuses.append("passed" if ok_s else "failed")
        t3_checks.append(
            {
                "check": "systemd_units",
                "status": "passed" if ok_s else "failed",
                "units": svc_res.get("units", []),
            }
        )

    log_text, log_sources = _read_bounded_logs(ossec_log_path, rotated_log_glob)

    if runtime_patterns or runtime_negative_patterns:
        if tier2_status == "disabled":
            t3_statuses.append("disabled")
            t3_checks.append({"check": "runtime_logs", "status": "disabled", "reason": "centrally_disabled"})
        elif not log_sources:
            t3_statuses.append("unavailable")
            t3_checks.append({"check": "runtime_logs", "status": "unavailable", "reason": "no_log_sources"})
        else:
            last_pos_idx = -1
            last_neg_idx = -1
            matched_pos_set: set[str] = set()
            matched_neg_set: set[str] = set()

            for line_idx, line in enumerate(log_text.splitlines()):
                line_neg = [pat for pat in runtime_negative_patterns if re.search(pat, line)]
                if line_neg:
                    last_neg_idx = line_idx
                    matched_neg_set.update(line_neg)
                    continue
                line_pos = [pat for pat in runtime_patterns if re.search(pat, line)]
                if line_pos:
                    last_pos_idx = line_idx
                    matched_pos_set.update(line_pos)

            matched_pos = sorted(matched_pos_set)
            matched_neg = sorted(matched_neg_set)

            if last_neg_idx >= 0 and last_neg_idx >= last_pos_idx:
                st = "failed"
            elif last_pos_idx >= 0:
                st = "passed"
            else:
                st = "unavailable"
            t3_statuses.append(st)
            t3_checks.append(
                {
                    "check": "runtime_logs",
                    "status": st,
                    "matched_patterns": matched_pos,
                    "negative_matched_patterns": matched_neg,
                    "sources": log_sources,
                }
            )

    if not t3_statuses:
        tier3_status = "not_applicable"
    elif "failed" in t3_statuses:
        tier3_status = "failed"
    elif all(s == "passed" for s in t3_statuses):
        tier3_status = "passed"
    elif "disabled" in t3_statuses:
        tier3_status = "disabled"
    else:
        tier3_status = "unavailable"

    # ------------------------------------------------------------------
    # Tier 4: Confirmed Telemetry Delivery (never conflated with startup!)
    # ------------------------------------------------------------------
    telemetry_patterns = [str(p) for p in (val_spec.get("telemetry_log_patterns") or []) if str(p)]
    output_file_check = dict(val_spec.get("output_file_freshness") or {})
    t4_checks: list[dict] = []
    t4_statuses: list[str] = []

    if telemetry_patterns:
        if tier2_status == "disabled":
            t4_statuses.append("disabled")
            t4_checks.append({"check": "telemetry_logs", "status": "disabled", "reason": "centrally_disabled"})
        elif not log_sources:
            t4_statuses.append("unavailable")
            t4_checks.append({"check": "telemetry_logs", "status": "unavailable", "reason": "no_log_sources"})
        else:
            matched = [pat for pat in telemetry_patterns if re.search(pat, log_text, re.MULTILINE)]
            st = "passed" if matched else "unavailable"
            t4_statuses.append(st)
            t4_checks.append(
                {
                    "check": "telemetry_logs",
                    "status": st,
                    "matched_patterns": matched,
                    "sources": log_sources,
                }
            )

    if output_file_check.get("path"):
        out_path = str(output_file_check["path"])
        max_age_sec = int(output_file_check.get("max_age_seconds", 900))
        if not os.path.isfile(out_path):
            t4_statuses.append("unavailable")
            t4_checks.append({"check": "output_file_freshness", "status": "unavailable", "path": out_path})
        else:
            age = max(0.0, datetime.datetime.now(datetime.timezone.utc).timestamp() - os.path.getmtime(out_path))
            size = os.path.getsize(out_path)
            st = "passed" if (size > 0 and age <= max_age_sec) else "unavailable"
            t4_statuses.append(st)
            t4_checks.append(
                {
                    "check": "output_file_freshness",
                    "status": st,
                    "path": out_path,
                    "size_bytes": size,
                    "age_seconds": round(age, 1),
                    "max_age_seconds": max_age_sec,
                }
            )

    if not t4_statuses:
        tier4_status = "not_applicable"
    elif "failed" in t4_statuses:
        tier4_status = "failed"
    elif all(s == "passed" for s in t4_statuses):
        tier4_status = "passed"
    elif "disabled" in t4_statuses:
        tier4_status = "disabled"
    else:
        tier4_status = "unavailable"

    overall_failed = tier1_status == "failed" or tier2_status == "failed" or tier3_status == "failed" or tier4_status == "failed"
    overall_status = "failed" if overall_failed else "passed"

    return {
        "ok": True,
        "owner_ref": owner_ref,
        "overall_status": overall_status,
        "tiers": {
            "local_readiness": {"status": tier1_status, "checks": t1_checks},
            "central_config": {"status": tier2_status, "checks": t2_details},
            "runtime": {"status": tier3_status, "checks": t3_checks},
            "telemetry_delivery": {"status": tier4_status, "checks": t4_checks},
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Endpoint Central-Active Guards & 4-Tier Feature Validator.")
    parser.add_argument("subcmd", choices=["check-central-guards", "validate"])
    parser.add_argument("--request-b64", required=True, help="Base64-encoded JSON request.")
    args = parser.parse_args()
    try:
        req = json.loads(base64.b64decode(args.request_b64).decode("utf-8"))
        if args.subcmd == "check-central-guards":
            res = check_central_active_guards(req)
        else:
            res = run_four_tier_validation(req)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
