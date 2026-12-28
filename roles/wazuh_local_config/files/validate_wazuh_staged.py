#!/usr/bin/env python3
"""SOC5 Wazuh 5.0.0 Staged Configuration Validator (Fail-Closed, Mount-Namespace Isolated).

Why two validation mechanisms are required for Wazuh 5.0.0 agents:
- Verified in wazuh/wazuh@v5.0.0 source:
  * wazuh-agentd, wazuh-execd, wazuh-logcollector, wazuh-syscheckd accept `-c <staged> -t`.
  * wazuh-modulesd (#ifdef CLIENT) omits `-c` and only accepts `-t` against /var/ossec/etc/ossec.conf,
    while performing a strictly read-only config check under `-t`.
- To validate staged candidate files across ALL 5 daemons WITHOUT ever exposing unvalidated
  configuration at the live host path, wazuh-modulesd `-t` executes inside a private Linux
  mount namespace (`unshare --mount --propagation private`) with the staged candidate
  bind-mounted onto `<base_dir>/etc/ossec.conf` (and `<base_dir>/etc/local_internal_options.conf`
  when staged and present).
- Fails CLOSED if `unshare` or bind-mount isolation is unavailable or fails, or if the
  capability probe fails to both accept a valid candidate and reject invalid candidates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

C_FLAG_DAEMONS = (
    "wazuh-agentd",
    "wazuh-execd",
    "wazuh-logcollector",
    "wazuh-syscheckd",
)
MODULESD_DAEMON = "wazuh-modulesd"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def file_guard_snapshot(path: str) -> tuple[str, int]:
    st = os.lstat(path)
    return sha256_file(path), int(st.st_mtime_ns)


def run_cmd(argv: list[str], timeout: int = 25) -> tuple[int, str, str]:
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


def validate_four_c_daemons(base_dir: str, staged_ossec: str) -> tuple[bool, dict]:
    passed: list[str] = []
    failed: dict[str, str] = {}
    for daemon in C_FLAG_DAEMONS:
        bin_path = os.path.join(base_dir, "bin", daemon)
        if not os.path.isfile(bin_path):
            failed[daemon] = f"Binary not found: {bin_path}"
            continue
        rc, out, err = run_cmd([bin_path, "-c", staged_ossec, "-t"])
        if rc == 0:
            passed.append(daemon)
        else:
            lines = (err.strip() or out.strip() or f"exit {rc}").splitlines()
            failed[daemon] = lines[-1] if lines else f"exit {rc}"
    return (len(failed) == 0), {"passed_daemons": passed, "failed_daemons": failed}


def validate_modulesd_isolated(
    base_dir: str,
    staged_ossec: str,
    staged_lio: str = "",
) -> tuple[bool, dict]:
    """Run `wazuh-modulesd -t` inside a private mount namespace bind-mounting staged config(s).

    Fails closed if `unshare` or `mount --bind` cannot establish isolation.
    Never modifies the live host mount namespace or live configuration files.
    """
    modulesd_bin = os.path.join(base_dir, "bin", MODULESD_DAEMON)
    live_ossec = os.path.join(base_dir, "etc", "ossec.conf")
    live_lio = os.path.join(base_dir, "etc", "local_internal_options.conf")

    if not os.path.isfile(modulesd_bin):
        return False, {"error": f"Binary not found: {modulesd_bin}", "isolation_established": False}
    if not os.path.isfile(live_ossec):
        return False, {"error": f"Live ossec.conf mount target not found: {live_ossec}", "isolation_established": False}

    unshare_bin = shutil.which("unshare")
    mount_bin = shutil.which("mount")
    if not unshare_bin or not mount_bin:
        return False, {
            "error": "Required mount-namespace binaries ('unshare' and/or 'mount') not found; failing closed.",
            "isolation_established": False,
        }

    before_snap = file_guard_snapshot(live_ossec)

    # Root uses `--mount --propagation private` directly (preserving real root/wazuh gid for Privsep).
    # Non-root (local test harness) adds `--user --map-root-user`.
    unshare_cmd = [unshare_bin]
    if os.geteuid() != 0:
        unshare_cmd.extend(["--user", "--map-root-user"])
    unshare_cmd.extend(["--mount", "--propagation", "private", "--"])

    # Exit code 97 distinguishes mount/isolation setup failure from modulesd config rejection.
    inner_sh = (
        'MOUNT_BIN="$1"; STAGED_OSSEC="$2"; LIVE_OSSEC="$3"; '
        'STAGED_LIO="$4"; LIVE_LIO="$5"; MODULESD_BIN="$6"; '
        '"$MOUNT_BIN" --bind -- "$STAGED_OSSEC" "$LIVE_OSSEC" || exit 97; '
        'if [ -n "$STAGED_LIO" ] && [ -f "$STAGED_LIO" ] && [ -f "$LIVE_LIO" ]; then '
        '  "$MOUNT_BIN" --bind -- "$STAGED_LIO" "$LIVE_LIO" || exit 97; '
        'fi; '
        'exec "$MODULESD_BIN" -t'
    )
    argv = unshare_cmd + [
        "/bin/sh",
        "-eu",
        "-c",
        inner_sh,
        "soc5-modulesd-ns",
        mount_bin,
        staged_ossec,
        live_ossec,
        staged_lio,
        live_lio,
        modulesd_bin,
    ]
    rc, out, err = run_cmd(argv)
    after_snap = file_guard_snapshot(live_ossec)

    if after_snap != before_snap:
        return False, {
            "error": "CRITICAL: live ossec.conf changed during isolated validation probe.",
            "isolation_established": False,
            "rc": rc,
        }

    if rc == 97 or (rc != 0 and "unshare:" in err):
        lines = (err.strip() or out.strip() or f"exit {rc}").splitlines()
        return False, {
            "error": f"Private mount namespace isolation failed (rc={rc}); failing closed: {lines[-1] if lines else ''}",
            "isolation_established": False,
            "rc": rc,
        }

    if rc == 0:
        return True, {"isolation_established": True, "rc": 0, "daemon": MODULESD_DAEMON}

    lines = (err.strip() or out.strip() or f"exit {rc}").splitlines()
    return False, {
        "isolation_established": True,
        "rc": rc,
        "daemon": MODULESD_DAEMON,
        "error": lines[-1] if lines else f"exit {rc}",
    }


def validate_all_five_daemons(base_dir: str, staged_ossec: str, staged_lio: str = "") -> dict:
    four_ok, four_details = validate_four_c_daemons(base_dir, staged_ossec)
    mod_ok, mod_details = validate_modulesd_isolated(base_dir, staged_ossec, staged_lio=staged_lio)
    return {
        "ok": bool(four_ok and mod_ok),
        "c_flag_daemons": four_details,
        "modulesd_isolated": mod_details,
    }


def verify_staged_capability(base_dir: str) -> dict:
    """Fail-closed prerequisite probe proving:
    1. All 4 `-c` daemons accept valid staged config AND reject malformed XML.
    2. `wazuh-modulesd -t` in a private mount namespace accepts valid staged config AND
       rejects an invalid `<agent-upgrade>` staged config (proving it read the staged bind mount).
    3. Live `/var/ossec/etc/ossec.conf` SHA-256 and mtime_ns remain completely untouched.
    """
    live_ossec = os.path.join(base_dir, "etc", "ossec.conf")
    if not os.path.isfile(live_ossec):
        return {"ok": False, "error": f"Live ossec.conf not found: {live_ossec}"}

    before_snap = file_guard_snapshot(live_ossec)
    with open(live_ossec, "r", encoding="utf-8", errors="replace") as fh:
        live_text = fh.read()

    tmp_dir = tempfile.mkdtemp(prefix="soc5-staged-probe-")
    os.chmod(tmp_dir, 0o700)
    try:
        valid_path = os.path.join(tmp_dir, "valid_ossec.conf")
        invalid_xml_path = os.path.join(tmp_dir, "invalid_xml.conf")
        invalid_mod_path = os.path.join(tmp_dir, "invalid_modulesd.conf")

        with open(valid_path, "w", encoding="utf-8") as fh:
            fh.write(live_text)
        os.chmod(valid_path, 0o444)

        with open(invalid_xml_path, "w", encoding="utf-8") as fh:
            fh.write("<ossec_config>\n  <soc5_invalid_element>\n</ossec_config>\n")
        os.chmod(invalid_xml_path, 0o444)

        # Well-formed XML specifically rejected by wazuh-modulesd's wmodules-agent-upgrade.c
        with open(invalid_mod_path, "w", encoding="utf-8") as fh:
            fh.write(
                "<ossec_config>\n"
                "  <agent-upgrade>\n"
                "    <enabled>soc5_invalid_bool</enabled>\n"
                "  </agent-upgrade>\n"
                "</ossec_config>\n"
            )
        os.chmod(invalid_mod_path, 0o444)

        valid_four_ok, valid_four_det = validate_four_c_daemons(base_dir, valid_path)
        inv_four_ok, inv_four_det = validate_four_c_daemons(base_dir, invalid_xml_path)
        all_four_rejected_invalid = (not inv_four_ok) and (len(inv_four_det["failed_daemons"]) == len(C_FLAG_DAEMONS))

        valid_mod_ok, valid_mod_det = validate_modulesd_isolated(base_dir, valid_path)
        inv_mod_ok, inv_mod_det = validate_modulesd_isolated(base_dir, invalid_mod_path)
        modulesd_rejected_invalid = bool(inv_mod_det.get("isolation_established")) and (not inv_mod_ok)

        after_snap = file_guard_snapshot(live_ossec)
        live_untouched = (before_snap == after_snap)

        overall_ok = bool(
            valid_four_ok
            and all_four_rejected_invalid
            and valid_mod_ok
            and modulesd_rejected_invalid
            and live_untouched
        )
        return {
            "ok": overall_ok,
            "live_untouched": live_untouched,
            "c_flag_valid_passed": valid_four_ok,
            "c_flag_invalid_rejected": all_four_rejected_invalid,
            "c_flag_valid_details": valid_four_det,
            "c_flag_invalid_details": inv_four_det,
            "modulesd_isolation_established": bool(valid_mod_det.get("isolation_established")),
            "modulesd_valid_passed": valid_mod_ok,
            "modulesd_invalid_rejected": modulesd_rejected_invalid,
            "modulesd_valid_details": valid_mod_det,
            "modulesd_invalid_details": inv_mod_det,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Wazuh 5.0.0 isolated staged configuration validator.")
    parser.add_argument(
        "--verify-capability",
        metavar="BASE_DIR",
        help="Verify 4-daemon -c -t AND private-mount-namespace wazuh-modulesd -t (valid + invalid candidates).",
    )
    args = parser.parse_args()

    if args.verify_capability:
        res = verify_staged_capability(args.verify_capability)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1

    # Stdin JSON hook protocol invoked by soc5_config_engine
    try:
        req = json.loads(sys.stdin.read())
        params = req.get("params") or {}
        base_dir = str(params.get("base_dir") or "/var/ossec")
        staged_files: dict[str, str] = req.get("staged_files") or {}

        live_ossec = os.path.normpath(os.path.join(base_dir, "etc", "ossec.conf"))
        live_lio = os.path.normpath(os.path.join(base_dir, "etc", "local_internal_options.conf"))

        staged_ossec = staged_files.get(live_ossec)
        staged_lio = staged_files.get(live_lio, "")

        # Only run Wazuh daemon XML validation when ossec.conf or local_internal_options.conf is in transaction
        if not staged_ossec and not staged_lio:
            sys.stdout.write(
                json.dumps(
                    {"ok": True, "skipped": True, "reason": "No Wazuh agent config files in staged transaction."},
                    sort_keys=True,
                )
                + "\n"
            )
            return 0

        if not staged_ossec:
            # KV-only transaction (e.g. local_internal_options.conf): validate live ossec.conf with staged LIO
            staged_ossec = live_ossec

        res = validate_all_five_daemons(base_dir, staged_ossec, staged_lio=staged_lio)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
