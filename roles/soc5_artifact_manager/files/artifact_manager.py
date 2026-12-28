#!/usr/bin/env python3
"""SOC5 Shared Artifact & Script Deployment Primitive (stdlib-only).

Atomically deploys, updates, repairs, verifies, removes, and rolls back files
such as custom scripts (`0750`), local SCA policies (`0640`), systemd unit/timer
files (`0644`), and supporting assets.

Guarantees:
1. Canonical path enforcement: rejects relative paths, `..`, symlinks (target or
   parent directories), and destinations outside `allowed_roots`.
2. Mandatory SHA-256 verification before any live file write.
3. Provenance (`pre_existing` vs `soc5_created`) and multi-owner reference counting
   in `soc5_state_store.py` (never deletes pre-existing or shared artifacts).
4. Unified `0700` backup manifests with verified SHA-256 + metadata rollback.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import grp
import hashlib
import json
import os
import pwd
import shutil
import stat
import sys
import tempfile

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
for _candidate in (_SCRIPT_DIR, os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "..", "lib"))):
    if _candidate not in sys.path and os.path.isdir(_candidate):
        sys.path.insert(0, _candidate)

import soc5_state_store as store  # noqa: E402

VALID_ACTIONS = frozenset({"deploy", "update", "repair", "remove", "verify", "rollback"})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonicalize_dest(raw_path: str, allowed_roots: list[str]) -> str:
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError("Artifact destination path must be a non-empty string.")
    if "\x00" in raw_path:
        raise ValueError("Artifact destination path contains NUL byte.")
    if not os.path.isabs(raw_path):
        raise ValueError(f"Artifact destination must be absolute: '{raw_path}'.")
    parts = raw_path.split("/")
    if ".." in parts:
        raise ValueError(f"Path traversal ('..') forbidden in artifact destination: '{raw_path}'.")

    normalized = os.path.normpath(raw_path)
    # Reject symlinks anywhere along existing prefix or target itself
    cur = "/"
    for seg in [p for p in normalized.split("/") if p]:
        cur = os.path.join(cur, seg)
        if os.path.lexists(cur) and os.path.islink(cur):
            raise ValueError(f"Symlink component rejected in artifact destination '{normalized}' at '{cur}'.")

    if allowed_roots:
        norm_roots = [os.path.normpath(str(r)) for r in allowed_roots if str(r).strip()]
        if not any(normalized == r or normalized.startswith(r.rstrip("/") + "/") for r in norm_roots):
            raise ValueError(
                f"Artifact destination '{normalized}' is outside allowed_roots {norm_roots}."
            )
    return normalized


def parse_mode(mode_raw: object, default_mode: int = 0o640) -> int:
    if mode_raw is None or str(mode_raw).strip() == "":
        return default_mode
    if isinstance(mode_raw, int):
        return mode_raw
    s = str(mode_raw).strip()
    return int(s, 8)


def resolve_uid_gid(owner: str | None, group: str | None) -> tuple[int, int]:
    uid = -1
    gid = -1
    if owner:
        uid = pwd.getpwnam(str(owner)).pw_uid
    if group:
        gid = grp.getgrnam(str(group)).gr_gid
    return uid, gid


def atomic_write_bytes(dest: str, data: bytes, mode: int, owner: str | None = None, group: str | None = None) -> None:
    parent = os.path.dirname(dest)
    os.makedirs(parent, mode=0o755, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".soc5-art-", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        uid, gid = resolve_uid_gid(owner, group)
        if uid != -1 or gid != -1:
            os.chown(tmp_path, uid, gid)
        os.replace(tmp_path, dest)
        os.chmod(dest, mode)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _load_payload_bytes(art: dict) -> bytes:
    if art.get("content_b64") is not None:
        return base64.b64decode(str(art["content_b64"]))
    if art.get("content") is not None:
        return str(art["content"]).encode("utf-8")
    src = str(art.get("staged_src") or "").strip()
    if src:
        if not os.path.isfile(src) or os.path.islink(src):
            raise FileNotFoundError(f"Staged artifact payload not found or symlink: '{src}'.")
        with open(src, "rb") as fh:
            return fh.read()
    raise ValueError(f"Artifact '{art.get('dest')}' missing content_b64, content, or staged_src.")


def _create_backup_dir(backup_root: str) -> str:
    os.makedirs(backup_root, mode=0o700, exist_ok=True)
    os.chmod(backup_root, 0o700)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bdir = tempfile.mkdtemp(prefix=f"artifacts-{stamp}-", dir=backup_root)
    os.chmod(bdir, 0o700)
    return bdir


def _rollback_artifacts(req: dict, check_mode: bool = False) -> dict:
    manifest_path = str(req.get("backup_manifest") or "").strip()
    state_file = str(req.get("state_file") or store.DEFAULT_STATE_FILE)
    owner_ref = store.validate_owner_ref(str(req.get("owner_ref") or ""))
    if not manifest_path or not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Artifact backup manifest not found: '{manifest_path}'.")

    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    restored: list[str] = []
    removed_created: list[str] = []
    errors: list[str] = []

    for rec in reversed(manifest.get("files") or []):
        dest = str(rec["dest"])
        try:
            if rec.get("existed"):
                bcopy = str(rec["backup_file"])
                if not os.path.isfile(bcopy):
                    raise FileNotFoundError(f"Missing backup copy '{bcopy}' for '{dest}'.")
                with open(bcopy, "rb") as bfh:
                    data = bfh.read()
                if sha256_bytes(data) != rec["sha256"]:
                    raise ValueError(f"Backup copy SHA-256 mismatch for '{dest}'.")
                if not check_mode:
                    atomic_write_bytes(dest, data, int(rec["mode"]))
                    if os.geteuid() == 0:
                        os.chown(dest, int(rec["uid"]), int(rec["gid"]))
                    os.utime(dest, ns=(int(rec["mtime_ns"]), int(rec["mtime_ns"])))
                    # Post-restore verification
                    if sha256_file(dest) != rec["sha256"]:
                        raise RuntimeError(f"Post-restore SHA-256 verification failed for '{dest}'.")
                    if stat.S_IMODE(os.stat(dest).st_mode) != int(rec["mode"]):
                        raise RuntimeError(f"Post-restore mode verification failed for '{dest}'.")
                restored.append(dest)
            else:
                if os.path.lexists(dest) and not check_mode:
                    os.unlink(dest)
                    if os.path.lexists(dest):
                        raise RuntimeError(f"Failed to remove newly created artifact '{dest}' during rollback.")
                removed_created.append(dest)
        except Exception as exc:
            errors.append(f"{dest}: {exc}")

    # Restore state.json references if requested and no file restore errors
    if not check_mode and not errors:
        with store.state_lock(state_file):
            st = store.load_state(state_file)
            for dest in removed_created:
                store.release_resource_owner(st, "artifact", dest, owner_ref, remove_if_unowned=True)
            store.save_state(state_file, st)

    if errors:
        return {
            "ok": False,
            "action": "rollback",
            "rollback_status": "rollback_failed_manual_intervention_required",
            "restored": restored,
            "removed_created": removed_created,
            "errors": errors,
        }
    return {
        "ok": True,
        "action": "rollback",
        "check_mode": check_mode,
        "changed": bool(restored or removed_created),
        "rollback_status": "rollback_verified_recovered",
        "restored": restored,
        "removed_created": removed_created,
    }


def execute_artifact_action(req: dict, check_mode: bool = False) -> dict:
    action = str(req.get("action") or "").strip().lower()
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported artifact action '{action}' (expected {sorted(VALID_ACTIONS)}).")
    if action == "rollback":
        return _rollback_artifacts(req, check_mode=check_mode)

    owner_ref = store.validate_owner_ref(str(req.get("owner_ref") or ""))
    state_file = str(req.get("state_file") or store.DEFAULT_STATE_FILE)
    allowed_roots = [str(r) for r in (req.get("allowed_roots") or []) if str(r).strip()]
    backup_root = str(req.get("backup_root") or "/var/tmp/soc5-artifact-backups")
    artifacts = list(req.get("artifacts") or [])

    if action == "verify":
        results: list[dict] = []
        all_valid = True
        for art in artifacts:
            dest = canonicalize_dest(str(art.get("dest") or ""), allowed_roots)
            expected_sha = str(art.get("expected_sha256") or "").strip().lower()
            expected_mode = parse_mode(art.get("mode"), 0o640)
            if not os.path.isfile(dest):
                results.append({"dest": dest, "status": "missing", "valid": False})
                all_valid = False
                continue
            actual_sha = sha256_file(dest)
            actual_mode = stat.S_IMODE(os.stat(dest).st_mode)
            sha_ok = (not expected_sha) or (actual_sha == expected_sha)
            mode_ok = actual_mode == expected_mode
            ok = sha_ok and mode_ok
            if not ok:
                all_valid = False
            results.append(
                {
                    "dest": dest,
                    "status": "ok" if ok else "drifted",
                    "valid": ok,
                    "sha256_match": sha_ok,
                    "mode_match": mode_ok,
                    "actual_sha256": actual_sha,
                    "actual_mode": oct(actual_mode),
                }
            )
        return {
            "ok": True,
            "action": "verify",
            "check_mode": check_mode,
            "changed": False,
            "all_valid": all_valid,
            "results": results,
        }

    with store.state_lock(state_file):
        st = store.load_state(state_file)

        if action in ("deploy", "update", "repair"):
            prepared: list[dict] = []
            for art in artifacts:
                dest = canonicalize_dest(str(art.get("dest") or ""), allowed_roots)
                data = _load_payload_bytes(art)
                actual_payload_sha = sha256_bytes(data)
                expected_sha = str(art.get("expected_sha256") or "").strip().lower()
                if not expected_sha:
                    raise ValueError(
                        f"Mandatory SHA-256 verification: artifact '{dest}' missing required 'expected_sha256'."
                    )
                if actual_payload_sha != expected_sha:
                    raise ValueError(
                        f"SHA-256 mismatch for artifact '{dest}': expected '{expected_sha}', "
                        f"got '{actual_payload_sha}'."
                    )
                mode = parse_mode(art.get("mode"), 0o640)
                owner = art.get("owner")
                group = art.get("group")
                prepared.append(
                    {
                        "dest": dest,
                        "data": data,
                        "sha256": actual_payload_sha,
                        "mode": mode,
                        "owner": owner,
                        "group": group,
                    }
                )

            backup_dir = ""
            backup_records: list[dict] = []
            changed_files: list[str] = []
            repaired_files: list[str] = []
            unchanged_files: list[str] = []

            for idx, item in enumerate(prepared):
                dest = item["dest"]
                existed = os.path.exists(dest)
                needs_write = True
                prev_sha = None
                prev_mode = None
                prev_uid = None
                prev_gid = None
                prev_mtime_ns = None

                if existed:
                    st_info = os.stat(dest)
                    if not stat.S_ISREG(st_info.st_mode):
                        raise ValueError(f"Refusing to overwrite non-regular file at '{dest}'.")
                    prev_sha = sha256_file(dest)
                    prev_mode = stat.S_IMODE(st_info.st_mode)
                    prev_uid = st_info.st_uid
                    prev_gid = st_info.st_gid
                    prev_mtime_ns = st_info.st_mtime_ns
                    if prev_sha == item["sha256"] and prev_mode == item["mode"]:
                        needs_write = False

                is_tracked = f"artifact:{dest}" in (st.get("resources") or {})

                if needs_write:
                    changed_files.append(dest)
                    if action == "repair":
                        repaired_files.append(dest)
                    if not check_mode:
                        if not backup_dir:
                            backup_dir = _create_backup_dir(backup_root)
                        rec = {
                            "dest": dest,
                            "existed": existed,
                            "sha256": prev_sha,
                            "mode": prev_mode,
                            "uid": prev_uid,
                            "gid": prev_gid,
                            "mtime_ns": prev_mtime_ns,
                            "backup_file": None,
                        }
                        if existed:
                            bcopy = os.path.join(backup_dir, f"{idx:03d}_{os.path.basename(dest)}")
                            shutil.copy2(dest, bcopy)
                            os.chmod(bcopy, 0o600)
                            rec["backup_file"] = bcopy
                        backup_records.append(rec)
                        atomic_write_bytes(
                            dest,
                            item["data"],
                            item["mode"],
                            owner=item["owner"],
                            group=item["group"],
                        )
                else:
                    unchanged_files.append(dest)

                if not check_mode:
                    store.register_resource(
                        st,
                        "artifact",
                        dest,
                        owner_ref,
                        pre_existing=(existed and not is_tracked),
                        pre_existing_state={
                            "exists": existed,
                            "sha256": prev_sha,
                            "mode": oct(prev_mode) if prev_mode is not None else None,
                        },
                        active=True,
                        metadata={"sha256": item["sha256"], "mode": oct(item["mode"])},
                    )

            manifest_path = ""
            if backup_dir and backup_records and not check_mode:
                manifest_path = os.path.join(backup_dir, "backup_manifest.json")
                with open(manifest_path, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "owner_ref": owner_ref,
                            "action": action,
                            "created_at": store.utc_now_iso(),
                            "files": backup_records,
                        },
                        fh,
                        indent=2,
                        sort_keys=True,
                    )
                os.chmod(manifest_path, 0o600)

            if not check_mode:
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": action,
                "check_mode": check_mode,
                "changed": bool(changed_files),
                "owner_ref": owner_ref,
                "changed_files": changed_files,
                "repaired_files": repaired_files,
                "unchanged_files": unchanged_files,
                "backup_manifest": manifest_path,
            }

        if action == "remove":
            removed: list[str] = []
            skipped: list[dict] = []
            changed = False

            for art in artifacts:
                dest = canonicalize_dest(str(art.get("dest") or ""), allowed_roots)
                dec = store.evaluate_removal(st, "artifact", dest, owner_ref)
                if not dec["allowed"]:
                    skipped.append(
                        {
                            "dest": dest,
                            "reason": dec["reason"],
                            "provenance": dec["provenance"],
                            "remaining_owners": dec["remaining_owners"],
                        }
                    )
                    if not check_mode and f"artifact:{dest}" in (st.get("resources") or {}):
                        prev_owners = list(st["resources"][f"artifact:{dest}"].get("owners") or [])
                        if owner_ref in prev_owners:
                            store.release_resource_owner(
                                st, "artifact", dest, owner_ref, remove_if_unowned=True
                            )
                            changed = True
                    continue

                existed = os.path.lexists(dest)
                if existed and not check_mode:
                    os.unlink(dest)
                if not check_mode:
                    store.release_resource_owner(st, "artifact", dest, owner_ref, remove_if_unowned=True)
                removed.append(dest)
                if existed:
                    changed = True

            if not check_mode:
                store.save_state(state_file, st)

            return {
                "ok": True,
                "action": "remove",
                "check_mode": check_mode,
                "changed": changed,
                "owner_ref": owner_ref,
                "removed": removed,
                "skipped": skipped,
            }

    raise RuntimeError(f"Unhandled artifact action '{action}'.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC5 Shared Artifact & Script Deployment Primitive.")
    parser.add_argument("--request-b64", required=True, help="Base64-encoded JSON request.")
    parser.add_argument("--check", action="store_true", help="Check mode (no live file or state mutations).")
    args = parser.parse_args()
    try:
        req = json.loads(base64.b64decode(args.request_b64).decode("utf-8"))
        res = execute_artifact_action(req, check_mode=args.check)
        sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
        return 0 if res.get("ok") else 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
