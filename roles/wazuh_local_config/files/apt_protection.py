#!/usr/bin/env python3
"""SOC5 Specialized Pre-Transform — Opt-In APT Upgrade Protection Pin for wazuh-agent.

Kept strictly separate from the generic soc5_config_engine, while participating in the
same unified transaction lock, backup manifest, and verified rollback when selected
together with Wazuh configurations (and never triggering a wazuh-agent restart).
"""

from __future__ import annotations

import json
import sys


def main() -> int:
    try:
        req = json.loads(sys.stdin.read())
        current = str(req.get("content") or "")
        params = req.get("params") or {}
        state = str(params.get("state") or "unmanaged").strip().lower()
        priority = int(params.get("pin_priority", -1))

        if state == "present":
            desired = (
                "# Managed by SOC5-ANSIBLE (specialized apt_protection operation)\n"
                "# Prevents accidental ordinary APT upgrades of wazuh-agent; WPK upgrades remain unaffected.\n"
                "Package: wazuh-agent\n"
                "Pin: release *\n"
                f"Pin-Priority: {priority}\n"
            )
            changed = desired != current
            sys.stdout.write(
                json.dumps(
                    {
                        "ok": True,
                        "content": desired,
                        "changed": changed,
                        "absent": False,
                        "notes": ["apt_protection_present"] if changed else [],
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            return 0

        if state == "absent":
            changed = bool(current)
            sys.stdout.write(
                json.dumps(
                    {
                        "ok": True,
                        "content": "",
                        "changed": changed,
                        "absent": True,
                        "notes": ["apt_protection_removed"] if changed else [],
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            return 0

        raise ValueError(f"Unsupported apt_protection state '{state}' (expected present|absent).")
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
