#!/usr/bin/env python3
"""Parse safe output from `wazuh-agent-auth --show-token` and detect conflicts
against optional independent Manager variables.

Security property:
- Reads ONLY the redacted metadata emitted by Wazuh 5.0.0's `w_etoken_describe()`
  (ver, adr, pin/ca, id, credential: present|absent) — NEVER handles or logs the
  raw enrollment token or decoded secret.

Address format (matching Wazuh 5.0.0 src/shared/src/enrollment_token.c `adr_parse`):
- <HOST>[:<PORT>][/<PREFIX>]
- IPv6 literals are bracketed: [<IPv6>][:<PORT>][/<PREFIX>]
- Default port when omitted: 1517 (configurable via --default-port)
- Default prefix when omitted: "wazuh-manager" (configurable via --default-prefix)
- Explicit trailing slash ("host/") means empty prefix "" (no prefix).
"""

import argparse
import ipaddress
import json
import sys


def normalize_host(host: str) -> str:
    value = host.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    # Strip RFC 6874 zone encoding only for IP comparison if absent; keep raw for link-local
    if "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return value.lower()


def parse_adr(adr: str, default_port: int, default_prefix: str) -> dict:
    s = adr.strip()
    if not s:
        raise ValueError("Enrollment token 'adr' field is empty.")

    prefix_from_default = True
    prefix = default_prefix

    if s.startswith("["):
        close_idx = s.find("]")
        if close_idx == -1:
            raise ValueError(f"Malformed IPv6 bracketed address in token 'adr': {adr!r}")
        host = s[1:close_idx]
        if not host:
            raise ValueError(f"Empty IPv6 host in token 'adr': {adr!r}")
        rest = s[close_idx + 1:]
    else:
        # Split authority before first '/'
        slash_idx = s.find("/")
        authority = s if slash_idx == -1 else s[:slash_idx]
        rest = "" if slash_idx == -1 else s[slash_idx:]
        if ":" in authority:
            host, port_part = authority.split(":", 1)
            rest = ":" + port_part + rest
        else:
            host = authority
        if not host:
            raise ValueError(f"Empty host in token 'adr': {adr!r}")

    port_from_default = True
    port = default_port

    if rest.startswith(":"):
        rest = rest[1:]
        slash_idx = rest.find("/")
        port_str = rest if slash_idx == -1 else rest[:slash_idx]
        rest = "" if slash_idx == -1 else rest[slash_idx:]
        if not port_str.isdigit():
            raise ValueError(f"Invalid port in token 'adr': {adr!r}")
        port = int(port_str)
        if port < 1 or port > 65535:
            raise ValueError(f"Port out of range (1-65535) in token 'adr': {port}")
        port_from_default = False

    if rest.startswith("/"):
        prefix = rest[1:]
        prefix_from_default = False
    elif rest != "":
        raise ValueError(f"Unexpected trailing characters in token 'adr': {adr!r}")

    return {
        "raw_adr": s,
        "host": host,
        "port": port,
        "port_from_default": port_from_default,
        "prefix": prefix,
        "prefix_from_default": prefix_from_default,
    }


def parse_show_token_output(text: str, default_port: int, default_prefix: str) -> dict:
    fields = {}
    has_ca = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if key == "ca":
            if val.lower() == "unreadable":
                raise ValueError("Embedded CA certificate in enrollment token is unreadable.")
            if val:
                has_ca = True
        elif key.startswith("ca ") and val:
            has_ca = True
            fields[key] = val
        else:
            fields[key] = val

    if "adr" not in fields:
        raise ValueError("Missing 'adr:' line in wazuh-agent-auth --show-token output.")

    adr_info = parse_adr(fields["adr"], default_port, default_prefix)
    cred_val = fields.get("credential", "").lower()
    if cred_val not in ("present", "absent"):
        raise ValueError(f"Unexpected 'credential:' value in --show-token output: {cred_val!r}")

    has_pin = "pin" in fields and bool(fields["pin"])
    return {
        "ver": int(fields["ver"]) if fields.get("ver", "").isdigit() else fields.get("ver", ""),
        **adr_info,
        "has_pin": has_pin,
        "has_ca": has_ca,
        "has_trust_anchor": has_pin or has_ca,
        "token_id": fields.get("id", ""),
        "credential_present": cred_val == "present",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Parse safe wazuh-agent-auth --show-token output.")
    parser.add_argument("--input-file", default="", help="Path to file containing --show-token output (defaults to stdin).")
    parser.add_argument("--default-port", type=int, default=1517)
    parser.add_argument("--default-prefix", default="wazuh-manager")
    parser.add_argument("--expected-address", default="")
    parser.add_argument("--expected-port", default="")
    parser.add_argument("--expected-prefix", default="")
    args = parser.parse_args()

    if args.input_file:
        with open(args.input_file, "r", encoding="utf-8") as fh:
            raw_text = fh.read()
    else:
        raw_text = sys.stdin.read()
    try:
        parsed = parse_show_token_output(raw_text, args.default_port, args.default_prefix)
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    conflicts = []

    if args.expected_address.strip():
        if normalize_host(args.expected_address) != normalize_host(parsed["host"]):
            conflicts.append(
                f"Manager address conflict: configured wazuh_manager_address='{args.expected_address.strip()}' "
                f"!= enrollment token host='{parsed['host']}'."
            )

    if args.expected_port.strip():
        if not args.expected_port.strip().isdigit():
            sys.stderr.write(f"ERROR: Invalid wazuh_manager_port value: {args.expected_port!r}\n")
            return 2
        exp_port = int(args.expected_port.strip())
        if exp_port != parsed["port"]:
            conflicts.append(
                f"Manager port conflict: configured wazuh_manager_port={exp_port} "
                f"!= effective enrollment token port={parsed['port']}."
            )

    if args.expected_prefix.strip():
        exp_prefix = args.expected_prefix.strip().lstrip("/")
        if exp_prefix != parsed["prefix"]:
            conflicts.append(
                f"Manager prefix conflict: configured wazuh_manager_prefix='{exp_prefix}' "
                f"!= effective enrollment token prefix='{parsed['prefix']}'."
            )

    if conflicts:
        for msg in conflicts:
            sys.stderr.write(f"CONFLICT: {msg}\n")
        return 10

    sys.stdout.write(json.dumps(parsed, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
