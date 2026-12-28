#!/usr/bin/env python3
"""Stage an isolated mock Wazuh 5.0.0 tree for real Ansible integration tests of roles/wazuh_local_config."""

from __future__ import annotations

import argparse
import json
import os
import stat
import textwrap

DAEMONS = (
    "wazuh-agentd",
    "wazuh-execd",
    "wazuh-logcollector",
    "wazuh-modulesd",
    "wazuh-syscheckd",
    "wazuh-control",
    "wazuh-agent-auth",
)


def write_exec(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(path, 0o755)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--identity-mode", default="enrolled", choices=("enrolled", "inconsistent"))
    parser.add_argument("--agent-status", default="connected", choices=("connected", "disconnected"))
    parser.add_argument("--with-telemetry", action="store_true")
    args = parser.parse_args()

    base = os.path.join(args.root, "wazuh")
    stub_bin = os.path.join(args.root, "stub_bin")
    apt_dir = os.path.join(args.root, "apt_prefs")
    for rel in ("bin", "etc/certs", "etc/shared", "var/run", "logs", "backup", "ruleset/sca"):
        os.makedirs(os.path.join(base, rel), exist_ok=True)
    for pol in ("cis_ubuntu24-04.yml", "cis_ubuntu26-04.yml", "cis_debian13.yml"):
        with open(os.path.join(base, "ruleset", "sca", pol), "w", encoding="utf-8") as fh:
            fh.write("policy:\n  id: cis_mock\n")
    os.makedirs(stub_bin, exist_ok=True)
    os.makedirs(apt_dir, exist_ok=True)

    # Multi-sibling <ossec_config> with comments, Manager-owned blocks, and legacy WPK CA tags
    ossec_conf = textwrap.dedent(
        """\
        <!-- SOC5 integration test top comment -->
        <ossec_config>
          <agent>
            <manager>
              <endpoint>192.168.123.193:1517/wazuh-manager/</endpoint>
            </manager>
            <ssl>
              <verify_host>yes</verify_host>
            </ssl>
          </agent>

          <!-- Manager-owned FIM section -->
          <syscheck>
            <disabled>no</disabled>
            <frequency>43200</frequency>
          </syscheck>

          <!-- Commented-out active-response MUST remain untouched:
          <active-response>
            <disabled>no</disabled>
          </active-response>
          -->

          <active-response>
            <disabled>no</disabled>
            <ca_store>etc/custom_wpk_ca.pem</ca_store>
            <ca_verification>yes</ca_verification>
          </active-response>
        </ossec_config>

        <ossec_config>
          <sca>
            <enabled>yes</enabled>
          </sca>
          <localfile>
            <log_format>syslog</log_format>
            <location>/var/log/auth.log</location>
          </localfile>
        </ossec_config>
        """
    )
    ossec_path = os.path.join(base, "etc", "ossec.conf")
    with open(ossec_path, "w", encoding="utf-8") as fh:
        fh.write(ossec_conf)
    os.chmod(ossec_path, 0o640)

    lio_path = os.path.join(base, "etc", "local_internal_options.conf")
    with open(lio_path, "w", encoding="utf-8") as fh:
        fh.write("# Existing operator comment\nagent.debug=1\n")
    os.chmod(lio_path, 0o640)

    # Identity files
    ck_path = os.path.join(base, "etc", "client.keys")
    ca_path = os.path.join(base, "etc", "certs", "root-ca.pem")
    anc_path = os.path.join(base, "etc", "certs", ".anchor-committed")
    ree_path = os.path.join(base, "etc", "reenroll.secret")

    if args.identity_mode == "enrolled":
        with open(ck_path, "w", encoding="utf-8") as fh:
            fh.write("001 lab-host any deadbeef\n")
        os.chmod(ck_path, 0o640)
        with open(ca_path, "w", encoding="utf-8") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n")
        os.chmod(ca_path, 0o644)
        with open(anc_path, "w", encoding="utf-8") as fh:
            fh.write("committed\n")
        os.chmod(anc_path, 0o644)
        with open(ree_path, "w", encoding="utf-8") as fh:
            fh.write("mock-reenroll-secret\n")
        os.chmod(ree_path, 0o640)
    else:
        # Partial/inconsistent identity: client.keys non-empty, other 3 absent
        with open(ck_path, "w", encoding="utf-8") as fh:
            fh.write("001 partial-host any deadbeef\n")
        os.chmod(ck_path, 0o640)

    # Agent state file
    state_path = os.path.join(base, "var", "run", "wazuh-agentd.state")
    with open(state_path, "w", encoding="utf-8") as fh:
        fh.write(f"status='{args.agent_status}'\nlast_keepalive='2026-12-28 00:00:00'\n")

    # Optional ossec.log (empty by default -> Layer 5 telemetry will be unavailable!)
    log_path = os.path.join(base, "logs", "ossec.log")
    with open(log_path, "w", encoding="utf-8") as fh:
        if args.with_telemetry:
            fh.write("2026/12/28 00:00:01 wazuh-agentd: INFO: Connected to the server.\n")
        else:
            fh.write("")

    # Stub Wazuh 5.0.0 daemons implementing `-c <staged> -t`
    daemon_script = textwrap.dedent(
        """\
        #!/usr/bin/env python3
        import re, sys, xml.etree.ElementTree as ET
        args = sys.argv[1:]
        if "-t" in args:
            if "-c" in args:
                cfg = args[args.index("-c") + 1]
            else:
                import os
                cfg = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "etc", "ossec.conf")
            with open(cfg, "r", encoding="utf-8") as fh:
                raw = fh.read()
            cleaned = re.sub(r"<!--.*?-->", "", raw, flags=re.S).strip()
            try:
                ET.fromstring("<root>" + cleaned + "</root>")
            except Exception as exc:
                sys.stderr.write(f"XML syntax error: {exc}\\n")
                sys.exit(1)
            sys.exit(0)
        sys.exit(0)
        """
    )
    modulesd_script = textwrap.dedent(
        """\
        #!/usr/bin/env python3
        import os, re, sys, xml.etree.ElementTree as ET
        args = sys.argv[1:]
        if "-c" in args:
            sys.stderr.write("wazuh-modulesd: invalid option -- 'c'\\n")
            sys.exit(1)
        if "-t" in args:
            cfg = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "etc", "ossec.conf")
            with open(cfg, "r", encoding="utf-8") as fh:
                raw = fh.read()
            cleaned = re.sub(r"<!--.*?-->", "", raw, flags=re.S).strip()
            try:
                root = ET.fromstring("<root>" + cleaned + "</root>")
            except Exception as exc:
                sys.stderr.write(f"XML syntax error: {exc}\\n")
                sys.exit(1)
            for au in root.iter("agent-upgrade"):
                en = au.find("enabled")
                if en is not None and (en.text or "").strip() not in ("yes", "no"):
                    sys.stderr.write("Invalid content for tag 'enabled' at module 'agent-upgrade'.\\n")
                    sys.exit(1)
            sys.exit(0)
        sys.exit(0)
        """
    )
    for d in DAEMONS:
        if d == "wazuh-control":
            write_exec(
                os.path.join(base, "bin", d),
                '#!/bin/sh\nfor x in wazuh-agentd wazuh-execd wazuh-logcollector wazuh-modulesd wazuh-syscheckd; do echo "$x is running..."; done\n',
            )
        elif d == "wazuh-modulesd":
            write_exec(os.path.join(base, "bin", d), modulesd_script)
        else:
            write_exec(os.path.join(base, "bin", d), daemon_script)

    # Stub system commands (dpkg-query, systemctl, apt-mark) on private PATH
    write_exec(
        os.path.join(stub_bin, "dpkg-query"),
        "#!/bin/sh\necho 'install ok installed|5.0.0-1'\n",
    )
    write_exec(
        os.path.join(stub_bin, "systemctl"),
        textwrap.dedent(
            """\
            #!/bin/sh
            case "$1" in
              is-enabled) echo "enabled"; exit 0 ;;
              is-active) echo "active"; exit 0 ;;
              show) echo "0"; exit 0 ;;
              *) exit 0 ;;
            esac
            """
        ),
    )
    write_exec(os.path.join(stub_bin, "apt-mark"), "#!/bin/sh\nexit 0\n")

    print(
        json.dumps(
            {
                "base_dir": base,
                "stub_bin": stub_bin,
                "apt_pin_path": os.path.join(apt_dir, "99-soc5-wazuh-agent"),
                "state_file": state_path,
                "identity_files": {
                    "client_keys": ck_path,
                    "root_ca": ca_path,
                    "anchor_committed": anc_path,
                    "reenroll_secret": ree_path,
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
