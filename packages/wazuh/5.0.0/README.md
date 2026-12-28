# Official Wazuh 5.0.0 Agent Artifacts (Controller-Side Staging)

Place the **unmodified** official Wazuh 5.0.0 vendor artifacts here on the Ansible Controller before running `playbooks/install.yml`:

```text
packages/wazuh/5.0.0/
├── amd64/
│   └── wazuh-agent_5.0.0-1_amd64.deb       # Excluded from Git (.gitignore)
└── verification/
    └── GPG-KEY-WAZUH                        # Official Wazuh armored public key (excluded from Git)
```

## Verification Contract
- **Pinned fingerprint (`wazuh/wazuh-ansible@v5.0.0`):** `0DCFCA5547B19D2A6099506096B3EE5F29111145`
- **Why not plain `apt` or `gpgv` directly on `.deb`?** `apt` ignores signatures embedded inside local `.deb` archives. Official Wazuh 5.0.0 `.deb` files embed an `ar` member named `_gpgbuilder`.
- **Verifier used in `roles/wazuh_install/files/verify_package_signature.py`:** Reuses the official `wazuh/wazuh-ansible@v5.0.0` verifier, which parses `GPG-KEY-WAZUH`, enforces the single-key pinned fingerprint, verifies `_gpgbuilder` via `gpgv`, and matches SHA-1 + size of every archive member.
- **No repackaging:** Never unpack, modify, or re-sign the official `wazuh-agent` DEB.
