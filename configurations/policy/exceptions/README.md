# SOC5 Centrally Approved Configuration Policy Exceptions

This directory holds reviewed, narrowly scoped configuration policy exception records referenced by `configurations/policy/approved-exceptions.yml`.

## Governance Rules

1. **No self-granted permissions:** Feature (`features/*/manifest.yml`), custom script (`custom_scripts/*/manifest.yml`), and tool (`tools/*/manifest.yml`) manifests may only pass an `approved_policy_exception_id` referencing an entry in `configurations/policy/approved-exceptions.yml`. Inline exception definitions are rejected unconditionally.
2. **Explicit approval & caller binding:** Every exception must have `approved: true` and an explicit `allowed_callers` list (`feature:<id>`, `script:<id>`, or `tool:<id>`). Any mismatch fails closed.
3. **Immutable security boundaries:** No exception may ever weaken:
   - `immutable_forbidden_sections` (`syscheck`, `sca`, `rootcheck`, `anti_tampering`, `agent-info`, `client`, `client_buffer`)
   - `protected_agent_children` (`manager`, `ssl`, `enrollment`, `batch`, etc.)
   - `banned_patterns` (4.x legacy blocks, deprecated wodles)
   - `permanent_locks` (`wazuh_modules.unmask_credentials=0`)
   - `enforced_security_defaults` (`sca.remote_commands=0`, `wazuh_command.remote_commands=0`, `logcollector.remote_commands=0`)
4. **Selector-pinned scope:** Exceptions touching dual-use local sections (`socket`, `localfile`, `wodle`) must include explicit selector constraints (such as `required_selector_attrs` or `required_selector_has_child`) so unrelated or unmanaged elements remain fingerprint-protected.
