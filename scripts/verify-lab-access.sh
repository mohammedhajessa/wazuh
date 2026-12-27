#!/usr/bin/env bash
# SOC5-ANSIBLE — Laboratory SSH Certificate, Sudo & Ansible Access Verification
#
# Purpose:
#   Proves genuine SSH USER CERTIFICATE authentication (independent of key, CA,
#   or certificate algorithm) along with host-key verification, remote Python 3,
#   sudo privilege escalation, and Ansible connectivity via inventory/hosts.yml.
#
#   Compatible with both temporary laboratory certificates and future IAM-issued
#   certificates (file-based or ssh-agent-based) without modifying this script.
#
# Usage (from the repository root on the Ansible Controller):
#   # File-based certificate (default):
#   SOC5_SSH_USER=test \
#   SOC5_SSH_KEY=~/.ssh/<your_private_key> \
#   SOC5_SSH_CERT=~/.ssh/<your_certificate> \
#   ./scripts/verify-lab-access.sh [inventory_host] [ask_become_pass: 0|1]
#
#   # Agent-based certificate (e.g., short-lived IAM certificate in ssh-agent):
#   SOC5_SSH_USER=<iam_account> \
#   SOC5_SSH_USE_AGENT=true \
#   ./scripts/verify-lab-access.sh [inventory_host] [ask_become_pass: 0|1]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_HOST_ALIAS="${1:-lab-ubuntu26-01}"
ASK_BECOME_PASS="${2:-0}"

SSH_USER="${SOC5_SSH_USER:-test}"
SSH_USE_AGENT="${SOC5_SSH_USE_AGENT:-false}"
SSH_KEY="${SOC5_SSH_KEY:-}"
SSH_CERT="${SOC5_SSH_CERT:-}"
KNOWN_HOSTS="${SOC5_SSH_KNOWN_HOSTS:-${HOME}/.ssh/known_hosts}"
MIN_PYTHON_MAJOR=3
MIN_PYTHON_MINOR=9

# Resolve target address from SOC5_TARGET_ADDR or Ansible inventory
resolve_target_addr() {
  if [[ -n "${SOC5_TARGET_ADDR:-}" ]]; then
    printf '%s\n' "${SOC5_TARGET_ADDR}"
    return 0
  fi
  if command -v ansible-inventory >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    local resolved
    resolved="$(
      cd "${REPO_ROOT}" && \
      ansible-inventory --host "${TARGET_HOST_ALIAS}" 2>/dev/null | \
      python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get("ansible_host", ""))' 2>/dev/null || true
    )"
    if [[ -n "${resolved}" ]]; then
      printf '%s\n' "${resolved}"
      return 0
    fi
  fi
  echo "ERROR: Could not resolve ansible_host for '${TARGET_HOST_ALIAS}'. Set SOC5_TARGET_ADDR or check inventory/hosts.yml." >&2
  return 1
}

# Dynamically discover all certificate-only public key algorithms supported by the installed OpenSSH client.
# Uses PubkeyAcceptedAlgorithms (not key-cert alone) so all client-supported certificate signature algorithms
# are included while EVERY non-certificate public key algorithm is strictly excluded.
discover_cert_only_algorithms() {
  local algos
  algos="$(ssh -Q PubkeyAcceptedAlgorithms 2>/dev/null | grep -E -- '-cert-v[0-9]+@' | paste -sd, - || true)"
  if [[ -z "${algos}" ]]; then
    echo "ERROR: Installed OpenSSH client reported no certificate algorithms via 'ssh -Q PubkeyAcceptedAlgorithms'." >&2
    return 1
  fi
  printf '%s\n' "${algos}"
}

# Validate SSH -vvv debug output strictly:
# - NEVER treats "Offering public key" as proof of authentication.
# - Requires at least one "Server accepts key:" line with an OpenSSH "-CERT" key type.
# - Fails if ANY "Server accepts key:" line accepted a non-certificate key.
# - Requires final "Authenticated to ... using \"publickey\"." confirmation.
verify_cert_auth_debug_log() {
  local debug_log="$1"
  local accepted_lines
  accepted_lines="$(grep -E 'Server accepts key:' "${debug_log}" || true)"

  if [[ -z "${accepted_lines}" ]]; then
    echo "FAIL: SSH server did not accept any key/certificate." >&2
    return 1
  fi

  if printf '%s\n' "${accepted_lines}" | grep -Ev -- 'Server accepts key:.*-CERT([[:space:]]|$)' >/dev/null; then
    echo "FAIL: SSH server accepted a non-certificate public key (fallback detected):" >&2
    printf '%s\n' "${accepted_lines}" >&2
    return 1
  fi

  if ! printf '%s\n' "${accepted_lines}" | grep -E -- 'Server accepts key:.*-CERT([[:space:]]|$)' >/dev/null; then
    echo "FAIL: No certificate acceptance (-CERT) confirmed in SSH debug log." >&2
    return 1
  fi

  if ! grep -E 'Authenticated to .* using "publickey"\.' "${debug_log}" >/dev/null; then
    echo "FAIL: SSH publickey authentication completion not confirmed in debug log." >&2
    return 1
  fi

  return 0
}

# Allow sourcing helper functions for automated unit testing without executing main flow.
if [[ "${SOC5_VERIFY_LIB_ONLY:-0}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi

TMP_WORK_DIR="$(mktemp -d)"
chmod 700 "${TMP_WORK_DIR}"
EPHEMERAL_AGENT_PID=""

cleanup() {
  if [[ -n "${EPHEMERAL_AGENT_PID}" ]]; then
    kill "${EPHEMERAL_AGENT_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_WORK_DIR}"
}
trap cleanup EXIT

TARGET_ADDR="$(resolve_target_addr)"
CERT_ONLY_ALGOS="$(discover_cert_only_algorithms)"

echo "=== [SOC5] Step 1/5: Inspect SSH user certificate & supported client certificate algorithms ==="
echo "Target: ${TARGET_HOST_ALIAS} (${SSH_USER}@${TARGET_ADDR})"
echo "Client certificate-only PubkeyAcceptedAlgorithms: ${CERT_ONLY_ALGOS}"

if [[ "${SSH_USE_AGENT,,}" == "true" ]]; then
  if [[ -z "${SSH_AUTH_SOCK:-}" ]]; then
    echo "ERROR: SOC5_SSH_USE_AGENT=true but SSH_AUTH_SOCK is not set." >&2
    exit 1
  fi
  AGENT_CERTS="$(ssh-add -L 2>/dev/null | grep -E -- '-cert-v[0-9]+@' || true)"
  if [[ -z "${AGENT_CERTS}" ]]; then
    echo "ERROR: No SSH certificate found in ssh-agent (ssh-add -L)." >&2
    exit 1
  fi
  echo "Detected certificate(s) in ssh-agent:"
  printf '%s\n' "${AGENT_CERTS}" | awk '{print "  " $1 " " $3}'
else
  if [[ -z "${SSH_KEY}" ]]; then
    echo "ERROR: SOC5_SSH_KEY must be set when SOC5_SSH_USE_AGENT is false." >&2
    exit 1
  fi
  if [[ -z "${SSH_CERT}" ]]; then
    SSH_CERT="${SSH_KEY}-cert.pub"
  fi
  if [[ ! -f "${SSH_KEY}" ]]; then
    echo "ERROR: Private key not found at ${SSH_KEY}. Set SOC5_SSH_KEY." >&2
    exit 1
  fi
  if [[ ! -f "${SSH_CERT}" ]]; then
    echo "ERROR: SSH certificate not found at ${SSH_CERT}. Set SOC5_SSH_CERT." >&2
    exit 1
  fi

  CERT_INFO="$(ssh-keygen -L -f "${SSH_CERT}")"
  CERT_TYPE_LINE="$(printf '%s\n' "${CERT_INFO}" | grep -E '^[[:space:]]*Type:' || true)"
  if [[ -z "${CERT_TYPE_LINE}" ]] || ! printf '%s\n' "${CERT_TYPE_LINE}" | grep -q 'user certificate'; then
    echo "ERROR: ${SSH_CERT} is not a valid SSH user certificate (${CERT_TYPE_LINE:-missing Type})." >&2
    exit 1
  fi

  CERT_DECLARED_ALGO="$(printf '%s\n' "${CERT_TYPE_LINE}" | awk '{print $2}')"
  if ! printf '%s\n' "${CERT_DECLARED_ALGO}" | grep -Eq -- '-cert-v[0-9]+@'; then
    echo "ERROR: Unrecognized certificate algorithm in ${SSH_CERT}: '${CERT_DECLARED_ALGO}'." >&2
    exit 1
  fi

  echo "Detected user certificate algorithm: ${CERT_DECLARED_ALGO}"
  printf '%s\n' "${CERT_INFO}" | awk '/Type:|Key ID:|Signing CA:|Valid:/ {print} /Principals:/ {p=1; print; next} p && /^[[:space:]]+[A-Za-z0-9._-]+$/ {print; next} {p=0}'

  # OpenSSH removes file-based plain private keys from its identity list when PubkeyAcceptedAlgorithms
  # restricts to certificate-only algorithms, preventing CertificateFile signing on disk.
  # Loading ONLY the provided key + certificate into an isolated ephemeral ssh-agent (killed on EXIT)
  # preserves strict certificate-only PubkeyAcceptedAlgorithms enforcement while allowing OpenSSH
  # to sign the accepted certificate cleanly via the agent.
  ln -s "$(realpath "${SSH_KEY}")" "${TMP_WORK_DIR}/identity"
  ln -s "$(realpath "${SSH_CERT}")" "${TMP_WORK_DIR}/identity-cert.pub"

  eval "$(ssh-agent -s -a "${TMP_WORK_DIR}/agent.sock")" >/dev/null
  EPHEMERAL_AGENT_PID="${SSH_AGENT_PID}"
  ssh-add "${TMP_WORK_DIR}/identity"

  if ! ssh-add -L | grep -Eq -- '-cert-v[0-9]+@'; then
    echo "ERROR: Ephemeral ssh-agent did not load the certificate paired with ${SSH_KEY}." >&2
    exit 1
  fi
fi

# Strict, fresh, certificate-only SSH options:
# - ControlMaster/ControlPath/ControlPersist disabled -> forces a fresh handshake.
# - IdentityFile=none ensures only the isolated agent (containing only the verified cert) is used.
# - PubkeyAcceptedAlgorithms restricted dynamically to *-cert-v*@* -> blocks regular public key fallback.
# - Password, keyboard-interactive, GSSAPI, and hostbased auth disabled.
# - StrictHostKeyChecking=yes preserves independent SSH host identity verification.
CERT_SSH_OPTS=(
  -o "ControlMaster=no"
  -o "ControlPath=none"
  -o "ControlPersist=no"
  -o "IdentityFile=none"
  -o "IdentitiesOnly=no"
  -o "PreferredAuthentications=publickey"
  -o "PubkeyAuthentication=yes"
  -o "PubkeyAcceptedAlgorithms=${CERT_ONLY_ALGOS}"
  -o "PasswordAuthentication=no"
  -o "KbdInteractiveAuthentication=no"
  -o "GSSAPIAuthentication=no"
  -o "HostbasedAuthentication=no"
  -o "StrictHostKeyChecking=yes"
  -o "UserKnownHostsFile=${KNOWN_HOSTS}"
)

echo ""
echo "=== [SOC5] Step 2/5: Verify fresh certificate-only SSH login & remote Python runtime ==="
SSH_DEBUG_LOG="${TMP_WORK_DIR}/ssh_debug.log"
SSH_STDOUT_LOG="${TMP_WORK_DIR}/ssh_stdout.log"

set +e
ssh -vvv \
  -o "BatchMode=yes" \
  "${CERT_SSH_OPTS[@]}" \
  "${SSH_USER}@${TARGET_ADDR}" \
  "echo \"REMOTE_ID=\$(id)\"; python3 -c 'import sys; print(f\"REMOTE_PYTHON={sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}\"); sys.exit(0 if sys.version_info >= (${MIN_PYTHON_MAJOR}, ${MIN_PYTHON_MINOR}) else 1)'" \
  >"${SSH_STDOUT_LOG}" 2>"${SSH_DEBUG_LOG}"
SSH_RC=$?
set -e

if [[ "${SSH_RC}" -ne 0 ]]; then
  echo "FAIL: Certificate-only SSH authentication or Python >= ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR} check failed (exit ${SSH_RC})." >&2
  echo "--- Remote stdout ---" >&2
  cat "${SSH_STDOUT_LOG}" >&2
  echo "--- Relevant SSH debug lines ---" >&2
  grep -iE 'cert|accept|reject|skipping|authenticat|permission denied|host key|expired|invalid|bad permissions' "${SSH_DEBUG_LOG}" | tail -n 25 >&2 || true
  exit 1
fi

if ! verify_cert_auth_debug_log "${SSH_DEBUG_LOG}"; then
  echo "--- Relevant SSH debug lines ---" >&2
  grep -iE 'offer|accept|reject|skipping|authenticat|cert|host key' "${SSH_DEBUG_LOG}" | tail -n 25 >&2 || true
  exit 1
fi

cat "${SSH_STDOUT_LOG}"
echo "PASS: Genuine SSH certificate authentication confirmed (no regular public key fallback)."
grep -E 'Server accepts key:|Authenticated to ' "${SSH_DEBUG_LOG}" | head -n 6

echo ""
echo "=== [SOC5] Step 3/5: Confirm server-side sshd log recorded CA certificate auth ==="
echo "(May prompt for sudo password on ${TARGET_ADDR} if passwordless sudo is not configured.)"
TTY_OPT=()
if [[ "${ASK_BECOME_PASS}" == "1" ]] || [[ -t 0 ]]; then
  TTY_OPT=(-t)
fi

ssh "${TTY_OPT[@]}" \
  "${CERT_SSH_OPTS[@]}" \
  "${SSH_USER}@${TARGET_ADDR}" \
  "sudo sh -c 'journalctl -u ssh -u sshd -n 30 --no-pager 2>/dev/null || tail -n 30 /var/log/auth.log' | grep -E 'Accepted publickey for ${SSH_USER} .*CERT .*CA ' | tail -n 5"

echo ""
echo "=== [SOC5] Step 4/5: Verify Ansible ping via repository inventory ==="
cd "${REPO_ROOT}"
export SOC5_SSH_USER="${SSH_USER}"
export SOC5_SSH_USE_AGENT="${SSH_USE_AGENT}"
export SOC5_SSH_KNOWN_HOSTS="${KNOWN_HOSTS}"
if [[ "${SSH_USE_AGENT,,}" != "true" ]]; then
  export SOC5_SSH_KEY="${SSH_KEY}"
  export SOC5_SSH_CERT="${SSH_CERT}"
fi

ansible "${TARGET_HOST_ALIAS}" -m ansible.builtin.ping

echo ""
echo "=== [SOC5] Step 5/5: Verify Ansible privilege escalation (become: sudo) ==="
BECOME_ARGS=()
if [[ "${ASK_BECOME_PASS}" == "1" ]]; then
  BECOME_ARGS+=("-K")
fi
ansible "${TARGET_HOST_ALIAS}" -b "${BECOME_ARGS[@]}" -m ansible.builtin.command -a "id"

echo ""
echo "ALL ACCESS VERIFICATION CHECKS PASSED for ${TARGET_HOST_ALIAS} (${TARGET_ADDR})."
echo "Next step: ansible-playbook playbooks/precheck.yml --limit ${TARGET_HOST_ALIAS} ${BECOME_ARGS[*]}"
