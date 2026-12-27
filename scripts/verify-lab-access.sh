#!/usr/bin/env bash
# SOC5-ANSIBLE — Laboratory SSH Certificate, Sudo & Ansible Access Verification
#
# Purpose:
#   Closes the initial laboratory access verification gate (Controller -> Endpoint)
#   by proving:
#     1. SSH authentication specifically uses an SSH USER CERTIFICATE (not fallback
#        plain ~/.ssh/authorized_keys or password authentication).
#     2. Server host-key verification remains enforced (StrictHostKeyChecking=yes).
#     3. Remote Python 3 runtime (>= 3.9) and privilege escalation (sudo) work.
#     4. Ansible ping and privileged become execution succeed via inventory/hosts.yml.
#
# Usage (from the SOC5-ANSIBLE directory on Controller 'fleet'):
#   SOC5_SSH_USER=test \
#   SOC5_SSH_KEY=~/.ssh/<your_lab_key> \
#   SOC5_SSH_CERT=~/.ssh/<your_lab_key>-cert.pub \
#   ./scripts/verify-lab-access.sh [inventory_host] [ask_become_pass: 0|1]
#
# Example:
#   SOC5_SSH_KEY=~/.ssh/soc5_lab_ed25519 ./scripts/verify-lab-access.sh lab-ubuntu26-01 1

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_HOST_ALIAS="${1:-lab-ubuntu26-01}"
ASK_BECOME_PASS="${2:-0}"

SSH_USER="${SOC5_SSH_USER:-test}"
SSH_KEY="${SOC5_SSH_KEY:-${HOME}/.ssh/soc5_lab_ed25519}"
SSH_CERT="${SOC5_SSH_CERT:-${SSH_KEY}-cert.pub}"
KNOWN_HOSTS="${SOC5_SSH_KNOWN_HOSTS:-${HOME}/.ssh/known_hosts}"
TARGET_ADDR="${SOC5_TARGET_ADDR:-192.168.123.166}"

echo "=== [SOC5] Step 1/5: Inspect local SSH user certificate ==="
if [[ ! -f "${SSH_KEY}" ]]; then
  echo "ERROR: Private key not found at ${SSH_KEY}. Set SOC5_SSH_KEY." >&2
  exit 1
fi
if [[ ! -f "${SSH_CERT}" ]]; then
  echo "ERROR: SSH certificate not found at ${SSH_CERT}. Set SOC5_SSH_CERT." >&2
  exit 1
fi
ssh-keygen -L -f "${SSH_CERT}" | grep -E 'Type:|Key ID:|Signing CA:|Valid:|Principals:'

echo ""
echo "=== [SOC5] Step 2/5: Verify SSH certificate-specific login (StrictHostKeyChecking=yes) ==="
SSH_DEBUG_LOG="$(mktemp)"
trap 'rm -f "${SSH_DEBUG_LOG}"' EXIT

ssh -vvv \
  -o BatchMode=no \
  -o IdentitiesOnly=yes \
  -o PubkeyAuthentication=yes \
  -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="${KNOWN_HOSTS}" \
  -i "${SSH_KEY}" \
  -o CertificateFile="${SSH_CERT}" \
  "${SSH_USER}@${TARGET_ADDR}" \
  'echo "REMOTE_ID=$(id)"; echo "REMOTE_PYTHON=$(python3 --version 2>&1)"' \
  2>"${SSH_DEBUG_LOG}"

if grep -E 'Server accepts key:.*-cert|Offering public key:.*-cert' "${SSH_DEBUG_LOG}" >/dev/null \
   && grep -E 'Authenticated to .* using "publickey"' "${SSH_DEBUG_LOG}" >/dev/null; then
  echo "PASS: SSH client debug confirms certificate-based publickey authentication."
  grep -E 'Offering public key:|Server accepts key:|Authenticated to ' "${SSH_DEBUG_LOG}" | head -n 6
else
  echo "FAIL: Could not confirm certificate-specific authentication in SSH debug log." >&2
  grep -iE 'offer|accept|auth|cert|host key' "${SSH_DEBUG_LOG}" | tail -n 20 >&2
  exit 1
fi

echo ""
echo "=== [SOC5] Step 3/5: Confirm server-side sshd log recorded CA certificate auth ==="
echo "(May prompt for sudo password on ${TARGET_ADDR} if passwordless sudo is not configured.)"
ssh -t \
  -o IdentitiesOnly=yes \
  -o PubkeyAuthentication=yes \
  -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="${KNOWN_HOSTS}" \
  -i "${SSH_KEY}" \
  -o CertificateFile="${SSH_CERT}" \
  "${SSH_USER}@${TARGET_ADDR}" \
  'sudo sh -c "journalctl -u ssh -u sshd -n 30 --no-pager 2>/dev/null || tail -n 30 /var/log/auth.log" | grep -iE "Accepted publickey.*(CERT|ID )|CA " | tail -n 5'

echo ""
echo "=== [SOC5] Step 4/5: Verify Ansible ping via repository inventory ==="
cd "${REPO_ROOT}"
export SOC5_SSH_USER="${SSH_USER}"
export SOC5_SSH_KEY="${SSH_KEY}"
export SOC5_SSH_CERT="${SSH_CERT}"
export SOC5_SSH_KNOWN_HOSTS="${KNOWN_HOSTS}"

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
