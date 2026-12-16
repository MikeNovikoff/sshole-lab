#!/usr/bin/env bash
set -euo pipefail

context=lima-sshole-x86
server=sshole-hardened
repo="$(cd "$(dirname "$0")/.." && pwd)"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
client="sshole-regression-$stamp-$$"
out="$repo/evidence/security-analysis/regression-$stamp-$$"
work="$(mktemp -d)"
client_owned=0
fixtures_owned=0
passed=0
failed=0
errors=0
last=""

cd "$repo"
mkdir -p "$out"
printf 'test\tresult\texit_code\n' > "$out/results.tsv"

d() {
  docker --context "$context" "$@"
}

# Cleanup on both success and failure
cleanup() {
  local rc=$?
  trap - EXIT
  set +e

  if [ "$fixtures_owned" -eq 1 ]; then
    d exec "$server" rm -f \
      /etc/ssh/authorized_keys/victim \
      /etc/ssh/authorized_keys/root || rc=1
  fi

  if [ "$client_owned" -eq 1 ]; then
    d rm -f "$client" > "$out/cleanup.log" 2>&1 ||
      { cat "$out/cleanup.log" >&2; rc=1; }
  fi

  rm -rf "$work" || rc=1
  exit "$rc"
}
trap cleanup EXIT

test -f .lab-keys/donor_ed25519

for account in victim root; do
  if ! d exec "$server" test ! -e "/etc/ssh/authorized_keys/$account"; then
    printf 'Remove the earlier temporary key for %s first\n' "$account" >&2
    exit 1
  fi
done

image="$(d inspect "$server" --format '{{.Image}}')"
test "$image" = "$(d inspect sshole-patched --format '{{.Image}}')"

{
  date -u
  d inspect sshole-patched "$server" --format '{{.Name}} {{.Image}}'
} > "$out/environment.txt"

d exec "$server" /usr/sbin/sshd -t -f /run/lab-hardening/sshd_config
d exec "$server" /usr/sbin/sshd -T -f /run/lab-hardening/sshd_config \
  > "$out/effective-config.txt"

# Trust the host key obtained through Docker. Each test selects its own client key
d exec "$server" cat /etc/ssh/hardened_host_ed25519_key.pub |
  awk '{print "127.0.0.1 " $1 " " $2}' > "$work/known_hosts"

cat > "$work/client.conf" <<'EOF'
Host hardened-lab
    HostName 127.0.0.1
    Port 22
    User donor
    IdentitiesOnly yes
    IdentityAgent none
    PreferredAuthentications publickey
    BatchMode yes
    StrictHostKeyChecking yes
    HostKeyAlgorithms ssh-ed25519
    UserKnownHostsFile /tmp/known_hosts
    ConnectTimeout 15
EOF

client_owned=1
d run -d --name "$client" --pull=never \
  --network "container:$server" \
  --security-opt no-new-privileges:true \
  --entrypoint /bin/sh "$image" \
  -c 'tail -f /dev/null' > "$out/client-id.txt"

d cp .lab-keys/donor_ed25519 "$client:/tmp/donor"
d cp "$work/known_hosts" "$client:/tmp/known_hosts"
d cp "$work/client.conf" "$client:/tmp/client.conf"
d exec "$client" chmod 600 /tmp/donor
d exec "$client" ssh-keygen -q -t ed25519 -N '' -f /tmp/untrusted

# Keep client output and server events for each case
# An exit code alone proves little. The output must show the expected SSH decision
# Connection errors remain inconclusive
check() {
  local name="$1" expected="$2" pattern="$3"
  shift 3
  local start rc verdict=FAIL account
  local log="$out/$name.client.log"
  local events="$out/$name.server.log"

  start="$(d exec "$server" date +%s)"

  if d exec "$client" timeout 30 \
    ssh -v -F /tmp/client.conf "$@" > "$log" 2>&1; then
    rc=0
  else
    rc=$?
  fi

  d logs --since "$start" --timestamps "$server" > "$events" 2>&1

  if [ "$rc" -eq "$expected" ] && grep -Eq "$pattern" "$log"; then
    verdict=PASS
  fi

  if [ "$verdict" = PASS ]; then
    case "$name" in
      password-disabled)
        grep -Eq \
          'Authentications that can continue: publickey[[:space:]]*$' \
          "$log" || verdict=FAIL
        ;;
      direct-forwarding|remote-forwarding)
        grep -Fq 'Authenticated to ' "$log" || verdict=ERROR
        ;;
      victim-denied|root-denied)
        account="${name%-denied}"
        grep -Eq \
          "User $account .*not allowed because not listed in AllowUsers" \
          "$events" || verdict=ERROR
        ;;
    esac
  fi

  if [ "$rc" -ne 0 ] && [ "$rc" -ne 255 ]; then
    verdict=ERROR
  fi

  if [ "$verdict" != PASS ] &&
     grep -Eiq \
       'Connection refused|Connection timed out|Connection reset|Connection closed by|Host key verification failed|Could not resolve hostname|kex_exchange_identification' \
       "$log"; then
    verdict=ERROR
  fi

  printf '%s\t%s\t%s\n' "$name" "$verdict" "$rc" >> "$out/results.tsv"
  printf '%-5s %s\n' "$verdict" "$name"

  case "$verdict" in
    PASS) passed=$((passed + 1)) ;;
    FAIL) failed=$((failed + 1)) ;;
    ERROR) errors=$((errors + 1)) ;;
  esac

  last="$verdict"
}

# Confirm that the valid key works before testing rejection
check authorized-before 0 '^[[:space:]]*donor[[:space:]]*$' \
  -i /tmp/donor hardened-lab id -un

[ "$last" = PASS ] || exit 1

# Give both excluded accounts a valid key. This rules out missing keys as the cause
# of rejection. Cleanup removes these temporary fixtures
fixtures_owned=1
d exec "$server" cp /etc/ssh/authorized_keys/donor /etc/ssh/authorized_keys/victim
d exec "$server" cp /etc/ssh/authorized_keys/donor /etc/ssh/authorized_keys/root
d exec "$server" chmod 644 \
  /etc/ssh/authorized_keys/victim /etc/ssh/authorized_keys/root

# Pause between failures so source penalties do not mask later results
check unauthorized-key 255 'Permission denied \(publickey\)' \
  -i /tmp/untrusted hardened-lab id -un
sleep 20

check password-disabled 255 'Permission denied \(publickey\)' \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  -o KbdInteractiveAuthentication=no \
  -o BatchMode=no \
  -o NumberOfPasswordPrompts=0 \
  hardened-lab id -un
sleep 20

check victim-denied 255 'Permission denied \(publickey\)' \
  -i /tmp/donor -l victim hardened-lab id -un
sleep 20

check root-denied 255 'Permission denied \(publickey\)' \
  -i /tmp/donor -l root hardened-lab id -un
sleep 20

# Forwarding must be refused after successful authentication
# Use only loopback destinations
check direct-forwarding 255 'administratively prohibited' \
  -i /tmp/donor -W 127.0.0.1:22 hardened-lab

check remote-forwarding 255 'remote port forwarding failed' \
  -i /tmp/donor -o ExitOnForwardFailure=yes \
  -R 127.0.0.1:0:127.0.0.1:22 hardened-lab id -un

check authorized-after 0 '^[[:space:]]*donor[[:space:]]*$' \
  -i /tmp/donor hardened-lab id -un

printf '\nPASS=%s FAIL=%s ERROR=%s\n' "$passed" "$failed" "$errors"
printf 'Evidence: %s\n' "$out"

test "$((failed + errors))" -eq 0
